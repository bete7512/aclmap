package idmap_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
)

const table = `
# who is who
u1000  alice@example.com  S-1-5-21-1-2-3-1000
u1001  bob@example.com    -
g100   staff@example.com  S-1-5-21-1-2-3-513

g4000  -                  S-1-5-32-544
u4000  admins@example.com S-1-5-32-544
`

func resolve(t *testing.T, r aclmap.Resolver, to aclmap.Namespace, in ...aclmap.Principal) []aclmap.Mapping {
	t.Helper()
	out := make([]aclmap.Mapping, len(in))
	for i := range out {
		out[i] = aclmap.Mapping{To: aclmap.UID(77), OK: true} // must be overwritten
	}
	if err := r.Resolve(context.Background(), to, in, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func userSID(sid string) aclmap.Principal {
	return aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindUser, Name: sid}
}

func groupSID(sid string) aclmap.Principal {
	return aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindGroup, Name: sid}
}

func TestTable(t *testing.T) {
	tab, err := idmap.ParseTable(strings.NewReader(table))
	if err != nil {
		t.Fatal(err)
	}
	yes := func(p aclmap.Principal) aclmap.Mapping { return aclmap.Mapping{To: p, OK: true} }
	no := aclmap.Mapping{}
	unknownName := func(name string) aclmap.Principal { return aclmap.Principal{NS: aclmap.NSNFS4, Name: name} }
	cases := []struct {
		to   aclmap.Namespace
		in   aclmap.Principal
		want aclmap.Mapping
	}{
		{aclmap.NSNFS4, aclmap.UID(1000), yes(aclmap.NFS4User("alice@example.com"))},
		// The table knows what a SID names, and its answer says so.
		{aclmap.NSSID, aclmap.UID(1000), yes(userSID("S-1-5-21-1-2-3-1000"))},
		{aclmap.NSSID, aclmap.GID(100), yes(groupSID("S-1-5-21-1-2-3-513"))},
		{aclmap.NSUnix, aclmap.NFS4User("alice@example.com"), yes(aclmap.UID(1000))},
		{aclmap.NSUnix, aclmap.SID("S-1-5-21-1-2-3-1000"), yes(aclmap.UID(1000))},
		{aclmap.NSSID, aclmap.NFS4User("alice@example.com"), yes(userSID("S-1-5-21-1-2-3-1000"))},
		{aclmap.NSNFS4, aclmap.SID("S-1-5-21-1-2-3-513"), yes(aclmap.NFS4Group("staff@example.com"))},
		{aclmap.NSUnix, aclmap.NFS4Group("staff@example.com"), yes(aclmap.GID(100))},
		// A uid and a gid with the same number are two identities.
		{aclmap.NSNFS4, aclmap.GID(1000), no},
		{aclmap.NSNFS4, aclmap.UID(100), no},
		// A user is not found under a group's name, nor the other way.
		{aclmap.NSUnix, aclmap.NFS4Group("alice@example.com"), no},
		{aclmap.NSUnix, aclmap.NFS4User("staff@example.com"), no},
		// A name that does not say what it is finds either.
		{aclmap.NSUnix, unknownName("alice@example.com"), yes(aclmap.UID(1000))},
		{aclmap.NSUnix, unknownName("staff@example.com"), yes(aclmap.GID(100))},
		// A field that is not there.
		{aclmap.NSSID, aclmap.UID(1001), no},
		{aclmap.NSNFS4, aclmap.GID(4000), no},
		{aclmap.NSUnix, aclmap.NFS4User("bob@example.com"), yes(aclmap.UID(1001))},
		// A SID that is a user and a group: asked as an owner it is the
		// user, as a group or in an entry the group.
		{aclmap.NSUnix, aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindUser, Name: "S-1-5-32-544"}, yes(aclmap.UID(4000))},
		{aclmap.NSUnix, aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindGroup, Name: "S-1-5-32-544"}, yes(aclmap.GID(4000))},
		{aclmap.NSUnix, aclmap.SID("S-1-5-32-544"), yes(aclmap.GID(4000))},
		// Its SID is that of the group, also when the user is asked about.
		{aclmap.NSSID, aclmap.UID(4000), yes(groupSID("S-1-5-32-544"))},
		{aclmap.NSSID, aclmap.GID(4000), yes(groupSID("S-1-5-32-544"))},
		// The same SID written another way is the same SID.
		{aclmap.NSUnix, aclmap.SID("s-1-5-21-1-2-3-1000"), yes(aclmap.UID(1000))},
		// Nobody.
		{aclmap.NSUnix, aclmap.NFS4User("carol@example.com"), no},
		{aclmap.NSUnix, aclmap.SID("S-1-5-21-9-9-9-9"), no},
		{aclmap.NSUnix, aclmap.SID("not a SID"), no},
		{aclmap.NSUnix, aclmap.Owner, no},
		{aclmap.NSNFS4, aclmap.Principal{}, no},
		// A namespace that does not exist.
		{aclmap.Namespace(99), aclmap.UID(1000), no},
	}
	for _, c := range cases {
		if got := resolve(t, tab, c.to, c.in)[0]; got != c.want {
			t.Errorf("%v to namespace %v: got %+v, want %+v", c.in, c.to, got, c.want)
		}
	}

	// Many at once, in order.
	got := resolve(t, tab, aclmap.NSUnix, aclmap.NFS4User("bob@example.com"), aclmap.NFS4User("nobody@example.com"), aclmap.NFS4Group("staff@example.com"))
	if got[0] != yes(aclmap.UID(1001)) || got[1] != no || got[2] != yes(aclmap.GID(100)) {
		t.Errorf("got %+v", got)
	}
}

func TestTableDoesNotChange(t *testing.T) {
	entries := []idmap.Entry{{Kind: aclmap.KindUser, ID: 1000, Name: "alice@example.com"}}
	tab, err := idmap.NewTable(entries)
	if err != nil {
		t.Fatal(err)
	}
	entries[0].Name = "mallory@example.com"
	entries[0].ID = 0
	if got := resolve(t, tab, aclmap.NSNFS4, aclmap.UID(1000))[0]; got.To != aclmap.NFS4User("alice@example.com") {
		t.Errorf("the table followed a change to the caller's slice: %+v", got)
	}
}

func TestTableRejects(t *testing.T) {
	bad := map[string]string{
		"two fields":          "u1000 alice@example.com",
		"four fields":         "u1000 alice@example.com S-1-5-21-1-2-3-1000 extra",
		"neither u nor g":     "x1000 alice@example.com -",
		"no id":               "u alice@example.com -",
		"not a number":        "uabc alice@example.com -",
		"a negative id":       "u-5 alice@example.com -",
		"an id too large":     "u4294967296 alice@example.com -",
		"not a SID":           "u1000 alice@example.com S-1-x",
		"the same uid twice":  "u1000 a@example.com -\nu1000 b@example.com -",
		"the same name twice": "u1000 a@example.com -\nu1001 a@example.com -",
		"the same SID twice":  "u1000 - S-1-5-21-1-2-3-1000\nu1001 - S-1-5-21-1-2-3-1000",
	}
	for name, text := range bad {
		if _, err := idmap.ParseTable(strings.NewReader(text)); err == nil || !strings.HasPrefix(err.Error(), "idmap: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := idmap.ParseTable(strings.NewReader("u1000 a@example.com -\n\nbroken")); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("the error does not name the line: %v", err)
	}
	// A user and a group may share a number, a name and a SID.
	if _, err := idmap.ParseTable(strings.NewReader("u1000 a@example.com S-1-5-32-544\ng1000 a@example.com S-1-5-32-544")); err != nil {
		t.Error(err)
	}
	if _, err := idmap.NewTable([]idmap.Entry{{ID: 1}}); err == nil {
		t.Error("an entry that is neither a user nor a group was accepted")
	}
	if tab, err := idmap.NewTable(nil); err != nil || resolve(t, tab, aclmap.NSUnix, aclmap.SID("S-1-1-0"))[0].OK {
		t.Errorf("an empty table: %v", err)
	}
}

func TestFunc(t *testing.T) {
	down := errors.New("down")
	f := idmap.Func(func(ctx context.Context, to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool, error) {
		switch p.ID {
		case 1:
			return aclmap.NFS4User("one@example.com"), true, nil
		case 2:
			return aclmap.Principal{}, false, nil
		}
		return aclmap.Principal{}, false, down
	})
	got := resolve(t, f, aclmap.NSNFS4, aclmap.UID(1), aclmap.UID(2))
	if !got[0].OK || got[0].To.Name != "one@example.com" || got[1].OK {
		t.Errorf("got %+v", got)
	}
	out := make([]aclmap.Mapping, 2)
	if err := f.Resolve(context.Background(), aclmap.NSNFS4, []aclmap.Principal{aclmap.UID(1), aclmap.UID(3)}, out); !errors.Is(err, down) {
		t.Errorf("got %v", err)
	}
}

// counting records what a resolver was asked.
type counting struct {
	inner aclmap.Resolver
	calls atomic.Int64
	mu    sync.Mutex
	asked []aclmap.Principal
}

func (c *counting) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	c.calls.Add(1)
	c.mu.Lock()
	c.asked = append(c.asked, in...)
	c.mu.Unlock()
	return c.inner.Resolve(ctx, to, in, out)
}

func TestChain(t *testing.T) {
	first, _ := idmap.ParseTable(strings.NewReader("u1 one@first -\nu2 two@first -"))
	second, _ := idmap.ParseTable(strings.NewReader("u2 two@second -\nu3 three@second -"))
	a, b := &counting{inner: first}, &counting{inner: second}
	chain := idmap.Chain{a, b}

	got := resolve(t, chain, aclmap.NSNFS4, aclmap.UID(3), aclmap.UID(1), aclmap.UID(9), aclmap.UID(2))
	want := []string{"three@second", "one@first", "", "two@first"}
	for i, m := range got {
		if m.To.Name != want[i] || m.OK != (want[i] != "") {
			t.Errorf("answer %d: %+v, want %q", i, m, want[i])
		}
	}
	// The second is asked only for what the first left open.
	if len(a.asked) != 4 || len(b.asked) != 2 || b.asked[0] != aclmap.UID(3) || b.asked[1] != aclmap.UID(9) {
		t.Errorf("first asked %v, second asked %v", a.asked, b.asked)
	}

	// Everything answered: the second is not asked at all.
	b.calls.Store(0)
	resolve(t, chain, aclmap.NSNFS4, aclmap.UID(1), aclmap.UID(2))
	if b.calls.Load() != 0 {
		t.Error("the second resolver was asked for nothing")
	}

	// An error ends the chain.
	down := errors.New("down")
	failing := idmap.Func(func(context.Context, aclmap.Namespace, aclmap.Principal) (aclmap.Principal, bool, error) {
		return aclmap.Principal{}, false, down
	})
	out := make([]aclmap.Mapping, 1)
	if err := (idmap.Chain{failing, b}).Resolve(context.Background(), aclmap.NSNFS4, []aclmap.Principal{aclmap.UID(3)}, out); !errors.Is(err, down) || b.calls.Load() != 0 {
		t.Errorf("got %v, %d calls to the second", err, b.calls.Load())
	}
	// An empty chain knows nobody.
	if got := resolve(t, idmap.Chain{}, aclmap.NSNFS4, aclmap.UID(1)); got[0].OK {
		t.Errorf("got %+v", got)
	}
}

func TestCache(t *testing.T) {
	tab, _ := idmap.ParseTable(strings.NewReader(table))
	inner := &counting{inner: tab}
	cache, err := idmap.NewCache(inner, 4)
	if err != nil {
		t.Fatal(err)
	}

	for range 3 {
		got := resolve(t, cache, aclmap.NSNFS4, aclmap.UID(1000), aclmap.UID(5555))
		if got[0].To.Name != "alice@example.com" || got[1].OK {
			t.Fatalf("got %+v", got)
		}
	}
	// One call, and "no mapping" is remembered like a mapping.
	if inner.calls.Load() != 1 || cache.Len() != 2 {
		t.Errorf("%d calls, %d answers held", inner.calls.Load(), cache.Len())
	}
	// Another namespace is another question.
	if got := resolve(t, cache, aclmap.NSSID, aclmap.UID(1000)); got[0].To.Name != "S-1-5-21-1-2-3-1000" || inner.calls.Load() != 2 {
		t.Errorf("got %+v after %d calls", got, inner.calls.Load())
	}
	// Only what is missing is asked.
	inner.asked = nil
	resolve(t, cache, aclmap.NSNFS4, aclmap.UID(1000), aclmap.UID(1001))
	if len(inner.asked) != 1 || inner.asked[0] != aclmap.UID(1001) {
		t.Errorf("asked %v", inner.asked)
	}
	// It never holds more than its limit.
	for id := uint32(0); id < 50; id++ {
		resolve(t, cache, aclmap.NSNFS4, aclmap.UID(id))
		if cache.Len() > 4 {
			t.Fatalf("%d answers held, the limit is 4", cache.Len())
		}
	}
	if got := resolve(t, cache, aclmap.NSNFS4, aclmap.UID(1000)); got[0].To.Name != "alice@example.com" {
		t.Errorf("after starting over: %+v", got)
	}

	// An error is passed on and not remembered.
	var fail atomic.Bool
	down := errors.New("down")
	flaky := idmap.Func(func(ctx context.Context, to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool, error) {
		if fail.Load() {
			return aclmap.Principal{}, false, down
		}
		return aclmap.NFS4User("x@example.com"), true, nil
	})
	cache, _ = idmap.NewCache(flaky, 10)
	fail.Store(true)
	out := make([]aclmap.Mapping, 1)
	if err := cache.Resolve(context.Background(), aclmap.NSNFS4, []aclmap.Principal{aclmap.UID(1)}, out); !errors.Is(err, down) || cache.Len() != 0 {
		t.Errorf("got %v, %d answers held", err, cache.Len())
	}
	fail.Store(false)
	if got := resolve(t, cache, aclmap.NSNFS4, aclmap.UID(1)); !got[0].OK {
		t.Errorf("after the service came back: %+v", got)
	}

	if _, err := idmap.NewCache(nil, 10); err == nil {
		t.Error("a cache of nothing")
	}
	if _, err := idmap.NewCache(tab, 0); err == nil {
		t.Error("a cache without room")
	}
}

func TestCacheConcurrent(t *testing.T) {
	tab, _ := idmap.ParseTable(strings.NewReader(table))
	cache, _ := idmap.NewCache(tab, 8)
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in := make([]aclmap.Principal, 3)
			out := make([]aclmap.Mapping, 3)
			for i := range 500 {
				in[0], in[1], in[2] = aclmap.UID(1000), aclmap.UID(uint32(g*1000+i%20)), aclmap.GID(100)
				if err := cache.Resolve(context.Background(), aclmap.NSNFS4, in, out); err != nil {
					t.Error(err)
					return
				}
				if out[0].To.Name != "alice@example.com" || out[2].To.Name != "staff@example.com" {
					t.Errorf("got %+v", out)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// A table is a resolver a translator can use as it is.
func TestTableWithTranslator(t *testing.T) {
	tab, _ := idmap.ParseTable(strings.NewReader(table))
	cache, _ := idmap.NewCache(idmap.Chain{tab}, 100)
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: cache})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.Translate(context.Background(), aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 1000, GID: 100})
	if err != nil || res.Level != aclmap.Equivalent {
		t.Fatalf("%v, level %v", err, res.Level)
	}
	// bob has no SID in the table.
	if _, err = tr.Translate(context.Background(), aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 1001, GID: 100}); !errors.Is(err, aclmap.ErrUnmappable) {
		t.Errorf("got %v", err)
	}
}

// TestPrivateGroupLines: a line that starts with p is the private group of
// the user whose SID it has, and the table says so with every answer for it.
func TestPrivateGroupLines(t *testing.T) {
	const alice, staff = "S-1-5-21-1-2-3-1000", "S-1-5-21-1-2-3-513"
	table, err := idmap.ParseTable(strings.NewReader(`
u1000  alice@example.com  ` + alice + `
p1000  alice@example.com  ` + alice + `
g100   staff@example.com  ` + staff + `
p1001  -                  S-1-5-21-1-2-3-1001
`))
	if err != nil {
		t.Fatal(err)
	}
	sid := func(kind aclmap.Kind, s string) aclmap.Principal {
		return aclmap.Principal{NS: aclmap.NSSID, Kind: kind, Name: s}
	}
	for _, c := range []struct {
		to   aclmap.Namespace
		ask  aclmap.Principal
		want aclmap.Mapping
	}{
		// The SID is the user's, whoever is asked about.
		{aclmap.NSSID, aclmap.UID(1000), aclmap.Mapping{To: sid(aclmap.KindUser, alice), OK: true}},
		{aclmap.NSSID, aclmap.GID(1000), aclmap.Mapping{To: sid(aclmap.KindUser, alice), OK: true, PrivateGroup: true}},
		{aclmap.NSSID, aclmap.GID(100), aclmap.Mapping{To: sid(aclmap.KindGroup, staff), OK: true}},
		// The group face of the SID is the private group, and a SID
		// without a kind is the user.
		{aclmap.NSUnix, sid(aclmap.KindUser, alice), aclmap.Mapping{To: aclmap.UID(1000), OK: true}},
		{aclmap.NSUnix, sid(aclmap.KindGroup, alice), aclmap.Mapping{To: aclmap.GID(1000), OK: true, PrivateGroup: true}},
		{aclmap.NSUnix, sid(aclmap.KindUnknown, alice), aclmap.Mapping{To: aclmap.UID(1000), OK: true}},
		{aclmap.NSNFS4, sid(aclmap.KindGroup, alice), aclmap.Mapping{To: aclmap.NFS4Group("alice@example.com"), OK: true, PrivateGroup: true}},
		// A private group whose user the table does not list.
		{aclmap.NSUnix, sid(aclmap.KindUser, "S-1-5-21-1-2-3-1001"), aclmap.Mapping{}},
		{aclmap.NSUnix, sid(aclmap.KindGroup, "S-1-5-21-1-2-3-1001"), aclmap.Mapping{To: aclmap.GID(1001), OK: true, PrivateGroup: true}},
		{aclmap.NSUnix, sid(aclmap.KindUnknown, "S-1-5-21-1-2-3-1001"), aclmap.Mapping{To: aclmap.GID(1001), OK: true, PrivateGroup: true}},
		// Where no SID is asked for or about, it is a group like another.
		{aclmap.NSNFS4, aclmap.GID(1000), aclmap.Mapping{To: aclmap.NFS4Group("alice@example.com"), OK: true, PrivateGroup: true}},
	} {
		out := []aclmap.Mapping{{}}
		if err := table.Resolve(context.Background(), c.to, []aclmap.Principal{c.ask}, out); err != nil {
			t.Fatal(err)
		}
		if out[0] != c.want {
			t.Errorf("%v to %v: got %+v, want %+v", c.ask, c.to, out[0], c.want)
		}
	}

	for _, bad := range []struct {
		name    string
		entries []idmap.Entry
	}{
		{"a private user", []idmap.Entry{{Kind: aclmap.KindUser, ID: 1, SID: alice, Private: true}}},
		{"a private group without a SID", []idmap.Entry{{Kind: aclmap.KindGroup, ID: 1, Private: true}}},
		{"a private group and a group with one SID", []idmap.Entry{{Kind: aclmap.KindGroup, ID: 1, SID: alice, Private: true}, {Kind: aclmap.KindGroup, ID: 2, SID: alice}}},
	} {
		if _, err := idmap.NewTable(bad.entries); err == nil {
			t.Errorf("%s: accepted", bad.name)
		}
	}
	if _, err := idmap.ParseTable(strings.NewReader("p1000 - -")); err == nil {
		t.Error("a p line without a SID: accepted")
	}
	if _, err := idmap.ParseTable(strings.NewReader("x1000 - " + alice)); err == nil || !strings.Contains(err.Error(), "p<gid>") {
		t.Errorf("a line that is none of the three: %v", err)
	}
}

// TestChainAndCacheKeepTheWord: an answer goes through a chain and a cache
// whole, with what it says of a private group.
func TestChainAndCacheKeepTheWord(t *testing.T) {
	const alice = "S-1-5-21-1-2-3-1000"
	table, err := idmap.NewTable([]idmap.Entry{
		{Kind: aclmap.KindUser, ID: 1000, SID: alice},
		{Kind: aclmap.KindGroup, ID: 1000, SID: alice, Private: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := idmap.NewTable(nil)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := idmap.NewCache(idmap.Chain{empty, table}, 16)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time from the cache
		out := []aclmap.Mapping{{}}
		if err := cache.Resolve(context.Background(), aclmap.NSSID, []aclmap.Principal{aclmap.GID(1000)}, out); err != nil {
			t.Fatal(err)
		}
		if !out[0].OK || !out[0].PrivateGroup || out[0].To.Name != alice {
			t.Errorf("got %+v", out[0])
		}
	}
}
