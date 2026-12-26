package sidmapresolver_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
	"github.com/bete7512/aclmap/sidmapresolver"
	"github.com/bete7512/sidmap"
	"github.com/bete7512/sidmap/sidmaptest"
)

// The SIDs of the tests. Alice and Bob are users, Staff and Eng are groups.
const (
	sidAlice = "S-1-5-21-1-2-3-1104"
	sidBob   = "S-1-5-21-1-2-3-1105"
	sidStaff = "S-1-5-21-1-2-3-513"
	sidEng   = "S-1-5-21-1-2-3-2001"
	sidNone  = "S-1-5-21-1-2-3-9999" // nobody the host knows
)

// host is a sidmap.Resolver that answers from memory, as the identity
// service of a host would, and writes down what it was asked.
type host struct {
	mu       sync.Mutex
	sidOfUID map[uint32]string
	sidOfGID map[uint32]string
	idOfSID  map[string]sidmap.ID
	down     error // when set, every question fails with it
	// failOn, when set, is asked about each question as asked lists it,
	// and the question fails with what it returns.
	failOn func(question string) error
	asked  []string
}

func newHost() *host {
	return &host{
		sidOfUID: map[uint32]string{},
		sidOfGID: map[uint32]string{},
		idOfSID:  map[string]sidmap.ID{},
	}
}

// user gives a SID one face, that of a user.
func (h *host) user(uid uint32, sid string) *host {
	h.sidOfUID[uid], h.idOfSID[sid] = sid, sidmap.UID(uid)
	return h
}

// group gives a SID one face, that of a group.
func (h *host) group(gid uint32, sid string) *host {
	h.sidOfGID[gid], h.idOfSID[sid] = sid, sidmap.GID(gid)
	return h
}

// both gives a SID a uid and a gid of one number, as some hosts do for
// every SID.
func (h *host) both(n uint32, sid string) *host {
	h.sidOfUID[n], h.sidOfGID[n] = sid, sid
	h.idOfSID[sid] = sidmap.ID{Kind: sidmap.Both, ID: n}
	return h
}

// privateGroup gives a gid the SID of a user. The SID stays a user's.
func (h *host) privateGroup(gid uint32, sid string) *host {
	h.sidOfGID[gid] = sid
	return h
}

func (h *host) fail(ctx context.Context) error {
	if h.down != nil {
		return h.down
	}
	if h.failOn != nil {
		if err := h.failOn(h.asked[len(h.asked)-1]); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		// As the SSSD client of sidmap does: the reason as text.
		return fmt.Errorf("%w: %v", sidmap.ErrUnavailable, err)
	}
	return nil
}

func (h *host) SIDToID(ctx context.Context, sid string) (sidmap.ID, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, "id of "+sid)
	if err := h.fail(ctx); err != nil {
		return sidmap.ID{}, err
	}
	if !strings.HasPrefix(sid, "S-1-") {
		return sidmap.ID{}, fmt.Errorf("%w: %q is not a SID", sidmap.ErrInvalid, sid)
	}
	if id, ok := h.idOfSID[sid]; ok {
		return id, nil
	}
	return sidmap.ID{}, sidmap.ErrNotFound
}

func (h *host) IDToSID(ctx context.Context, id sidmap.ID) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = append(h.asked, "sid of "+id.String())
	if err := h.fail(ctx); err != nil {
		return "", err
	}
	m := h.sidOfUID
	switch id.Kind {
	case sidmap.User:
	case sidmap.Group:
		m = h.sidOfGID
	default:
		return "", fmt.Errorf("%w: ID kind must be User or Group", sidmap.ErrInvalid)
	}
	if sid, ok := m[id.ID]; ok {
		return sid, nil
	}
	return "", sidmap.ErrNotFound
}

func (h *host) Close() error { return nil }

func (h *host) questions() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.asked)
}

func (h *host) forget() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.asked = nil
}

// directory is a WithKindOf function that knows what each SID is.
func directory(kinds map[string]aclmap.Kind) sidmapresolver.KindFunc {
	return func(_ context.Context, sid string) (aclmap.Kind, error) {
		return kinds[sid], nil
	}
}

func sidAs(kind aclmap.Kind, sid string) aclmap.Principal {
	return aclmap.Principal{NS: aclmap.NSSID, Kind: kind, Name: sid}
}

func none() aclmap.Mapping { return aclmap.Mapping{} }

func to(p aclmap.Principal) aclmap.Mapping { return aclmap.Mapping{To: p, OK: true} }

// ask puts one question and fills the slot with something else first: an
// answer that is left out has to come back empty.
func ask(t *testing.T, r aclmap.Resolver, ns aclmap.Namespace, p aclmap.Principal) aclmap.Mapping {
	t.Helper()
	out := []aclmap.Mapping{to(aclmap.UID(7))}
	if err := r.Resolve(context.Background(), ns, []aclmap.Principal{p}, out); err != nil {
		t.Fatalf("Resolve(%v, %v): %v", ns, p, err)
	}
	return out[0]
}

func TestTowardIDs(t *testing.T) {
	h := newHost().user(1104, sidAlice).group(513, sidStaff).both(3000, sidEng)
	user, group, unknown := aclmap.KindUser, aclmap.KindGroup, aclmap.KindUnknown

	cases := []struct {
		name   string
		kindOf sidmapresolver.KindFunc
		q      aclmap.Principal
		want   aclmap.Mapping
	}{
		{"a user's SID as a user", nil, sidAs(user, sidAlice), to(aclmap.UID(1104))},
		{"a user's SID as a group", nil, sidAs(group, sidAlice), none()},
		{"a user's SID, no role asked", nil, sidAs(unknown, sidAlice), to(aclmap.UID(1104))},
		{"a group's SID as a group", nil, sidAs(group, sidStaff), to(aclmap.GID(513))},
		{"a group's SID as a user", nil, sidAs(user, sidStaff), none()},
		{"a group's SID, no role asked", nil, sidAs(unknown, sidStaff), to(aclmap.GID(513))},
		{"a SID that is both, as a user", nil, sidAs(user, sidEng), to(aclmap.UID(3000))},
		{"a SID that is both, as a group", nil, sidAs(group, sidEng), to(aclmap.GID(3000))},
		{"a SID that is both, no role asked", nil, sidAs(unknown, sidEng), to(aclmap.GID(3000))},
		{"both, called a user's, as a user", directory(map[string]aclmap.Kind{sidEng: user}), sidAs(user, sidEng), to(aclmap.UID(3000))},
		{"both, called a user's, as a group", directory(map[string]aclmap.Kind{sidEng: user}), sidAs(group, sidEng), none()},
		{"both, called a user's, no role asked", directory(map[string]aclmap.Kind{sidEng: user}), sidAs(unknown, sidEng), to(aclmap.UID(3000))},
		{"both, called a group's, as a user", directory(map[string]aclmap.Kind{sidEng: group}), sidAs(user, sidEng), to(aclmap.UID(3000))},
		{"both, called a group's, as a group", directory(map[string]aclmap.Kind{sidEng: group}), sidAs(group, sidEng), to(aclmap.GID(3000))},
		{"both, and the directory cannot tell", directory(nil), sidAs(group, sidEng), to(aclmap.GID(3000))},
		{"both, and the directory says nonsense", func(context.Context, string) (aclmap.Kind, error) { return 9, nil }, sidAs(group, sidEng), to(aclmap.GID(3000))},
		{"a SID the host does not know", nil, sidAs(user, sidNone), none()},
		{"what is no SID", nil, sidAs(user, "alice"), none()},
		{"an NFSv4 name", nil, aclmap.NFS4User("alice@example.com"), none()},
		{"an id, which is in that namespace already", nil, aclmap.UID(1104), none()},
		{"a role", nil, aclmap.Everyone, none()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var opts []sidmapresolver.Option
			if c.kindOf != nil {
				opts = append(opts, sidmapresolver.WithKindOf(c.kindOf))
			}
			if got := ask(t, sidmapresolver.New(h, opts...), aclmap.NSUnix, c.q); got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestTowardSIDs(t *testing.T) {
	h := newHost().user(1104, sidAlice).group(513, sidStaff).both(3000, sidEng).privateGroup(1104, sidAlice)
	user, group, unknown := aclmap.KindUser, aclmap.KindGroup, aclmap.KindUnknown

	cases := []struct {
		name   string
		kindOf sidmapresolver.KindFunc
		q      aclmap.Principal
		want   aclmap.Mapping
		asked  int // how often the host is asked
	}{
		// Nothing is said of the SID of a uid: the translator asks about
		// it the other way round whatever is said, so the host is asked
		// once here.
		{"a uid", nil, aclmap.UID(1104), to(sidAs(unknown, sidAlice)), 1},
		{"a gid", nil, aclmap.GID(513), to(sidAs(group, sidStaff)), 2},
		{"a gid whose SID is a user's", nil, aclmap.GID(1104), to(sidAs(user, sidAlice)), 2},
		{"a uid whose SID is both", nil, aclmap.UID(3000), to(sidAs(unknown, sidEng)), 1},
		{"a gid whose SID is both", nil, aclmap.GID(3000), to(sidAs(unknown, sidEng)), 2},
		{"a gid whose SID is both and called a group's", directory(map[string]aclmap.Kind{sidEng: group}), aclmap.GID(3000), to(sidAs(group, sidEng)), 2},
		{"a gid whose SID is both and called a user's", directory(map[string]aclmap.Kind{sidEng: user}), aclmap.GID(3000), to(sidAs(user, sidEng)), 2},
		{"a uid the host does not know", nil, aclmap.UID(42), none(), 1},
		{"a gid the host does not know", nil, aclmap.GID(42), none(), 1},
		{"the uid that stands for nobody", nil, aclmap.UID(0xffffffff), none(), 0},
		{"the gid that stands for nobody", nil, aclmap.GID(0xffffffff), none(), 0},
		{"an id of no kind", nil, aclmap.Principal{NS: aclmap.NSUnix, ID: 1104}, none(), 0},
		{"a SID, which is in that namespace already", nil, sidAs(user, sidAlice), none(), 0},
		{"an NFSv4 name", nil, aclmap.NFS4Group("staff@example.com"), none(), 0},
		{"a role", nil, aclmap.Owner, none(), 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var opts []sidmapresolver.Option
			if c.kindOf != nil {
				opts = append(opts, sidmapresolver.WithKindOf(c.kindOf))
			}
			h.forget()
			if got := ask(t, sidmapresolver.New(h, opts...), aclmap.NSSID, c.q); got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
			if n := h.questions(); n != c.asked {
				t.Errorf("the host was asked %d times, want %d: %v", n, c.asked, h.asked)
			}
		})
	}
}

// sidmap has no NFSv4 names, so nothing is answered on the way to them and
// the host is not asked.
func TestNoNFS4Names(t *testing.T) {
	h := newHost().user(1104, sidAlice).group(513, sidStaff)
	r := sidmapresolver.New(h)
	for _, p := range []aclmap.Principal{
		aclmap.UID(1104), aclmap.GID(513), sidAs(aclmap.KindUser, sidAlice),
		aclmap.NFS4User("alice@example.com"), aclmap.Everyone,
	} {
		if got := ask(t, r, aclmap.NSNFS4, p); got != none() {
			t.Errorf("%v has the NFSv4 name %+v", p, got)
		}
		if got := ask(t, r, aclmap.NSSpecial, p); got != none() {
			t.Errorf("%v has the role %+v", p, got)
		}
	}
	if n := h.questions(); n != 0 {
		t.Errorf("the host was asked %d times: %v", n, h.asked)
	}
}

// One call asks about a SID as a user and as a group. The host is asked
// once for the two.
func TestOneCallAsksTheHostOncePerSID(t *testing.T) {
	h := newHost().user(1104, sidAlice).group(513, sidStaff).both(3000, sidEng)
	var kinds int
	r := sidmapresolver.New(h, sidmapresolver.WithKindOf(func(context.Context, string) (aclmap.Kind, error) {
		kinds++
		return aclmap.KindGroup, nil
	}))
	in := []aclmap.Principal{
		sidAs(aclmap.KindUser, sidAlice), sidAs(aclmap.KindGroup, sidAlice),
		sidAs(aclmap.KindUser, sidStaff), sidAs(aclmap.KindGroup, sidStaff),
		sidAs(aclmap.KindUser, sidEng), sidAs(aclmap.KindGroup, sidEng),
		sidAs(aclmap.KindUser, sidNone), sidAs(aclmap.KindGroup, sidNone),
	}
	out := make([]aclmap.Mapping, len(in))
	if err := r.Resolve(context.Background(), aclmap.NSUnix, in, out); err != nil {
		t.Fatal(err)
	}
	want := []aclmap.Mapping{
		to(aclmap.UID(1104)), none(),
		none(), to(aclmap.GID(513)),
		to(aclmap.UID(3000)), to(aclmap.GID(3000)),
		none(), none(),
	}
	for i := range in {
		if out[i] != want[i] {
			t.Errorf("%v: got %+v, want %+v", in[i], out[i], want[i])
		}
	}
	if n := h.questions(); n != 4 {
		t.Errorf("the host was asked %d times for 4 SIDs: %v", n, h.asked)
	}
	if kinds != 1 {
		t.Errorf("the directory was asked %d times about the one SID that is both", kinds)
	}
}

func TestServiceThatCannotBeAsked(t *testing.T) {
	down := fmt.Errorf("%w: sssd: no such socket", sidmap.ErrUnavailable)
	other := errors.New("something sidmap does not name")
	for _, failure := range []error{down, other} {
		for _, ns := range []aclmap.Namespace{aclmap.NSSID, aclmap.NSUnix} {
			h := newHost().user(1104, sidAlice).group(513, sidStaff)
			h.down = failure
			in := []aclmap.Principal{aclmap.UID(1104), aclmap.GID(513)}
			if ns == aclmap.NSUnix {
				in = []aclmap.Principal{sidAs(aclmap.KindUser, sidAlice), sidAs(aclmap.KindGroup, sidStaff)}
			}
			out := []aclmap.Mapping{to(aclmap.UID(7)), to(aclmap.UID(7))}
			err := sidmapresolver.New(h).Resolve(context.Background(), ns, in, out)
			if !errors.Is(err, failure) {
				t.Errorf("toward %v with %q: got the error %v", ns, failure, err)
			}
			if out[0] != none() || out[1] != none() {
				t.Errorf("toward %v with %q: answers beside the error: %+v", ns, failure, out)
			}
		}
	}
}

// A failure in the middle takes the answers before it along: a caller that
// did not look at the error must not find half an answer.
func TestFailureAfterAnAnswer(t *testing.T) {
	h := newHost().user(1104, sidAlice).both(3000, sidEng)
	boom := errors.New("directory is down")
	r := sidmapresolver.New(h, sidmapresolver.WithKindOf(func(context.Context, string) (aclmap.Kind, error) {
		return aclmap.KindUnknown, boom
	}))
	in := []aclmap.Principal{sidAs(aclmap.KindUser, sidAlice), sidAs(aclmap.KindGroup, sidEng)}
	out := make([]aclmap.Mapping, 2)
	err := r.Resolve(context.Background(), aclmap.NSUnix, in, out)
	if !errors.Is(err, boom) {
		t.Fatalf("got the error %v", err)
	}
	if out[0] != none() || out[1] != none() {
		t.Errorf("answers beside the error: %+v", out)
	}
	if !strings.Contains(err.Error(), sidEng) {
		t.Errorf("the error does not name the SID: %v", err)
	}
}

func TestNoResolverGiven(t *testing.T) {
	var nothing *sidmapresolver.Resolver
	for _, r := range []*sidmapresolver.Resolver{sidmapresolver.New(nil), nothing} {
		out := []aclmap.Mapping{to(aclmap.UID(7))}
		err := r.Resolve(context.Background(), aclmap.NSSID, []aclmap.Principal{aclmap.UID(1104)}, out)
		if err == nil || !strings.Contains(err.Error(), "no sidmap resolver") {
			t.Errorf("got the error %v", err)
		}
		if out[0] != none() {
			t.Errorf("an answer beside the error: %+v", out[0])
		}
	}
	// Through a translator the copy fails. It is not taken for a host
	// that knows nobody.
	tr := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(nil))
	_, err := tr.Translate(context.Background(), posixSource(t, "user::rw-,group::r--,other::---", 0o640, 1104, 513))
	if !errors.Is(err, aclmap.ErrUnavailable) {
		t.Errorf("got the error %v, want ErrUnavailable", err)
	}
	// A nil option is passed over.
	if sidmapresolver.New(newHost(), nil) == nil {
		t.Error("New returned nil")
	}
}

func translator(t testing.TB, from, dest aclmap.System, r aclmap.Resolver) *aclmap.Translator {
	t.Helper()
	tr, err := aclmap.New(aclmap.Config{From: from, To: dest, Resolver: r})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func posixSource(t testing.TB, text string, mode, uid, gid uint32) aclmap.Source {
	t.Helper()
	access, def, err := posixacl.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	src := aclmap.Source{Mode: mode, UID: uid, GID: gid}
	if len(access.Entries) > 3 {
		if src.ACL, err = posixacl.Append(nil, &access); err != nil {
			t.Fatal(err)
		}
	}
	if len(def.Entries) > 0 {
		src.IsDir = true
		if src.DefaultACL, err = posixacl.Append(nil, &def); err != nil {
			t.Fatal(err)
		}
	}
	return src
}

func sddlSource(t testing.TB, text string) aclmap.Source {
	t.Helper()
	sd, err := ntsd.ParseSDDL(text)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ntsd.Append(nil, &sd)
	if err != nil {
		t.Fatal(err)
	}
	return aclmap.Source{ACL: raw}
}

func sddlOf(t testing.TB, res aclmap.Result) string {
	t.Helper()
	var sd ntsd.SD
	if err := ntsd.Decode(&sd, res.ACL); err != nil {
		t.Fatal(err)
	}
	text, err := sd.SDDL()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func posixOf(t testing.TB, res aclmap.Result) string {
	t.Helper()
	access, def := posixacl.FromMode(res.Mode), posixacl.ACL{}
	if len(res.ACL) > 0 {
		if err := posixacl.Decode(&access, res.ACL); err != nil {
			t.Fatal(err)
		}
	}
	if len(res.DefaultACL) > 0 {
		if err := posixacl.Decode(&def, res.DefaultACL); err != nil {
			t.Fatal(err)
		}
	}
	return strings.ReplaceAll(strings.TrimSpace(posixacl.Format(&access, &def)), "\n", ",")
}

// A stopped identity service fails the translation. It is not remembered:
// the same file translates once the service is back.
func TestServiceDownIsNotANobody(t *testing.T) {
	h := newHost().user(1104, sidAlice).group(513, sidStaff)
	tr := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(h))
	src := posixSource(t, "user::rw-,group::r--,other::---", 0o640, 1104, 513)

	h.down = fmt.Errorf("%w: sssd: connection refused", sidmap.ErrUnavailable)
	_, err := tr.Translate(context.Background(), src)
	if !errors.Is(err, aclmap.ErrUnavailable) || !errors.Is(err, sidmap.ErrUnavailable) {
		t.Fatalf("with the service down: %v", err)
	}
	if errors.Is(err, aclmap.ErrUnmappable) {
		t.Errorf("a stopped service was taken for a missing owner: %v", err)
	}

	h.down = nil
	res, err := tr.Translate(context.Background(), src)
	if err != nil {
		t.Fatalf("with the service back: %v", err)
	}
	if got := sddlOf(t, res); !strings.HasPrefix(got, "O:"+sidAlice+"G:"+sidStaff) {
		t.Errorf("got %s", got)
	}
}

// A caller that gave up gets its own error back, whatever the identity
// service made of the cancelled question.
func TestCallerGaveUp(t *testing.T) {
	h := newHost().user(1104, sidAlice).group(513, sidStaff).both(3000, sidEng)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	out := make([]aclmap.Mapping, 1)
	err := sidmapresolver.New(h).Resolve(ctx, aclmap.NSSID, []aclmap.Principal{aclmap.UID(1104)}, out)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, sidmap.ErrUnavailable) {
		t.Errorf("got the error %v", err)
	}
	err = sidmapresolver.New(h).Resolve(ctx, aclmap.NSUnix, []aclmap.Principal{sidAs(aclmap.KindUser, sidAlice)}, out)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got the error %v", err)
	}

	// The same from the directory behind WithKindOf.
	slow := errors.New("directory: request abandoned")
	r := sidmapresolver.New(h, sidmapresolver.WithKindOf(func(context.Context, string) (aclmap.Kind, error) {
		cancel()
		return aclmap.KindUnknown, slow
	}))
	ctx, cancel = context.WithCancel(context.Background())
	err = r.Resolve(ctx, aclmap.NSUnix, []aclmap.Principal{sidAs(aclmap.KindGroup, sidEng)}, out)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, slow) {
		t.Errorf("got the error %v", err)
	}

	// Through a translator it is the error of the context, and not a
	// report about the identity service.
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	tr := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(h))
	_, err = tr.Translate(ctx, posixSource(t, "user::rw-,group::r--,other::---", 0o640, 1104, 513))
	if !errors.Is(err, context.Canceled) || errors.Is(err, aclmap.ErrUnavailable) {
		t.Errorf("got the error %v", err)
	}
}

// same holds two results against each other, all of what a caller gets.
func same(t *testing.T, what string, got, want aclmap.Result, gotErr, wantErr error) {
	t.Helper()
	if (gotErr == nil) != (wantErr == nil) {
		t.Errorf("%s:\n  with sidmap: %v\n  with the table: %v", what, gotErr, wantErr)
		return
	}
	if gotErr != nil {
		for _, kind := range []error{aclmap.ErrUnmappable, aclmap.ErrNotRepresentable, aclmap.ErrInvalid, aclmap.ErrUnsupported, aclmap.ErrTooLarge} {
			if errors.Is(gotErr, kind) != errors.Is(wantErr, kind) {
				t.Errorf("%s:\n  with sidmap: %v\n  with the table: %v", what, gotErr, wantErr)
			}
		}
		return
	}
	if !bytes.Equal(got.ACL, want.ACL) || !bytes.Equal(got.DefaultACL, want.DefaultACL) ||
		got.Mode != want.Mode || got.Trivial != want.Trivial || got.Level != want.Level ||
		got.UID != want.UID || got.GID != want.GID || got.HasOwner != want.HasOwner || got.HasGroup != want.HasGroup ||
		got.Report.String() != want.Report.String() {
		t.Errorf("%s: sidmap and the table give two results\n  with sidmap: %x %x mode %o level %v owner %d/%v group %d/%v\n%v\n  with the table: %x %x mode %o level %v owner %d/%v group %d/%v\n%v",
			what,
			got.ACL, got.DefaultACL, got.Mode, got.Level, got.UID, got.HasOwner, got.GID, got.HasGroup, got.Report,
			want.ACL, want.DefaultACL, want.Mode, want.Level, want.UID, want.HasOwner, want.GID, want.HasGroup, want.Report)
	}
}

// world is the identities of a comparison: the host as sidmap sees it and
// the same as a table.
type world struct {
	h         *host
	table     *idmap.Table
	uids      []uint32 // the users the host knows
	gids      []uint32 // the groups the host knows
	userSIDs  []string
	groupSIDs []string
	// Ids and SIDs that nobody knows turn up in ACLs as well.
	strangeIDs  []uint32
	strangeSIDs []string
}

// oneFace makes a world where every SID is a user's or a group's and not
// both.
func oneFace(t *testing.T) world {
	t.Helper()
	w := world{h: newHost()}
	var entries []idmap.Entry
	for i := range uint32(6) {
		uid, sid := 1100+i, fmt.Sprintf("S-1-5-21-1-2-3-%d", 1100+i)
		w.h.user(uid, sid)
		entries = append(entries, idmap.Entry{Kind: aclmap.KindUser, ID: uid, SID: sid})
		w.uids, w.userSIDs = append(w.uids, uid), append(w.userSIDs, sid)
	}
	for i := range uint32(6) {
		gid, sid := 2000+i, fmt.Sprintf("S-1-5-21-1-2-3-%d", 2000+i)
		w.h.group(gid, sid)
		entries = append(entries, idmap.Entry{Kind: aclmap.KindGroup, ID: gid, SID: sid})
		w.gids, w.groupSIDs = append(w.gids, gid), append(w.groupSIDs, sid)
	}
	w.strangeIDs = []uint32{7001, 7002}
	w.strangeSIDs = []string{sidNone, "S-1-5-21-9-9-9-500"}
	var err error
	if w.table, err = idmap.NewTable(entries); err != nil {
		t.Fatal(err)
	}
	return w
}

var perms = [...]string{"---", "--x", "-w-", "-wx", "r--", "r-x", "rw-", "rwx"}

// randomPOSIX writes a POSIX ACL over the ids of a world, as text, and
// picks an owner and a group for the object. With strangers some of the ids
// are ones the host does not know.
func randomPOSIX(rng *rand.Rand, w world, dir, strangers bool) (text string, mode, uid, gid uint32) {
	var b strings.Builder
	write := func(prefix string) (m uint32) {
		owner, group, other := rng.IntN(8), rng.IntN(8), rng.IntN(8)
		fmt.Fprintf(&b, "%suser::%s,", prefix, perms[owner])
		named := 0
		name := func(tag string, known []uint32) {
			for _, id := range known {
				if rng.IntN(4) == 0 {
					fmt.Fprintf(&b, "%s%s:%d:%s,", prefix, tag, id, perms[rng.IntN(8)])
					named++
				}
			}
			if strangers && rng.IntN(8) == 0 {
				fmt.Fprintf(&b, "%s%s:%d:%s,", prefix, tag, w.strangeIDs[rng.IntN(len(w.strangeIDs))], perms[rng.IntN(8)])
				named++
			}
		}
		name("user", w.uids)
		fmt.Fprintf(&b, "%sgroup::%s,", prefix, perms[group])
		name("group", w.gids)
		mid := group
		if named > 0 || prefix != "" && rng.IntN(2) == 0 {
			mid = rng.IntN(8)
			fmt.Fprintf(&b, "%smask::%s,", prefix, perms[mid])
		}
		fmt.Fprintf(&b, "%sother::%s,", prefix, perms[other])
		return uint32(owner<<6 | mid<<3 | other)
	}
	mode = write("")
	if dir && rng.IntN(2) == 0 {
		write("default:")
	}
	uid, gid = w.uids[rng.IntN(len(w.uids))], w.gids[rng.IntN(len(w.gids))]
	if strangers && rng.IntN(16) == 0 {
		uid = w.strangeIDs[rng.IntN(len(w.strangeIDs))]
	}
	if strangers && rng.IntN(16) == 0 {
		gid = w.strangeIDs[rng.IntN(len(w.strangeIDs))]
	}
	return strings.TrimSuffix(b.String(), ","), mode, uid, gid
}

var rights = [...]string{"FA", "FR", "FW", "FX", "0x1200a9", "0x1301bf", "0x120089", "0x100116", "0x1f01ff", "0x40", "0x10000"}

// randomSDDL writes a security descriptor over the SIDs of a world. Most of
// the time a user owns it and a group is its group, and now and then it is
// the other way round or somebody the host does not know.
func randomSDDL(rng *rand.Rand, w world, dir bool) string {
	oneOf := func(list []string) string { return list[rng.IntN(len(list))] }
	pick := func(mostly, rarely []string) string {
		switch rng.IntN(12) {
		case 0:
			return oneOf(rarely)
		case 1:
			return oneOf(w.strangeSIDs)
		}
		return oneOf(mostly)
	}
	trustee := func() string {
		switch rng.IntN(10) {
		case 0:
			return "WD"
		case 1:
			return "BA"
		case 2:
			return "SY"
		case 3, 4, 5:
			return pick(w.userSIDs, w.groupSIDs)
		}
		return pick(w.groupSIDs, w.userSIDs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "O:%sG:%sD:", pick(w.userSIDs, w.groupSIDs), pick(w.groupSIDs, w.userSIDs))
	if rng.IntN(3) == 0 {
		b.WriteString("P")
	}
	for range rng.IntN(7) {
		kind, flags := "A", ""
		if rng.IntN(8) == 0 {
			kind = "D"
		}
		if dir {
			flags = [...]string{"", "OICI", "CI", "OI", "OICIIO", "CIIO"}[rng.IntN(6)]
		}
		fmt.Fprintf(&b, "(%s;%s;%s;;;%s)", kind, flags, rights[rng.IntN(len(rights))], trustee())
	}
	return b.String()
}

// The identity service of the host and a table of the same accounts are two
// ways to say who is who. Every translation has to come out the same with
// either: the same bytes, the same level, the same report, the same error.
func TestSameAsTheTable(t *testing.T) {
	sameAsTheTable(t, oneFace(t), 2026)
}

// sameAsTheTable translates generated ACLs of a world twice, with the host
// behind sidmap and with the table, and holds the two against each other.
func sameAsTheTable(t *testing.T, w world, seed uint64, opts ...sidmapresolver.Option) {
	rng := rand.New(rand.NewPCG(7, seed))
	numeric := aclmap.NFSv4
	numeric.NumericIDs = true
	unixSIDs := aclmap.SMB
	unixSIDs.UnixSIDs = true

	type pair struct {
		from, to aclmap.System
		policy   aclmap.Policy
	}
	pairs := []pair{
		{from: aclmap.POSIX, to: aclmap.SMB},
		{from: aclmap.POSIX, to: unixSIDs},
		{from: aclmap.SMB, to: aclmap.POSIX},
		{from: aclmap.SMB, to: aclmap.POSIX, policy: aclmap.Policy{Widen: aclmap.WidenImplicit | aclmap.WidenChildren}},
		{from: aclmap.SMB, to: numeric},
		{from: aclmap.SMB, to: aclmap.SMB},
	}
	n := 1500
	if testing.Short() {
		n = 150
	}
	for _, p := range pairs {
		name := fmt.Sprintf("%v to %v", p.from, p.to)
		if p.policy.Widen != 0 {
			name += ", widening"
		}
		t.Run(name, func(t *testing.T) {
			viaSidmap, err := aclmap.New(aclmap.Config{From: p.from, To: p.to, Policy: p.policy, Resolver: sidmapresolver.New(w.h, opts...), CacheSize: -1})
			if err != nil {
				t.Fatal(err)
			}
			viaTable, err := aclmap.New(aclmap.Config{From: p.from, To: p.to, Policy: p.policy, Resolver: w.table, CacheSize: -1})
			if err != nil {
				t.Fatal(err)
			}
			done, failed := 0, 0
			for range n {
				dir := rng.IntN(3) == 0
				var src aclmap.Source
				var text string
				if p.from.Model == aclmap.POSIX.Model {
					var mode, uid, gid uint32
					text, mode, uid, gid = randomPOSIX(rng, w, dir, true)
					src = posixSource(t, text, mode, uid, gid)
				} else {
					text = randomSDDL(rng, w, dir)
					src = sddlSource(t, text)
				}
				src.IsDir = dir
				got, gotErr := viaSidmap.Translate(context.Background(), src)
				want, wantErr := viaTable.Translate(context.Background(), src)
				same(t, text, got, want, gotErr, wantErr)
				if t.Failed() {
					return
				}
				if gotErr != nil {
					failed++
				} else {
					done++
				}
			}
			// A comparison of two refusals proves little.
			if done < n/2 {
				t.Errorf("only %d of %d translations gave a result", done, n)
			}
			t.Logf("%d translations compared, %d of them refusals", done+failed, failed)
		})
	}
}

// The worked example of the package: a POSIX ACL goes to Windows and comes
// back, and the SIDs come from the host.
func TestThereAndBack(t *testing.T) {
	h := newHost().user(1104, sidAlice).user(1105, sidBob).group(513, sidStaff).group(2001, sidEng)
	r := sidmapresolver.New(h)

	there := translator(t, aclmap.POSIX, aclmap.SMB, r)
	res, err := there.Translate(context.Background(),
		posixSource(t, "user::rw-,user:1105:r--,group::r--,group:2001:rw-,mask::rw-,other::---", 0o660, 1104, 513))
	if err != nil {
		t.Fatal(err)
	}
	// Bob may be in a group that writes. His own entry says he only
	// reads, so the write rights are denied to him first.
	const want = "O:" + sidAlice + "G:" + sidStaff + "D:P" +
		"(A;;0x16019f;;;" + sidAlice + ")" +
		"(D;;0x116;;;" + sidBob + ")" +
		"(A;;FR;;;" + sidBob + ")" +
		"(A;;FR;;;" + sidStaff + ")" +
		"(A;;0x12019f;;;" + sidEng + ")" +
		"(A;;0x120080;;;WD)"
	got := sddlOf(t, res)
	if got != want {
		t.Errorf("POSIX to SMB:\n got %s\nwant %s", got, want)
	}

	back := translator(t, aclmap.SMB, aclmap.POSIX, r)
	res2, err := back.Translate(context.Background(), aclmap.Source{ACL: res.ACL})
	if err != nil {
		t.Fatal(err)
	}
	if got := posixOf(t, res2); got != "user::rw-,user:1105:r--,group::r--,group:2001:rw-,mask::rw-,other::---" {
		t.Errorf("and back: got %s", got)
	}
	if !res2.HasOwner || res2.UID != 1104 || !res2.HasGroup || res2.GID != 513 {
		t.Errorf("and back: owner %d (%v), group %d (%v)", res2.UID, res2.HasOwner, res2.GID, res2.HasGroup)
	}
}

// What the package comment says of a SID that is a uid and a gid at once.
func TestSIDsWithTwoFaces(t *testing.T) {
	// Every SID has both faces here, as on a host whose identity mapping
	// gives each SID a uid and a gid of one number.
	h := newHost().both(21104, sidAlice).both(21105, sidBob).both(20513, sidStaff).both(22001, sidEng)
	kinds := directory(map[string]aclmap.Kind{
		sidAlice: aclmap.KindUser, sidBob: aclmap.KindUser,
		sidStaff: aclmap.KindGroup, sidEng: aclmap.KindGroup,
	})
	const entries = "user::rw-,user:21105:rw-,group::r--,group:22001:rw-,mask::rw-,other::---"
	modeOnly := posixSource(t, "user::rw-,group::r--,other::---", 0o640, 21104, 20513)
	withEntries := posixSource(t, entries, 0o660, 21104, 20513)
	unixSIDs := aclmap.SMB
	unixSIDs.UnixSIDs = true

	t.Run("toward Windows nothing can be named", func(t *testing.T) {
		for _, dest := range []aclmap.System{aclmap.SMB, unixSIDs} {
			for _, src := range []aclmap.Source{modeOnly, withEntries} {
				_, err := translator(t, aclmap.POSIX, dest, sidmapresolver.New(h)).Translate(context.Background(), src)
				if !errors.Is(err, aclmap.ErrUnmappable) {
					t.Errorf("got %v, want ErrUnmappable", err)
				}
			}
		}
		// The error says what is in the way.
		_, err := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(h)).Translate(context.Background(), modeOnly)
		if err == nil || !strings.Contains(err.Error(), sidAlice) || !strings.Contains(err.Error(), "group") {
			t.Errorf("the error does not say that the SID may be a group's: %v", err)
		}
	})

	t.Run("an owner that can be named, and entries that cannot", func(t *testing.T) {
		// Only the two named in the ACL have both faces.
		h := newHost().user(1104, sidAlice).group(513, sidStaff).both(21105, sidBob).both(22001, sidEng)
		res, err := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(h)).Translate(context.Background(),
			posixSource(t, entries, 0o660, 1104, 513))
		if err != nil {
			t.Fatal(err)
		}
		got := sddlOf(t, res)
		if strings.Contains(got, sidBob) || strings.Contains(got, sidEng) {
			t.Errorf("a SID with two faces was written: %s", got)
		}
		report := res.Report.String()
		for _, who := range []string{"uid:21105", "gid:22001"} {
			if !strings.Contains(report, "stricter principal-ambiguous") || !strings.Contains(report, "who="+who) {
				t.Errorf("the report does not say that %s was left out:\n%s", who, report)
			}
		}
		if res.Level != aclmap.Conservative {
			t.Errorf("level %v, want conservative", res.Level)
		}

		// An entry that holds its user back cannot be left out: without
		// it the user would get what a group gives. The copy fails.
		_, err = translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(h)).Translate(context.Background(),
			posixSource(t, "user::rw-,user:21105:r--,group::r--,group:22001:rw-,mask::rw-,other::---", 0o660, 1104, 513))
		if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(err.Error(), "uid:21105 limits that user") {
			t.Errorf("got %v", err)
		}
	})

	t.Run("toward Windows with a directory that knows", func(t *testing.T) {
		table, err := idmap.NewTable([]idmap.Entry{
			{Kind: aclmap.KindUser, ID: 21104, SID: sidAlice}, {Kind: aclmap.KindUser, ID: 21105, SID: sidBob},
			{Kind: aclmap.KindGroup, ID: 20513, SID: sidStaff}, {Kind: aclmap.KindGroup, ID: 22001, SID: sidEng},
		})
		if err != nil {
			t.Fatal(err)
		}
		r := sidmapresolver.New(h, sidmapresolver.WithKindOf(kinds))
		for _, src := range []aclmap.Source{modeOnly, withEntries} {
			got, gotErr := translator(t, aclmap.POSIX, aclmap.SMB, r).Translate(context.Background(), src)
			want, wantErr := translator(t, aclmap.POSIX, aclmap.SMB, table).Translate(context.Background(), src)
			if gotErr != nil {
				t.Fatal(gotErr)
			}
			same(t, "with a directory", got, want, gotErr, wantErr)
		}
		res, err := translator(t, aclmap.POSIX, aclmap.SMB, r).Translate(context.Background(), withEntries)
		if err != nil {
			t.Fatal(err)
		}
		const want = "O:" + sidAlice + "G:" + sidStaff + "D:P" +
			"(A;;0x16019f;;;" + sidAlice + ")(A;;0x12019f;;;" + sidBob + ")(A;;FR;;;" + sidStaff + ")" +
			"(A;;0x12019f;;;" + sidEng + ")(A;;0x120080;;;WD)"
		if got := sddlOf(t, res); got != want {
			t.Errorf("got %s\nwant %s", got, want)
		}
	})

	t.Run("a directory that calls a group a user is believed", func(t *testing.T) {
		// This is why the answer has to come from the directory: the
		// gid of the group gets no SID then, and the uid does.
		wrong := directory(map[string]aclmap.Kind{sidAlice: aclmap.KindUser, sidStaff: aclmap.KindUser})
		_, err := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(h, sidmapresolver.WithKindOf(wrong))).
			Translate(context.Background(), modeOnly)
		if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(err.Error(), "owning group") {
			t.Errorf("got %v", err)
		}
	})

	t.Run("toward ids a SID gets both", func(t *testing.T) {
		src := sddlSource(t, "O:"+sidAlice+"G:"+sidStaff+"D:P(A;;FA;;;"+sidAlice+")(A;;FR;;;"+sidStaff+")(A;;0x1301bf;;;"+sidEng+")")
		res, err := translator(t, aclmap.SMB, aclmap.POSIX, sidmapresolver.New(h)).Translate(context.Background(), src)
		if err != nil {
			t.Fatal(err)
		}
		if !res.HasOwner || res.UID != 21104 || !res.HasGroup || res.GID != 20513 {
			t.Errorf("owner %d (%v), group %d (%v)", res.UID, res.HasOwner, res.GID, res.HasGroup)
		}
		const want = "user::rwx,user:20513:r--,user:22001:rwx,group::r--,group:21104:rwx,group:22001:rwx,mask::rwx,other::---"
		if got := posixOf(t, res); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	})

	t.Run("toward ids with a directory that knows", func(t *testing.T) {
		src := sddlSource(t, "O:"+sidAlice+"G:"+sidStaff+"D:P(A;;FA;;;"+sidAlice+")(A;;FR;;;"+sidStaff+")(A;;0x1301bf;;;"+sidEng+")")
		r := sidmapresolver.New(h, sidmapresolver.WithKindOf(kinds))
		res, err := translator(t, aclmap.SMB, aclmap.POSIX, r).Translate(context.Background(), src)
		if err != nil {
			t.Fatal(err)
		}
		// A user is no group any more. A group keeps the uid the host
		// gives it.
		const want = "user::rwx,user:20513:r--,user:22001:rwx,group::r--,group:22001:rwx,mask::rwx,other::---"
		if got := posixOf(t, res); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	})
}

// A gid that has the SID of a user, as the private group of a user can,
// gets no SID of its own.
func TestGroupWithTheSIDOfAUser(t *testing.T) {
	h := newHost().user(1104, sidAlice).privateGroup(1104, sidAlice).group(513, sidStaff)
	r := sidmapresolver.New(h)

	// As the owning group it fails the translation.
	_, err := translator(t, aclmap.POSIX, aclmap.SMB, r).Translate(context.Background(),
		posixSource(t, "user::rw-,group::r--,other::---", 0o640, 1104, 1104))
	if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(err.Error(), "owning group gid:1104") {
		t.Errorf("got %v", err)
	}

	// The same at a destination that knows the SIDs Samba makes of ids:
	// the host has said which SID the gid is there, and it is a user's.
	unixSIDs := aclmap.SMB
	unixSIDs.UnixSIDs = true
	_, err = translator(t, aclmap.POSIX, unixSIDs, r).Translate(context.Background(),
		posixSource(t, "user::rw-,group::r--,other::---", 0o640, 1104, 1104))
	if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(err.Error(), "owning group") || !strings.Contains(err.Error(), sidAlice) {
		t.Errorf("got %v", err)
	}

	// As a named group its entry is left out, and the report says so.
	res, err := translator(t, aclmap.POSIX, aclmap.SMB, r).Translate(context.Background(),
		posixSource(t, "user::rw-,group::r--,group:1104:rw-,mask::rw-,other::---", 0o660, 1104, 513))
	if err != nil {
		t.Fatal(err)
	}
	if got := sddlOf(t, res); strings.Count(got, sidAlice) != 2 { // the owner and the owner's entry
		t.Errorf("got %s", got)
	}
	if report := res.Report.String(); !strings.Contains(report, "who=gid:1104") {
		t.Errorf("the report does not name the group:\n%s", report)
	}
}

// What a copy costs the identity service does not grow with the number of
// files. The translator asks once per distinct ACL, and with the cache of
// sidmap in front the service is asked once per principal and direction.
func TestWhatACopyAsksTheHost(t *testing.T) {
	const files, kinds = 200_000, 40
	build := func() (*host, []aclmap.Source) {
		w := oneFace(t)
		rng := rand.New(rand.NewPCG(1, 1))
		var distinct []aclmap.Source
		for len(distinct) < kinds {
			text, mode, uid, gid := randomPOSIX(rng, w, false, false)
			distinct = append(distinct, posixSource(t, text, mode, uid, gid))
		}
		return w.h, distinct
	}
	run := func(ids sidmap.Resolver, distinct []aclmap.Source) {
		tr := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(ids))
		for i := range files {
			if _, err := tr.Translate(context.Background(), distinct[i%len(distinct)]); err != nil {
				t.Fatal(err)
			}
		}
	}

	h, distinct := build()
	run(h, distinct)
	bare := h.questions()

	h, distinct = build()
	run(sidmap.WithCache(h, time.Hour, time.Hour), distinct)
	cached := h.questions()

	// Six users and six groups: twelve questions for a SID, and twelve
	// for what the SID that came back is.
	if cached != 24 {
		t.Errorf("with the cache of sidmap the host was asked %d times, want 24", cached)
	}
	// Without it every distinct ACL asks for its own principals, two
	// questions each, and no file after the first of its kind asks
	// anything.
	if bare <= cached || bare > kinds*2*12 {
		t.Errorf("without a cache the host was asked %d times for %d distinct ACLs", bare, kinds)
	}
	t.Logf("%d files, %d distinct ACLs: %d questions to the host, %d with sidmap.WithCache", files, kinds, bare, cached)
}

// A service that fails on one question has not said "nobody by that id",
// whichever question it is (M2): the first about a gid, the second about a
// gid, which asks what its SID names, or the one that asks whether a gid is
// the private group of a user. Each is tried with every earlier question
// answered, so that it is this one that decides.
func TestServiceFailsOnOneQuestion(t *testing.T) {
	gone := fmt.Errorf("%w: sssd: connection reset", sidmap.ErrUnavailable)
	for _, c := range []struct {
		name     string
		host     *host
		opts     []sidmapresolver.Option
		from, to aclmap.System
		src      func(t *testing.T) aclmap.Source
		question string
	}{
		{"the SID of a gid", newHost().user(1104, sidAlice).group(513, sidStaff), nil, aclmap.POSIX, aclmap.SMB,
			func(t *testing.T) aclmap.Source {
				return posixSource(t, "user::rw-,group::r--,other::---", 0o640, 1104, 513)
			},
			"sid of " + sidmap.GID(513).String()},
		{"what the SID of a gid names", newHost().user(1104, sidAlice).group(513, sidStaff), nil, aclmap.POSIX, aclmap.SMB,
			func(t *testing.T) aclmap.Source {
				return posixSource(t, "user::rw-,group::r--,other::---", 0o640, 1104, 513)
			},
			"id of " + sidStaff},
		{"the SID of a gid an entry names", newHost().user(1104, sidAlice).group(513, sidStaff).group(2001, sidEng), nil, aclmap.POSIX, aclmap.SMB,
			func(t *testing.T) aclmap.Source {
				return posixSource(t, "user::rw-,group::r--,group:2001:rw-,mask::rw-,other::---", 0o660, 1104, 513)
			},
			"sid of " + sidmap.GID(2001).String()},
		{"whether a gid is a private group", privateHost(), []sidmapresolver.Option{sidmapresolver.WithPrivateGroups()}, aclmap.SMB, aclmap.POSIX,
			func(t *testing.T) aclmap.Source {
				return sddlSource(t, "O:"+sidAlice+"G:"+sidAlice+"D:P(A;;FA;;;"+sidAlice+")")
			},
			"sid of " + sidmap.GID(1104).String()},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := translator(t, c.from, c.to, sidmapresolver.New(c.host, c.opts...))
			src := c.src(t)
			// With the service up the file translates, and the question
			// is one that is asked.
			if _, err := tr.Translate(context.Background(), src); err != nil {
				t.Fatalf("with the service up: %v", err)
			}
			if !slices.Contains(c.host.asked, c.question) {
				t.Fatalf("%q was not asked: %v", c.question, c.host.asked)
			}
			// The question fails once, and is answered when it is asked
			// again: a failure that is swallowed would then leave no
			// trace but a result that is wrong.
			tr = translator(t, c.from, c.to, sidmapresolver.New(c.host, c.opts...))
			failed := false
			c.host.failOn = func(q string) error {
				if q == c.question && !failed {
					failed = true
					return gone
				}
				return nil
			}
			res, err := tr.Translate(context.Background(), src)
			if !errors.Is(err, aclmap.ErrUnavailable) || !errors.Is(err, gone) {
				t.Fatalf("with %q failing: level %v, report\n%v\nerror %v", c.question, res.Level, res.Report, err)
			}
		})
	}
}

// A host with private groups, as SSSD presents one: the SID of a user is a
// uid and a gid of one number, the gid of that number has the SID of the
// user, and a group is a group.
func privateHost() *host {
	return newHost().both(1104, sidAlice).both(1105, sidBob).group(513, sidStaff).group(2001, sidEng)
}

const (
	sidCarol = "S-1-5-21-1-2-3-1200"
	sidDave  = "S-1-5-21-1-2-3-1300"
)

func private(p aclmap.Principal) aclmap.Mapping {
	return aclmap.Mapping{To: p, OK: true, PrivateGroup: true}
}

// TestPrivateGroupAnswers: with WithPrivateGroups a SID that is both is a
// user's, and the gid of its number is the private group of that user where
// the host gives that gid the same SID, and only there.
func TestPrivateGroupAnswers(t *testing.T) {
	h := privateHost()
	// Carol is a user of such a domain whose group is another: the host
	// has no SID for the gid of her number. Dave is one too, and the gid
	// of his number is a local group the host knows nothing of.
	h.sidOfUID[1200], h.idOfSID[sidCarol] = sidCarol, sidmap.ID{Kind: sidmap.Both, ID: 1200}
	h.sidOfUID[1300], h.idOfSID[sidDave] = sidDave, sidmap.ID{Kind: sidmap.Both, ID: 1300}
	r := sidmapresolver.New(h, sidmapresolver.WithPrivateGroups())

	user := func(sid string) aclmap.Principal { return sidAs(aclmap.KindUser, sid) }
	for _, c := range []struct {
		name string
		ns   aclmap.Namespace
		ask  aclmap.Principal
		want aclmap.Mapping
	}{
		// To SIDs. Nothing is said of the SID of a uid: the translator
		// asks about it the other way round.
		{"a uid", aclmap.NSSID, aclmap.UID(1104), to(sidAs(aclmap.KindUnknown, sidAlice))},
		{"the gid of that number", aclmap.NSSID, aclmap.GID(1104), private(user(sidAlice))},
		{"a group", aclmap.NSSID, aclmap.GID(513), to(sidAs(aclmap.KindGroup, sidStaff))},
		{"a gid the host has no SID for", aclmap.NSSID, aclmap.GID(1200), none()},
		{"a gid that is only the number of a user", aclmap.NSSID, aclmap.GID(1300), none()},
		{"a uid the host does not know", aclmap.NSSID, aclmap.UID(4242), none()},

		// To ids.
		{"the SID as a user", aclmap.NSUnix, user(sidAlice), to(aclmap.UID(1104))},
		{"the SID as a group", aclmap.NSUnix, sidAs(aclmap.KindGroup, sidAlice), private(aclmap.GID(1104))},
		{"the SID, kind not said", aclmap.NSUnix, sidAs(aclmap.KindUnknown, sidAlice), to(aclmap.UID(1104))},
		{"a group's SID as a group", aclmap.NSUnix, sidAs(aclmap.KindGroup, sidStaff), to(aclmap.GID(513))},
		{"a group's SID as a user", aclmap.NSUnix, user(sidStaff), none()},
		{"a user without a private group, as a user", aclmap.NSUnix, user(sidCarol), to(aclmap.UID(1200))},
		{"a user without a private group, as a group", aclmap.NSUnix, sidAs(aclmap.KindGroup, sidCarol), none()},
		{"a user whose number is a local group's, as a group", aclmap.NSUnix, sidAs(aclmap.KindGroup, sidDave), none()},
	} {
		if got := ask(t, r, c.ns, c.ask); got != c.want {
			t.Errorf("%s: %v to %v: got %+v, want %+v", c.name, c.ask, c.ns, got, c.want)
		}
	}

	// Without the option the same host is one whose SIDs have two faces,
	// and nothing is called private.
	plain := sidmapresolver.New(h)
	if got := ask(t, plain, aclmap.NSSID, aclmap.GID(1104)); got != to(sidAs(aclmap.KindUnknown, sidAlice)) {
		t.Errorf("without the option: %+v", got)
	}
	if got := ask(t, plain, aclmap.NSUnix, sidAs(aclmap.KindGroup, sidAlice)); got != to(aclmap.GID(1104)) {
		t.Errorf("without the option: %+v", got)
	}

	// The option takes the place of WithKindOf: nothing is left to ask it.
	asked := false
	both := sidmapresolver.New(h, sidmapresolver.WithPrivateGroups(), sidmapresolver.WithKindOf(func(context.Context, string) (aclmap.Kind, error) {
		asked = true
		return aclmap.KindGroup, nil
	}))
	if got := ask(t, both, aclmap.NSSID, aclmap.GID(1104)); got != private(user(sidAlice)) || asked {
		t.Errorf("with both options: %+v, WithKindOf asked: %v", got, asked)
	}
}

// TestPrivateGroupsThereAndBack is the file of a home directory on such a
// host: it belongs to alice and to the group alice. At a Windows destination
// it has her SID as owner and as group, and it comes back as her uid and
// her gid.
func TestPrivateGroupsThereAndBack(t *testing.T) {
	h := privateHost()
	r := sidmapresolver.New(h, sidmapresolver.WithPrivateGroups())
	there := translator(t, aclmap.POSIX, aclmap.SMB, r)
	back := translator(t, aclmap.SMB, aclmap.POSIX, r)

	for _, c := range []struct {
		acl      string
		mode     uint32
		want     string
		wantBack string
		backMode uint32
	}{
		{
			acl: "user::rw-,group::r--,other::r--", mode: 0o644,
			want:     "O:" + sidAlice + "G:" + sidAlice + "D:P(A;;0x16019f;;;" + sidAlice + ")(A;;FR;;;" + sidAlice + ")(A;;FR;;;WD)",
			wantBack: "user::rw-,group::r--,other::r--", backMode: 0o644,
		},
		{
			// Bob reads, the engineers write. Bob may be an engineer,
			// so what his entry lacks is denied to him first.
			acl: "user::rw-,user:1105:r--,group::r--,group:2001:rw-,mask::rw-,other::---", mode: 0o660,
			want: "O:" + sidAlice + "G:" + sidAlice + "D:P(A;;0x16019f;;;" + sidAlice + ")" +
				"(D;;0x116;;;" + sidBob + ")(A;;FR;;;" + sidBob + ")" +
				"(A;;FR;;;" + sidAlice + ")(A;;0x12019f;;;" + sidEng + ")(A;;0x120080;;;WD)",
			wantBack: "user::rw-,user:1105:r--,group::---,group:2001:rw-,mask::rw-,other::---", backMode: 0o660,
		},
	} {
		res, err := there.Translate(context.Background(), posixSource(t, c.acl, c.mode, 1104, 1104))
		if err != nil {
			t.Fatalf("%s: %v", c.acl, err)
		}
		if got := sddlOf(t, res); got != c.want || res.Level != aclmap.Equivalent {
			t.Errorf("%s to SMB, level %v:\n got %s\nwant %s", c.acl, res.Level, got, c.want)
		}
		res2, err := back.Translate(context.Background(), aclmap.Source{ACL: res.ACL})
		if err != nil {
			t.Fatalf("%s, back: %v", c.acl, err)
		}
		if got := posixOf(t, res2); got != c.wantBack || res2.Mode != c.backMode || res2.UID != 1104 || res2.GID != 1104 || !res2.HasOwner || !res2.HasGroup {
			t.Errorf("%s came back as %s, mode %04o, for %d:%d\nwant %s, mode %04o, for 1104:1104", c.acl, got, res2.Mode, res2.UID, res2.GID, c.wantBack, c.backMode)
		}
	}

	// Without the option the same file cannot be named at a Windows
	// destination: the SID has two faces, and it is used for neither.
	plain := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(h))
	if _, err := plain.Translate(context.Background(), posixSource(t, "user::rw-,group::r--,other::r--", 0o644, 1104, 1104)); !errors.Is(err, aclmap.ErrUnmappable) {
		t.Errorf("without the option: %v, want ErrUnmappable", err)
	}
}

// TestNumberAloneIsNoPrivateGroup: a gid is the private group of a user only
// on the word of the host. A local group that happens to have the number of
// a user of the domain is not that user's, and what its entries give must
// not arrive under the SID of that user.
func TestNumberAloneIsNoPrivateGroup(t *testing.T) {
	h := privateHost()
	h.sidOfUID[1300], h.idOfSID[sidDave] = sidDave, sidmap.ID{Kind: sidmap.Both, ID: 1300}
	r := sidmapresolver.New(h, sidmapresolver.WithPrivateGroups())
	tr := translator(t, aclmap.POSIX, aclmap.SMB, r)

	// As the group of the file it has no SID, and the file is refused.
	_, err := tr.Translate(context.Background(), posixSource(t, "user::rw-,group::rw-,other::---", 0o660, 1104, 1300))
	if !errors.Is(err, aclmap.ErrUnmappable) {
		t.Fatalf("a file of the local group 1300: %v, want ErrUnmappable", err)
	}
	// As a group the ACL names, its entry is left out and reported, and
	// nothing is written for dave.
	res, err := tr.Translate(context.Background(), posixSource(t, "user::rw-,group::r--,group:1300:rw-,mask::rw-,other::---", 0o660, 1104, 1104))
	if err != nil {
		t.Fatal(err)
	}
	if got := sddlOf(t, res); res.Level != aclmap.Conservative || !res.Report.Has(aclmap.PrincipalUnmapped) || containsSID(got, sidDave) {
		t.Errorf("level %v, report:\n%v\n%s", res.Level, res.Report, got)
	}
}

func containsSID(sddl, sid string) bool {
	for i := 0; i+len(sid) <= len(sddl); i++ {
		if sddl[i:i+len(sid)] == sid && (i+len(sid) == len(sddl) || sddl[i+len(sid)] < '0' || sddl[i+len(sid)] > '9') {
			return true
		}
	}
	return false
}

// privateWorld is a host with private groups and the same accounts as a
// table: every user has a private group of its own number, and there are
// ordinary groups beside them.
func privateWorld(t *testing.T) world {
	t.Helper()
	w := world{h: newHost()}
	var entries []idmap.Entry
	for i := range uint32(6) {
		uid, sid := 1100+i, fmt.Sprintf("S-1-5-21-1-2-3-%d", 1100+i)
		w.h.both(uid, sid)
		entries = append(entries,
			idmap.Entry{Kind: aclmap.KindUser, ID: uid, SID: sid},
			idmap.Entry{Kind: aclmap.KindGroup, ID: uid, SID: sid, Private: true})
		w.uids, w.userSIDs = append(w.uids, uid), append(w.userSIDs, sid)
		// The private groups are groups of the ACLs like any other.
		w.gids = append(w.gids, uid)
	}
	for i := range uint32(4) {
		gid, sid := 2000+i, fmt.Sprintf("S-1-5-21-1-2-3-%d", 2000+i)
		w.h.group(gid, sid)
		entries = append(entries, idmap.Entry{Kind: aclmap.KindGroup, ID: gid, SID: sid})
		w.gids, w.groupSIDs = append(w.gids, gid), append(w.groupSIDs, sid)
	}
	w.strangeIDs = []uint32{7001, 7002}
	w.strangeSIDs = []string{sidNone, "S-1-5-21-9-9-9-500"}
	var err error
	if w.table, err = idmap.NewTable(entries); err != nil {
		t.Fatal(err)
	}
	return w
}

// TestPrivateGroupsSameAsTheTable: the host behind sidmap with
// WithPrivateGroups and a table that lists the private groups say the same
// thing, and every translation comes out the same with either.
func TestPrivateGroupsSameAsTheTable(t *testing.T) {
	sameAsTheTable(t, privateWorld(t), 2027, sidmapresolver.WithPrivateGroups())
}

// TestPrivateGroupsWhatACopyAsks counts the questions a copy puts to the
// host when its users have private groups.
func TestPrivateGroupsWhatACopyAsks(t *testing.T) {
	h := privateHost()
	cached := sidmap.WithCache(h, time.Minute, time.Minute)
	tr := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(cached, sidmapresolver.WithPrivateGroups()))
	acls := []string{
		"user::rw-,group::r--,other::r--",
		"user::rw-,group::rw-,other::---",
		"user::rwx,user:1105:r-x,group::r-x,group:2001:rwx,mask::rwx,other::---",
		"user::rw-,group::r--,group:513:r--,mask::r--,other::---",
	}
	for i := range 40000 {
		acl := acls[i%len(acls)]
		if _, err := tr.Translate(context.Background(), posixSource(t, acl, 0o644, 1104, 1104)); err != nil {
			t.Fatal(err)
		}
	}
	// Alice, her group, bob, and two groups: the SID of each and what
	// each SID is, and for bob, whose SID is asked about as a group,
	// whether the gid of his number is his. Nothing is asked twice.
	if got := h.questions(); got != 10 {
		t.Errorf("%d questions to the host for 40,000 files with 4 ACLs, want 10:\n%v", got, h.asked)
	}
}

// A gid is the private group of a user only where the host says both
// things: the SID of the user has that number, and the gid has that SID
// (M5). One of the two is not enough.
func TestPrivateGroupNeedsBothAnswers(t *testing.T) {
	// The gid 2222 goes by the SID of alice, whose number is 1104: a
	// second group with her SID, and not her private group.
	t.Run("a gid with the SID of a user of another number", func(t *testing.T) {
		h := privateHost().privateGroup(2222, sidAlice)
		tr := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(h, sidmapresolver.WithPrivateGroups()))
		res, err := tr.Translate(context.Background(), posixSource(t, "user::rw-,group::r--,group:2222:rw-,mask::rw-,other::---", 0o660, 1105, 513))
		if err != nil {
			t.Fatal(err)
		}
		if got := sddlOf(t, res); res.Level != aclmap.Conservative || containsSID(got, sidAlice) {
			t.Errorf("level %v, report:\n%v\n%s", res.Level, res.Report, got)
		}
		// In a file of alice's the SID is written once, for her. On
		// such a host it is a user's and no group's, the adapter says
		// so in its answer for the gid, and she does not lose it for
		// the gid.
		res, err = tr.Translate(context.Background(), posixSource(t, "user::rw-,group::r--,group:2222:rw-,mask::rw-,other::---", 0o660, 1104, 513))
		if err != nil {
			t.Fatal(err)
		}
		if got := sddlOf(t, res); res.Level != aclmap.Conservative || strings.Count(got, sidAlice) != 2 || !strings.HasPrefix(got, "O:"+sidAlice+"G:"+sidStaff) {
			t.Errorf("a file of alice: level %v, report:\n%v\n%s", res.Level, res.Report, got)
		}
	})
	// The number of alice is also the gid of a group with a SID of its
	// own. Her SID as a group is then no group at all.
	t.Run("a gid of the number of a user, with a SID of its own", func(t *testing.T) {
		h := privateHost()
		h.sidOfGID[1104], h.idOfSID[sidCarol] = sidCarol, sidmap.GID(1104)
		tr := translator(t, aclmap.SMB, aclmap.POSIX, sidmapresolver.New(h, sidmapresolver.WithPrivateGroups()))
		res, err := tr.Translate(context.Background(), sddlSource(t, "O:"+sidAlice+"G:"+sidAlice+"D:P(A;;FA;;;"+sidAlice+")"))
		if !errors.Is(err, aclmap.ErrUnmappable) {
			t.Errorf("the group of the file came out as gid %d (has group: %v), error %v; want ErrUnmappable", res.GID, res.HasGroup, err)
		}
	})
}

// TestAgainstSSSD runs translations with sidmap's own SSSD client, over a
// socket, against the stand-in for SSSD that sidmap ships for tests. The
// other tests of this package answer from memory; this one goes the whole
// way a copy goes, short of a real SSSD.
func TestAgainstSSSD(t *testing.T) {
	fake := sidmaptest.NewSSSD(t)
	fake.AddUser(1104, sidAlice)
	fake.AddUser(1105, sidBob)
	fake.AddGroup(513, sidStaff)
	fake.AddGroup(2001, sidEng)
	ids, err := sidmap.NewSSSD(sidmap.WithSSSDSocket(fake.Socket), sidmap.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer ids.Close()
	r := sidmapresolver.New(ids)

	there := translator(t, aclmap.POSIX, aclmap.SMB, r)
	const acl = "user::rw-,user:1105:r--,group::r--,group:2001:rw-,mask::rw-,other::---"
	res, err := there.Translate(context.Background(), posixSource(t, acl, 0o660, 1104, 513))
	if err != nil {
		t.Fatal(err)
	}
	const want = "O:" + sidAlice + "G:" + sidStaff + "D:P" +
		"(A;;0x16019f;;;" + sidAlice + ")" +
		"(D;;0x116;;;" + sidBob + ")" +
		"(A;;FR;;;" + sidBob + ")" +
		"(A;;FR;;;" + sidStaff + ")" +
		"(A;;0x12019f;;;" + sidEng + ")" +
		"(A;;0x120080;;;WD)"
	if got := sddlOf(t, res); got != want || res.Level != aclmap.Equivalent {
		t.Errorf("POSIX to SMB, level %v:\n got %s\nwant %s", res.Level, got, want)
	}
	// Two users and two groups: the SID of each, what the SID of each
	// group names, and whether the SID of each user is a group's as well.
	first := fake.Requests()
	if first != 8 {
		t.Errorf("%d requests to SSSD for the first translation, want 8", first)
	}
	// The same ACL again costs nothing: the translator has it.
	for range 100 {
		if _, err := there.Translate(context.Background(), posixSource(t, acl, 0o660, 1104, 513)); err != nil {
			t.Fatal(err)
		}
	}
	if got := fake.Requests(); got != first {
		t.Errorf("%d more requests for 100 files with the same ACL", got-first)
	}

	back := translator(t, aclmap.SMB, aclmap.POSIX, r)
	res2, err := back.Translate(context.Background(), aclmap.Source{ACL: res.ACL})
	if err != nil {
		t.Fatal(err)
	}
	if got := posixOf(t, res2); got != acl || res2.UID != 1104 || res2.GID != 513 || !res2.HasOwner || !res2.HasGroup || res2.Mode != 0o660 {
		t.Errorf("came back as %s, mode %04o, for %d:%d", got, res2.Mode, res2.UID, res2.GID)
	}

	// An id SSSD does not know: the entry of that user only gives, so it
	// is left out and reported.
	res, err = there.Translate(context.Background(), posixSource(t, "user::rw-,user:4242:rw-,group::rw-,mask::rw-,other::---", 0o660, 1104, 513))
	if err != nil {
		t.Fatal(err)
	}
	if res.Level != aclmap.Conservative || !res.Report.Has(aclmap.PrincipalUnmapped) {
		t.Errorf("an unknown uid: level %v\n%v", res.Level, res.Report)
	}

	// A gid that SSSD gives the SID of a user. SSSD says of that SID that
	// it is a user's, so an entry for the group is not written for it,
	// and a file of that group is refused.
	fake.AddGroup(3000, sidBob)
	_, err = there.Translate(context.Background(), posixSource(t, "user::rw-,group::r--,other::---", 0o640, 1104, 3000))
	if !errors.Is(err, aclmap.ErrUnmappable) {
		t.Errorf("a group with the SID of a user: %v, want ErrUnmappable", err)
	}

	// SSSD stops. A translation that needs it fails, and says that the
	// service could not be asked. One that the translator has already
	// done still comes from its cache.
	fake.Stop()
	_, err = there.Translate(context.Background(), posixSource(t, "user::rwx,group::r-x,group:2001:rwx,mask::rwx,other::---", 0o770, 1105, 513))
	if !errors.Is(err, aclmap.ErrUnavailable) {
		t.Errorf("with SSSD stopped: %v, want ErrUnavailable", err)
	}
	if _, err := there.Translate(context.Background(), posixSource(t, acl, 0o660, 1104, 513)); err != nil {
		t.Errorf("an ACL that was translated before, with SSSD stopped: %v", err)
	}
}

// TestLocalAccounts: a directory has no SID for root or for a local group.
// A table behind the adapter says which SIDs they get, and the chain of
// the two carries a file of root there and back.
func TestLocalAccounts(t *testing.T) {
	fake := sidmaptest.NewSSSD(t)
	fake.AddUser(1104, sidAlice)
	fake.AddGroup(513, sidStaff)
	host, err := sidmap.NewSSSD(sidmap.WithSSSDSocket(fake.Socket), sidmap.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	const admin, admins = "S-1-5-21-1-2-3-500", "S-1-5-32-544"
	local, err := idmap.ParseTable(strings.NewReader(`
		u0  -  ` + admin + `
		g0  -  ` + admins + `
	`))
	if err != nil {
		t.Fatal(err)
	}
	const acl = "user::rw-,user:1104:r--,group::r--,mask::r--,other::---"

	// The host alone: root owns the file and has no SID.
	alone := translator(t, aclmap.POSIX, aclmap.SMB, sidmapresolver.New(host))
	if _, err := alone.Translate(context.Background(), posixSource(t, acl, 0o640, 0, 0)); !errors.Is(err, aclmap.ErrUnmappable) {
		t.Errorf("a file of root, with the host alone: %v, want ErrUnmappable", err)
	}
	// An entry for root on somebody else's file is left out and reported.
	res, err := alone.Translate(context.Background(), posixSource(t, "user::rw-,user:0:rw-,group::r--,mask::rw-,other::---", 0o660, 1104, 513))
	if err != nil {
		t.Fatal(err)
	}
	if res.Level != aclmap.Conservative || !res.Report.Has(aclmap.PrincipalUnmapped) || strings.Contains(sddlOf(t, res), admin) {
		t.Errorf("an entry for root, with the host alone: level %v\n%s\n%v", res.Level, sddlOf(t, res), res.Report)
	}

	// The host first, then the table.
	both := idmap.Chain{sidmapresolver.New(host), local}
	there := translator(t, aclmap.POSIX, aclmap.SMB, both)
	res, err = there.Translate(context.Background(), posixSource(t, acl, 0o640, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	// SDDL writes the administrators of the machine, S-1-5-32-544, as BA.
	const want = "O:" + admin + "G:BAD:P" +
		"(A;;0x16019f;;;" + admin + ")" +
		"(A;;FR;;;" + sidAlice + ")" +
		"(A;;FR;;;BA)" +
		"(A;;0x120080;;;WD)"
	if got := sddlOf(t, res); got != want || res.Level != aclmap.Equivalent {
		t.Errorf("a file of root, level %v:\n got %s\nwant %s\n%v", res.Level, got, want, res.Report)
	}
	back := translator(t, aclmap.SMB, aclmap.POSIX, both)
	res2, err := back.Translate(context.Background(), aclmap.Source{ACL: res.ACL})
	if err != nil {
		t.Fatal(err)
	}
	if got := posixOf(t, res2); got != acl || res2.UID != 0 || res2.GID != 0 || !res2.HasOwner || !res2.HasGroup || res2.Mode != 0o640 {
		t.Errorf("came back as %s, mode %04o, for %d:%d", got, res2.Mode, res2.UID, res2.GID)
	}
}
