package aclmap_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/aclmaptest"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
)

// bothWays is a resolver for a world in which one SID is a user and a group:
// the group has no SID of its own and goes by that of the user.
type bothWays struct {
	inner             aclmap.Resolver
	userSID, groupSID string // groupSID is the one the group gave up
}

func (b bothWays) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	q := slices.Clone(in)
	for i, p := range q {
		if p.NS != aclmap.NSSID {
			continue
		}
		switch {
		case p.Name == b.groupSID:
			q[i] = aclmap.Principal{} // nobody has that SID any more
		case p.Name == b.userSID && p.Kind == aclmap.KindGroup:
			q[i].Name = b.groupSID
		}
	}
	if err := b.inner.Resolve(ctx, to, q, out); err != nil {
		return err
	}
	for i := range out {
		if q[i].IsZero() {
			out[i] = aclmap.Mapping{}
		}
		if out[i].OK && out[i].To.NS == aclmap.NSSID && out[i].To.Name == b.groupSID {
			out[i].To.Name = b.userSID
		}
		// The SID is both, so the answer cannot say which it is.
		if out[i].OK && out[i].To.NS == aclmap.NSSID && out[i].To.Name == b.userSID {
			out[i].To.Kind = aclmap.KindUnknown
		}
	}
	return nil
}

// sameSID returns the world as it is when the group gid goes by the SID of
// the user uid, and a resolver that knows it so. Whoever is in the group
// holds that SID, as the user does.
func (w *world) sameSID(gid, uid uint32) (*world, aclmap.Resolver) {
	user, group := w.sids[aclmap.UID(uid)], w.sids[aclmap.GID(gid)]
	out := *w
	out.sids = make(map[aclmap.Principal]ntsd.SID, len(w.sids))
	for p, sid := range w.sids {
		out.sids[p] = sid
	}
	out.sids[aclmap.GID(gid)] = user
	swap := func(list []aclmaptest.Requester) []aclmaptest.Requester {
		list = slices.Clone(list)
		for i := range list {
			list[i].GroupSIDs = slices.Clone(list[i].GroupSIDs)
			for j, sid := range list[i].GroupSIDs {
				if sid == group {
					list[i].GroupSIDs[j] = user
				}
			}
		}
		return list
	}
	out.requesters, out.everyone = swap(w.requesters), swap(w.everyone)
	return &out, bothWays{inner: w.table, userSID: user.String(), groupSID: group.String()}
}

// named reports whether entries of the source name all of the given users
// and groups.
func (w *world) named(t testing.TB, src aclmap.Source, ps ...aclmap.Principal) bool {
	t.Helper()
	found := make([]bool, len(ps))
	mark := func(p aclmap.Principal) {
		for i := range ps {
			if ps[i] == p {
				found[i] = true
			}
		}
	}
	switch src.System.Model {
	case aclmap.POSIXACL:
		for _, raw := range [][]byte{src.ACL, src.DefaultACL} {
			var a posixacl.ACL
			if len(raw) == 0 {
				continue
			}
			if err := posixacl.Decode(&a, raw); err != nil {
				t.Fatal(err)
			}
			for _, e := range a.Entries {
				switch e.Tag {
				case posixacl.User:
					mark(aclmap.UID(e.ID))
				case posixacl.Group:
					mark(aclmap.GID(e.ID))
				}
			}
		}
	case aclmap.NFS4ACL:
		var a nfs4acl.ACL
		if len(src.ACL) == 0 {
			break
		}
		decode := nfs4acl.Decode
		if src.System.ACLFlags {
			decode = nfs4acl.DecodeFlagged
		}
		if err := decode(&a, src.ACL); err != nil {
			t.Fatal(err)
		}
		for _, e := range a.ACEs {
			for i, p := range ps {
				if w.names[p] == e.Who && (p.Kind == aclmap.KindGroup) == (e.Flags&nfs4acl.IdentifierGroup != 0) {
					found[i] = true
				}
			}
		}
	case aclmap.SecurityDescriptor:
		var sd ntsd.SD
		if err := ntsd.Decode(&sd, src.ACL); err != nil {
			t.Fatal(err)
		}
		for _, e := range sd.DACL.ACEs {
			for i, p := range ps {
				if w.sids[p] == e.SID {
					found[i] = true
				}
			}
		}
	}
	return !slices.Contains(found, false)
}

var notWindows = []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41}

// TestSIDOfUserAndGroup: a SID that the destination knows as a user and as a
// group. An entry for it in a security descriptor applies to the user and to
// every member, and so must what is written for it. In the second world the
// SID that owns the object is such a one, which is common on Windows: every
// member of the owning group is an owner, limited by what limits the owner
// and free to read and change the ACL. (The entry was written for the user
// or the group alone, and the members of an owning group were treated as
// anybody else: a deny for the owner did not reach them.)
//
// What is created later is left out where the creator has such a SID. The
// members of the group would be owners of it on Windows and are not anywhere
// else, and no entry of the directory can say so.
func TestSIDOfUserAndGroup(t *testing.T) {
	base := newWorld(t)
	policies := []aclmap.Policy{{}, {Widen: aclmap.WidenImplicit | aclmap.WidenChildren}}

	t.Run("a user and a group", func(t *testing.T) {
		// The user is one who creates nothing, and nobody creates
		// anything with the group as its group.
		w, r := base.sameSID(groupB, outsiderUID)
		w.requesters = w.everyone
		w.noCreator = func(c creator) bool { return c.gid == groupB }
		tgs := w.targetsWith(t, r, notWindows, policies)
		sum := inShards(t, func(t *testing.T, shard int, c *tally) {
			rng := rand.New(rand.NewPCG(53, uint64(shard)))
			for i := range rounds(300, 6000) {
				isDir := i%3 == 2
				sd := w.randomSD(rng, isDir, i%5 == 0)
				s := newSubject(t, sdSource(t, &sd, isDir), func() string { text, _ := sd.SDDL(); return text })
				for _, tg := range tgs {
					w.check(t, c, s, tg)
					if isDir && tg.policy.Widen&aclmap.WidenImplicit == 0 {
						w.checkChildren(t, c, s, tg)
					}
				}
			}
		})
		t.Log(sum.String())
		if sum.levels[aclmap.Equivalent] == 0 {
			t.Error("the test met nothing")
		}
	})

	t.Run("the owner and a group", func(t *testing.T) {
		w, r := base.sameSID(groupA, ownerUID)
		tgs := w.targetsWith(t, r, notWindows, policies)
		sum := inShards(t, func(t *testing.T, shard int, c *tally) {
			rng := rand.New(rand.NewPCG(59, uint64(shard)))
			for i := range rounds(300, 6000) {
				isDir := i%3 == 2
				sd := w.randomSD(rng, isDir, i%5 == 0)
				s := newSubject(t, sdSource(t, &sd, isDir), func() string { text, _ := sd.SDDL(); return text })
				for _, tg := range tgs {
					w.check(t, c, s, tg)
				}
			}
		})
		t.Log(sum.String())
		if sum.levels[aclmap.Equivalent] == 0 {
			t.Error("the test met nothing")
		}
	})

	// The other way, two principals of the source arrive at one SID, and
	// the destination cannot tell them apart. That is noticed when both are
	// part of what is translated, named by entries or the owner, and also
	// when one of them is: an entry for the user alone would be an entry
	// for the members of the group at the destination, who had nothing.
	for _, c := range []struct {
		name     string
		gid, uid uint32
		clash    []aclmap.Principal
		refuse   bool // the clash involves the owner
	}{
		{"towards Windows, a user and a group of the ACL", groupB, namedUID, []aclmap.Principal{aclmap.UID(namedUID), aclmap.GID(groupB)}, false},
		{"towards Windows, the owner and a group of the ACL", groupA, ownerUID, []aclmap.Principal{aclmap.GID(groupA)}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w, r := base.sameSID(c.gid, c.uid)
			tgs := w.targetsWith(t, r, []aclmap.System{aclmap.SMB}, []aclmap.Policy{{}})
			server := w.targetsWith(t, r, []aclmap.System{aclmap.LinuxNFSServer}, []aclmap.Policy{{}})[0]
			shared := w.sids[aclmap.UID(c.uid)].String()
			var clashes, refusals, silent, alone atomic.Int64
			sum := inShards(t, func(t *testing.T, shard int, tl *tally) {
				rng := rand.New(rand.NewPCG(61, uint64(shard)))
				for i := range rounds(400, 8000) {
					isDir := i%3 == 2
					a := randomPOSIX(rng)
					n := randomNFS4(rng, isDir, false, i%4 == 0)
					subjects := []*subject{
						newSubject(t, posixSource(t, &a, isDir), a.String),
						newSubject(t, nfs4Source(t, &n, isDir), n.String),
					}
					if shown, err := server.tr.Translate(context.Background(), posixSource(t, &a, isDir)); err == nil {
						subjects = append(subjects, w.serverSubject(t, shown.ACL, isDir, true))
					}
					for _, s := range subjects {
						some := false
						for _, p := range c.clash {
							some = some || w.named(t, s.src, p)
						}
						if !some {
							continue
						}
						if !w.named(t, s.src, c.clash...) {
							alone.Add(1)
						}
						for _, tg := range tgs {
							res, err := tg.tr.Translate(context.Background(), s.src)
							switch {
							case c.refuse && !errors.Is(err, aclmap.ErrUnmappable):
								t.Fatalf("%s\nto %v: the owner shares its SID with a group the ACL names: %v", s.describe(), tg.tr.To(), err)
							case err != nil && !errors.Is(err, aclmap.ErrUnmappable):
								t.Fatalf("%s\nto %v: %v", s.describe(), tg.tr.To(), err)
							case err != nil:
								refusals.Add(1)
							case !res.Report.Has(aclmap.PrincipalAmbiguous):
								// No entry was left out for the clash. Then
								// the two are named by entries that say
								// nothing, such as an inherit-only one that
								// nothing inherits, and the result has no
								// entry for the SID they share.
								text, _ := resultText(&res)
								if strings.Contains(text, shared) {
									t.Fatalf("%s\nto %v: two principals with one SID, an entry for it, and the report does not say so:\n%s\n%s", s.describe(), tg.tr.To(), text, res.Report)
								}
								silent.Add(1)
							default:
								clashes.Add(1)
							}
							w.check(t, tl, s, tg)
						}
					}
				}
			})
			t.Log(sum.String(), "clashes reported:", clashes.Load(), "refused:", refusals.Load(), "nothing to report:", silent.Load(), "one of the two named:", alone.Load())
			if clashes.Load()+refusals.Load() == 0 || (!c.refuse && (clashes.Load() == 0 || alone.Load() == 0)) {
				t.Error("the test met nothing")
			}
		})
	}
}

// TestGroupOwnsDescriptor is the case by hand. The Administrators group owns
// the object. Its members are owners: the first entry keeps them from
// writing, and everybody else may do everything.
func TestGroupOwnsDescriptor(t *testing.T) {
	table, err := idmap.ParseTable(strings.NewReader(`
		u4000  admins-as-user@example.com  S-1-5-32-544
		g4000  admins@example.com          S-1-5-32-544
		g100   staff@example.com           S-1-5-21-1-2-3-513
		u1001  bob@example.com             S-1-5-21-1-2-3-1001
	`))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := ntsd.ParseSDDL("O:BAG:S-1-5-21-1-2-3-513D:(D;;0x6;;;OW)(A;;FA;;;OW)(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	src := sdSource(t, &sd, false)
	sid := func(text string) ntsd.SID {
		v, err := ntsd.ParseSID(text)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	admin := aclmaptest.Requester{UID: 1001, User: "bob@example.com", SID: sid("S-1-5-21-1-2-3-1001"),
		GIDs: []uint32{4000}, Groups: []string{"admins@example.com"}, GroupSIDs: []ntsd.SID{sid("S-1-5-32-544")}}
	if got := aclmaptest.NTGranted(&sd, &admin); got&ntsd.WriteData != 0 || got&ntsd.ReadData == 0 {
		t.Fatalf("the source gives a member of the owning group %#x", got)
	}

	for _, to := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41} {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: to, Resolver: table})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), src)
		if err != nil {
			t.Fatalf("to %v: %v", to, err)
		}
		text, _ := resultText(&res)
		if res.UID != 4000 || res.GID != 100 {
			t.Errorf("to %v: owner %d, group %d", to, res.UID, res.GID)
		}
		var mayWrite bool
		switch {
		case to.Model == aclmap.POSIXACL:
			var a posixacl.ACL
			if err := posixacl.Decode(&a, res.ACL); err != nil {
				t.Fatal(err)
			}
			mayWrite = aclmaptest.LinuxAllows(&a, aclmaptest.Object{OwnerUID: res.UID, OwnerGID: res.GID}, &admin, posixacl.Write)
		default:
			var a nfs4acl.ACL
			decode := nfs4acl.Decode
			if to.ACLFlags {
				decode = nfs4acl.DecodeFlagged
			}
			if err := decode(&a, res.ACL); err != nil {
				t.Fatal(err)
			}
			granted := aclmaptest.NFS4Granted(&a, aclmaptest.Object{OwnerUID: res.UID, OwnerGID: res.GID}, &admin)
			mayWrite = granted&nfs4acl.WriteData != 0
			if granted&nfs4acl.ReadData == 0 {
				t.Errorf("to %v: a member of the group that owns the object may not read:\n%s", to, text)
			}
		}
		if mayWrite {
			t.Errorf("to %v: a member of the group that owns the object may write, which the entry for the owner forbids:\n%s\n%s", to, text, res.Report)
		}
	}
}

// alias is a resolver that gives one principal of the source the names of
// another: two identities there, one at the destination.
type alias struct {
	inner    aclmap.Resolver
	from, as map[aclmap.Namespace]aclmap.Principal
}

func (a alias) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	q := slices.Clone(in)
	for i, p := range q {
		f, ok := a.from[p.NS]
		if !ok || f.Name != p.Name || f.ID != p.ID || (p.NS != aclmap.NSSID && f.Kind != p.Kind) {
			continue
		}
		q[i] = a.as[p.NS]
		q[i].Kind = p.Kind
	}
	return a.inner.Resolve(ctx, to, q, out)
}

// forms returns a uid or gid of the world in every namespace.
func (w *world) forms(p aclmap.Principal) map[aclmap.Namespace]aclmap.Principal {
	return map[aclmap.Namespace]aclmap.Principal{
		aclmap.NSUnix: p,
		aclmap.NSNFS4: {NS: aclmap.NSNFS4, Kind: p.Kind, Name: w.names[p]},
		aclmap.NSSID:  aclmap.SID(w.sids[p].String()),
	}
}

// asOne returns the world as it looks from a destination that names its
// principals in ns, when the group from arrives there under the name of the
// group as: whoever is in the first holds the name of the second. It also
// returns the resolver that makes it so.
func (w *world) asOne(ns aclmap.Namespace, from, as uint32) (*world, aclmap.Resolver) {
	out := *w
	swap := func(list []aclmaptest.Requester) []aclmaptest.Requester {
		list = slices.Clone(list)
		for i := range list {
			r := &list[i]
			at := slices.Index(r.GIDs, from)
			if at < 0 {
				continue
			}
			has := slices.Contains(r.GIDs, as)
			switch ns {
			case aclmap.NSUnix:
				r.GIDs = slices.Clone(r.GIDs)
				r.GIDs[at] = as
				if has {
					r.GIDs = slices.Delete(r.GIDs, at, at+1)
				}
			case aclmap.NSNFS4:
				r.Groups = slices.Clone(r.Groups)
				r.Groups[at] = w.names[aclmap.GID(as)]
				if has {
					r.Groups = slices.Delete(r.Groups, at, at+1)
				}
			case aclmap.NSSID:
				r.GroupSIDs = slices.Clone(r.GroupSIDs)
				r.GroupSIDs[at] = w.sids[aclmap.GID(as)]
				if has {
					r.GroupSIDs = slices.Delete(r.GroupSIDs, at, at+1)
				}
			}
		}
		return list
	}
	out.requesters, out.everyone = swap(w.requesters), swap(w.everyone)
	return &out, alias{inner: w.table, from: w.forms(aclmap.GID(from)), as: w.forms(aclmap.GID(as))}
}

// TestTwoPrincipalsOneName covers rule I9: two groups of one ACL that the
// resolver gives the same name at the destination. Whoever holds that name
// there stands for the members of both, so nothing may be written for it
// that either of them did not have. (Both entries were written for the one
// name, and the members of each group got what was meant for the other.)
func TestTwoPrincipalsOneName(t *testing.T) {
	base := newWorld(t)
	both := []aclmap.Principal{aclmap.GID(groupA), aclmap.GID(groupB)}
	for _, c := range []struct {
		ns      aclmap.Namespace
		to      []aclmap.System
		sources string
	}{
		{aclmap.NSUnix, []aclmap.System{aclmap.POSIX}, "nfs4 windows"},
		{aclmap.NSNFS4, []aclmap.System{aclmap.NFSv4, aclmap.NFSv41}, "posix windows"},
		{aclmap.NSSID, []aclmap.System{aclmap.SMB}, "posix nfs4"},
	} {
		t.Run(c.ns.String(), func(t *testing.T) {
			w, r := base.asOne(c.ns, groupB, groupA)
			tgs := w.targetsWith(t, r, c.to, []aclmap.Policy{{}})
			// The one name the two groups would have.
			shared := map[aclmap.Namespace]string{
				aclmap.NSUnix: "group:2001:", aclmap.NSNFS4: base.names[aclmap.GID(groupA)], aclmap.NSSID: base.sids[aclmap.GID(groupA)].String(),
			}[c.ns]
			var clashes, refusals atomic.Int64
			sum := inShards(t, func(t *testing.T, shard int, tl *tally) {
				rng := rand.New(rand.NewPCG(67, uint64(shard)))
				for i := range rounds(500, 10000) {
					isDir := i%3 == 2
					var subjects []*subject
					if strings.Contains(c.sources, "posix") {
						a := randomPOSIX(rng)
						subjects = append(subjects, newSubject(t, posixSource(t, &a, isDir), a.String))
					}
					if strings.Contains(c.sources, "nfs4") {
						n := randomNFS4(rng, isDir, false, i%4 == 0)
						subjects = append(subjects, newSubject(t, nfs4Source(t, &n, isDir), n.String))
					}
					if strings.Contains(c.sources, "windows") {
						sd := w.randomSD(rng, isDir, false)
						subjects = append(subjects, newSubject(t, sdSource(t, &sd, isDir), func() string { text, _ := sd.SDDL(); return text }))
					}
					for _, s := range subjects {
						if !w.named(t, s.src, both...) {
							continue
						}
						for _, tg := range tgs {
							res, err := tg.tr.Translate(context.Background(), s.src)
							switch {
							case err != nil && !errors.Is(err, aclmap.ErrUnmappable) && !errors.Is(err, aclmap.ErrNotRepresentable):
								t.Fatalf("%s\nto %v: %v", s.describe(), tg.tr.To(), err)
							case err != nil:
								refusals.Add(1)
							default:
								// Nothing is written for the name, and
								// where an entry was left out for that,
								// the report says so.
								text, _ := resultText(&res)
								if strings.Contains(text, shared) {
									t.Fatalf("%s\nto %v: two groups with one name, and the result has an entry for it:\n%s\n%s", s.describe(), tg.tr.To(), text, res.Report)
								}
								if res.Report.Has(aclmap.PrincipalUnmapped) {
									t.Fatalf("%s\nto %v: the report gives the wrong reason:\n%s", s.describe(), tg.tr.To(), res.Report)
								}
								if res.Report.Has(aclmap.PrincipalAmbiguous) {
									clashes.Add(1)
								}
							}
							w.check(t, tl, s, tg)
						}
					}
				}
			})
			t.Log(sum.String(), "clashes reported:", clashes.Load(), "refused:", refusals.Load())
			if clashes.Load() == 0 || refusals.Load() == 0 {
				t.Error("the test met nothing")
			}
		})
	}
}

// TestOwnerSharesItsName: a user of the ACL that would arrive under the name
// of the owner would be the owner there. Nothing is written.
func TestOwnerSharesItsName(t *testing.T) {
	w := newWorld(t)
	r := alias{inner: w.table, from: w.forms(aclmap.UID(namedUID)), as: w.forms(aclmap.UID(ownerUID))}
	access := mustPOSIX(t, "user::rw-\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-1001)")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		src aclmap.Source
		to  []aclmap.System
	}{
		{aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o640, UID: ownerUID, GID: ownerGID}, []aclmap.System{aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer, aclmap.SMB}},
		{sdSource(t, &sd, false), notWindows},
	}
	for _, c := range cases {
		for _, to := range c.to {
			tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: r})
			if err != nil {
				t.Fatal(err)
			}
			res, err := tr.Translate(context.Background(), c.src)
			if oneSentinel(t, err) != aclmap.ErrUnmappable {
				text, _ := resultText(&res)
				t.Errorf("%v to %v: %v\n%s", c.src.System, to, err, text)
				continue
			}
			if !strings.Contains(err.Error(), "could not tell them apart") {
				t.Errorf("%v to %v: the error does not say why: %v", c.src.System, to, err)
			}
			// Without the entry for that user there is nothing to refuse.
			plain := c.src
			if plain.System.Model == aclmap.POSIXACL {
				plain.ACL = nil
				if _, err := tr.Translate(context.Background(), plain); err != nil {
					t.Errorf("%v to %v, the mode alone: %v", c.src.System, to, err)
				}
			}
		}
	}
}

// answering is a resolver that answers one question with a fixed answer.
type answering struct {
	inner aclmap.Resolver
	about map[aclmap.Principal]bool
	with  aclmap.Mapping
}

func (a answering) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	if err := a.inner.Resolve(ctx, to, in, out); err != nil {
		return err
	}
	for i, p := range in {
		p.Kind = aclmap.KindUnknown
		if a.about[p] {
			out[i] = a.with
		}
	}
	return nil
}

// TestResolverAnswers covers rule I5: an answer that names no single user or
// group is no answer. A role would turn an entry for one principal into an
// entry for many; a value that cannot be written as it is would be written
// as something else. (Names such as EVERYONE@ and SIDs such as S-1-1-0 were
// taken and written.)
func TestResolverAnswers(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	bob := map[aclmap.Principal]bool{}
	for _, p := range w.forms(aclmap.UID(namedUID)) {
		p.Kind = aclmap.KindUnknown
		bob[p] = true
	}
	posix := aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), Mode: 0o660, UID: ownerUID, GID: ownerGID}
	nfs := aclmap.Source{System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID,
		ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA::bob@example.com:rtcy\nA:g:eng@example.com:rwatcy\nA::EVERYONE@:tcy")}
	sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-1001)(A;;FR;;;S-1-5-21-1-2-3-2001)")
	if err != nil {
		t.Fatal(err)
	}
	win := sdSource(t, &sd, false)
	name := func(k aclmap.Kind, n string) aclmap.Mapping {
		return aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSNFS4, Kind: k, Name: n}, OK: true}
	}
	sid := func(n string) aclmap.Mapping { return aclmap.Mapping{To: aclmap.SID(n), OK: true} }
	id := func(k aclmap.Kind, n uint32) aclmap.Mapping {
		return aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSUnix, Kind: k, ID: n}, OK: true}
	}
	cases := []struct {
		what string
		src  aclmap.Source
		to   aclmap.System
		with aclmap.Mapping
		good bool // the answer is the right one in another spelling
	}{
		{"everyone", posix, aclmap.NFSv4, name(aclmap.KindUser, "EVERYONE@"), false},
		{"the owner", posix, aclmap.NFSv4, name(aclmap.KindUser, "OWNER@"), false},
		{"the owning group", posix, aclmap.NFSv4, name(aclmap.KindUser, "GROUP@"), false},
		{"a role", posix, aclmap.NFSv4, name(aclmap.KindUser, "AUTHENTICATED@"), false},
		{"a special name nobody knows", posix, aclmap.NFSv4, name(aclmap.KindUser, "SOMEBODY@"), false},
		{"a name with a line break", win, aclmap.NFSv4, name(aclmap.KindUser, "bob\n@example.com"), false},
		{"a name with a zero byte", posix, aclmap.NFSv41, name(aclmap.KindUser, "bob\x00@example.com"), false},
		{"a name that is not UTF-8", posix, aclmap.NFSv4, name(aclmap.KindUser, "bob\xff@example.com"), false},
		{"no name", posix, aclmap.NFSv4, name(aclmap.KindUser, ""), false},
		{"a name too long", posix, aclmap.NFSv4, name(aclmap.KindUser, strings.Repeat("b", 2000)+"@example.com"), false},
		{"a name of no kind", posix, aclmap.NFSv4, name(aclmap.KindUnknown, "bob@example.com"), false},
		{"a group for a user", posix, aclmap.LinuxNFSServer, name(aclmap.KindGroup, "bob@example.com"), false},
		{"a uid for a name", posix, aclmap.NFSv4, id(aclmap.KindUser, 1001), false},

		{"the SID of everyone", posix, aclmap.SMB, sid("S-1-1-0"), false},
		{"the SID of the creator", nfs, aclmap.SMB, sid("S-1-3-0"), false},
		{"the SID of the creator's group", posix, aclmap.SMB, sid("S-1-3-1"), false},
		{"the SID of the owner's rights", posix, aclmap.SMB, sid("S-1-3-4"), false},
		{"the SID of nobody", posix, aclmap.SMB, sid("S-1-0-0"), false},
		{"the SID of all who logged in", posix, aclmap.SMB, sid("S-1-5-11"), false},
		{"the SID of the anonymous", nfs, aclmap.SMB, sid("S-1-5-7"), false},
		{"the SID of the interactive", posix, aclmap.SMB, sid("S-1-5-4"), false},
		{"the SID of the local", posix, aclmap.SMB, sid("S-1-2-0"), false},
		{"no SID", posix, aclmap.SMB, sid("bob"), false},
		{"an empty SID", posix, aclmap.SMB, sid(""), false},
		{"a name for a SID", posix, aclmap.SMB, name(aclmap.KindUser, "bob@example.com"), false},
		{"the SID in small letters", posix, aclmap.SMB, sid("s-1-5-21-1-2-3-1001"), true},
		{"the SID with a zero in front", posix, aclmap.SMB, sid("S-1-5-21-1-2-3-01001"), true},
		{"the SID in hexadecimal", posix, aclmap.SMB, sid("S-1-0x5-21-1-2-3-1001"), true},

		// What Windows defines beside accounts: an entry for one of these
		// would apply to whoever happens to hold it.
		{"the SID of all local accounts", posix, aclmap.SMB, sid("S-1-5-113"), false},
		{"the SID of the local administrators' accounts", posix, aclmap.SMB, sid("S-1-5-114"), false},
		{"the SID of a way to log in", posix, aclmap.SMB, sid("S-1-5-64-10"), false},
		{"the SID of all applications", nfs, aclmap.SMB, sid("S-1-15-2-1"), false},
		{"the SID of an asserted identity", posix, aclmap.SMB, sid("S-1-18-1"), false},
		{"the SID of other organizations", posix, aclmap.SMB, sid("S-1-5-1000"), false},
		{"the SID of an integrity level", posix, aclmap.SMB, sid("S-1-16-4096"), false},
		{"the SID of the built-in domain", posix, aclmap.SMB, sid("S-1-5-32"), false},
		{"the SID of a whole domain", nfs, aclmap.SMB, sid("S-1-5-21-1-2-3"), false},
		{"the SID of valid claims", posix, aclmap.SMB, sid("S-1-5-21-0-0-0-497"), false},
		{"the SID of a logon session", posix, aclmap.SMB, sid("S-1-5-5-0-71234"), false},
		{"the SID of the domain controllers", posix, aclmap.SMB, sid("S-1-5-9"), false},
		{"the SID that holds a mode", posix, aclmap.SMB, sid("S-1-5-88-3-420"), false},
		{"the SID of the uid that stands for none", posix, aclmap.SMB, sid("S-1-22-1-4294967295"), false},
		{"the SID of the gid that stands for none", nfs, aclmap.SMB, sid("S-1-5-88-2-4294967295"), false},
		// A SID that stands for a gid is a group and nothing else (I1).
		// For a user it is no answer, whatever the resolver calls it:
		// the entry would be one for every member of that group.
		{"the SID of a gid, for a user", posix, aclmap.SMB, sid("S-1-22-2-2001"), false},
		{"the same in the form of the NFS service", nfs, aclmap.SMB, sid("S-1-5-88-2-2001"), false},
		{"the SID of a gid, called a user's", posix, aclmap.SMB, aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindUser, Name: "S-1-22-2-2001"}, OK: true}, false},
		{"a SID of an authority nobody knows", posix, aclmap.SMB, sid("S-1-99-1-2"), false},

		// Names a server could read as somebody else, or not at all.
		{"the digits of the id that stands for none", posix, aclmap.NFSv4, name(aclmap.KindUser, "4294967295"), false},
		{"digits that are no id", posix, aclmap.NFSv4, name(aclmap.KindUser, "99999999999"), false},
		{"a name with a blank in front", posix, aclmap.NFSv4, name(aclmap.KindUser, " bob@example.com"), false},
		{"a name with a blank behind", win, aclmap.NFSv4, name(aclmap.KindUser, "bob@example.com "), false},
		{"a name with a tab behind", posix, aclmap.NFSv4, name(aclmap.KindUser, "bob@example.com\t"), false},
		{"a name with a wide blank in front", posix, aclmap.NFSv4, name(aclmap.KindUser, "\u00a0bob@example.com"), false},
		{"a name with permissions behind", posix, aclmap.NFSv4, name(aclmap.KindUser, "bob@example.com:rwx"), false},
		{"a name with a line separator", posix, aclmap.NFSv4, name(aclmap.KindUser, "bob\u2028@example.com"), false},
		{"a name with a control character of Latin-1", posix, aclmap.NFSv4, name(aclmap.KindUser, "bob\u0085@example.com"), false},
		{"a domain with nobody in front", posix, aclmap.NFSv4, name(aclmap.KindUser, "@example.com"), false},

		{"the id that stands for none", nfs, aclmap.POSIX, id(aclmap.KindUser, 0xffffffff), false},
		{"the same from Windows", win, aclmap.POSIX, id(aclmap.KindUser, 0xffffffff), false},
		{"an id of no kind", nfs, aclmap.POSIX, id(aclmap.KindUnknown, 1001), false},
		{"a gid for a user", nfs, aclmap.POSIX, id(aclmap.KindGroup, 1001), false},
		{"a SID for an id", win, aclmap.LinuxNFSServer, sid("S-1-5-21-1-2-3-1001"), false},
	}
	translate := func(r aclmap.Resolver, to aclmap.System, src aclmap.Source) (aclmap.Result, error) {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: r, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		return tr.Translate(ctx, src)
	}
	for _, c := range cases {
		got, gotErr := translate(answering{w.table, bob, c.with}, c.to, c.src)
		unknown, unknownErr := translate(w.hide(t, aclmap.UID(namedUID)), c.to, c.src)
		known, knownErr := translate(w.table, c.to, c.src)
		asUnknown, asKnown := differ(got, gotErr, unknown, unknownErr), differ(got, gotErr, known, knownErr)
		if differ(known, knownErr, unknown, unknownErr) == "" {
			t.Fatalf("%s: the case does not tell a user that is known from one that is not", c.what)
		}
		switch {
		case asUnknown == "":
			// As if the resolver had not answered. A spelling the
			// package does not read is as good as that.
		case c.good && asKnown == "":
		default:
			text, _ := resultText(&got)
			t.Errorf("%s (%v to %v): the answer was neither left out nor put right: %v\n%s\n%v", c.what, c.src.System, c.to, gotErr, text, got.Report)
		}
	}
}

// TestSIDsThatEncodeAnID covers the half of rules I1 and I5 that is about
// the answers of a resolver: a SID that stands for a uid is a user and
// nothing else, and one that stands for a gid a group. Given for the other
// kind it is no answer. (It was taken: a user's entry was written for the
// SID of a gid, and every member of that group got it.) Given for its own
// kind it is one principal's by its form, and the resolver is not asked
// whether it is somebody else's as well.
func TestSIDsThatEncodeAnID(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	user := aclmap.Source{System: aclmap.POSIX, Mode: 0o660, UID: ownerUID, GID: ownerGID,
		ACL: mustPOSIX(t, "user::rw-\nuser:1001:rw-\ngroup::---\nmask::rw-\nother::---")}
	group := aclmap.Source{System: aclmap.POSIX, Mode: 0o660, UID: ownerUID, GID: ownerGID,
		ACL: mustPOSIX(t, "user::rw-\ngroup::---\ngroup:2001:rw-\nmask::rw-\nother::---")}
	for _, c := range []struct {
		name   string
		src    aclmap.Source
		asked  aclmap.Principal
		answer string
		said   aclmap.Kind
		taken  bool
	}{
		{"a user answered with the Samba SID of a gid", user, aclmap.UID(namedUID), "S-1-22-2-2001", aclmap.KindUnknown, false},
		{"the same, called a user's", user, aclmap.UID(namedUID), "S-1-22-2-2001", aclmap.KindUser, false},
		{"a user answered with the NFS-service SID of a gid", user, aclmap.UID(namedUID), "S-1-5-88-2-2001", aclmap.KindUnknown, false},
		{"a group answered with the Samba SID of a uid", group, aclmap.GID(groupA), "S-1-22-1-1001", aclmap.KindUnknown, false},
		{"the same, called a group's", group, aclmap.GID(groupA), "S-1-22-1-1001", aclmap.KindGroup, false},
		{"a group answered with the NFS-service SID of a uid", group, aclmap.GID(groupA), "S-1-5-88-1-1001", aclmap.KindUnknown, false},
		{"a user answered with the Samba SID of a uid", user, aclmap.UID(namedUID), "S-1-22-1-5001", aclmap.KindUnknown, true},
		{"a user answered with the NFS-service SID of a uid", user, aclmap.UID(namedUID), "S-1-5-88-1-5001", aclmap.KindUser, true},
		{"a group answered with the Samba SID of a gid", group, aclmap.GID(groupA), "S-1-22-2-5002", aclmap.KindUnknown, true},
		{"a group answered with the NFS-service SID of a gid", group, aclmap.GID(groupA), "S-1-5-88-2-5002", aclmap.KindGroup, true},
	} {
		var asked []string
		r := aclmapResolverFunc(func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
			if err := w.table.Resolve(ctx, to, in, out); err != nil {
				return err
			}
			for i, p := range in {
				if p.NS == aclmap.NSSID {
					asked = append(asked, fmt.Sprintf("%v to %v", p, to))
				}
				if to == aclmap.NSSID && p == c.asked {
					out[i] = aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSSID, Kind: c.said, Name: c.answer}, OK: true}
				}
			}
			return nil
		})
		tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: r, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(ctx, c.src)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		text, _ := resultText(&res)
		has := strings.Contains(text, ";;;"+c.answer+")")
		switch {
		case c.taken && (!has || res.Level < aclmap.Equivalent):
			t.Errorf("%s: the answer names one principal of the kind that was asked for, and it was not taken: level %v\n%s\n%v", c.name, res.Level, text, res.Report)
		case !c.taken && has:
			t.Errorf("%s: an entry was written for %s, which is not a principal of the kind that was asked for: level %v\n%s", c.name, c.answer, res.Level, text)
		case !c.taken && !res.Report.Has(aclmap.PrincipalUnmapped):
			t.Errorf("%s: the entry is left out and the report does not say why:\n%v", c.name, res.Report)
		}
		for _, q := range asked {
			if strings.Contains(q, c.answer) {
				t.Errorf("%s: the resolver was asked about a SID that says by its form what it is: %s", c.name, q)
			}
		}
	}
}

// TestInheritanceBelowFirstLevel covers rule N10 for what is created in a
// subdirectory. An entry that stops after one level does not reach it. If
// the entry that would have reached it cannot be carried over, a new object
// down there finds nothing to inherit and gets the defaults of the system.
// (Only the first level was looked at.)
func TestInheritanceBelowFirstLevel(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	hidden := w.hide(t, aclmap.UID(namedUID))
	// bob has no name at the destination. His entry goes on down the
	// tree; the one for the group stops after the first level.
	nfs := aclmap.Source{System: aclmap.NFSv4, IsDir: true, UID: ownerUID, GID: ownerGID,
		ACL: mustNFS4(t, "A::OWNER@:rwaxDtTcCy\nA:fd:bob@example.com:rwaxtcy\nA:fdng:eng@example.com:rxtcy")}
	sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001)(A;OICINP;0x1200a9;;;S-1-5-21-1-2-3-2001)")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		src aclmap.Source
		to  aclmap.System
	}{{nfs, aclmap.SMB}, {sdSource(t, &sd, true), aclmap.NFSv4}, {sdSource(t, &sd, true), aclmap.NFSv41}} {
		careful, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: c.to, Resolver: hidden})
		if err != nil {
			t.Fatal(err)
		}
		res, err := careful.Translate(ctx, c.src)
		if oneSentinel(t, err) != aclmap.ErrUnmappable || !strings.Contains(err.Error(), "below the first level") {
			text, _ := resultText(&res)
			t.Errorf("%v to %v: %v\n%s", c.src.System, c.to, err, text)
		}
		widening, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: c.to, Resolver: hidden, Policy: aclmap.Policy{Widen: aclmap.WidenChildren}})
		if err != nil {
			t.Fatal(err)
		}
		res, err = widening.Translate(ctx, c.src)
		if err != nil || res.Level != aclmap.Widened || !res.Report.Has(aclmap.InheritanceNarrowed) {
			t.Errorf("%v to %v, with the opt-in: %v, level %v\n%v", c.src.System, c.to, err, res.Level, res.Report)
		}
		// With everybody known there is nothing to refuse.
		known, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: c.to, Resolver: w.table})
		if err != nil {
			t.Fatal(err)
		}
		if res, err := known.Translate(ctx, c.src); err != nil || res.Level < aclmap.Equivalent {
			t.Errorf("%v to %v, everybody known: %v, level %v", c.src.System, c.to, err, res.Level)
		}
	}

	// And at random, with the children compared as deep as they go.
	// Where the user is unknown, his SID may be that of a group. What he
	// creates would then be owned by all its members on Windows, which no
	// entry of the directory says; he is left out as a creator.
	members := w.withMembersOf(namedUID)
	members.noCreator = func(c creator) bool { return c.uid == namedUID }
	all := []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB}
	policies := []aclmap.Policy{{}, {Widen: aclmap.WidenChildren}}
	groupHidden := w.targetsWith(t, w.hide(t, aclmap.GID(groupB)), all, policies)
	userHidden := w.targetsWith(t, hidden, all, policies)
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(71, uint64(shard)))
		for i := range rounds(150, 3000) {
			n := randomNFS4(rng, true, false, i%3 == 0)
			s := newSubject(t, nfs4Source(t, &n, true), n.String)
			for _, tg := range slices.Concat(groupHidden, userHidden) {
				w.checkChildren(t, c, s, tg)
			}
			sd := w.randomSD(rng, true, false)
			s = newSubject(t, sdSource(t, &sd, true), func() string { text, _ := sd.SDDL(); return text })
			for _, tg := range groupHidden {
				w.checkChildren(t, c, s, tg)
			}
			for _, tg := range userHidden {
				members.checkChildren(t, c, s, tg)
			}
		}
	})
	t.Log(sum.String())
	if sum.errUnmappable == 0 || sum.levels[aclmap.Widened] == 0 {
		t.Error("the test met nothing")
	}
}

// TestGroupOwnerWithoutOwnerRights is the plain case of a group that owns an
// object: no OWNER RIGHTS entry, so every member may read and change the ACL
// because the group is the owner. An NFSv4 result says that with an entry.
// A POSIX result cannot, and its report has to say what the members lose.
func TestGroupOwnerWithoutOwnerRights(t *testing.T) {
	table, err := idmap.ParseTable(strings.NewReader(`
		u4000  admins-as-user@example.com  S-1-5-32-544
		g4000  admins@example.com          S-1-5-32-544
		g100   staff@example.com           S-1-5-21-1-2-3-513
	`))
	if err != nil {
		t.Fatal(err)
	}
	sd, err := ntsd.ParseSDDL("O:BAG:S-1-5-21-1-2-3-513D:(A;;FR;;;BA)")
	if err != nil {
		t.Fatal(err)
	}
	src := sdSource(t, &sd, false)
	owners := aclmap.SID("S-1-5-32-544")
	for _, to := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4} {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: to, Resolver: table})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), src)
		if err != nil {
			t.Fatalf("to %v: %v", to, err)
		}
		text, _ := resultText(&res)
		said := func(effect aclmap.Effect, reason aclmap.Reason, rights uint32) bool {
			return slices.ContainsFunc(res.Report.Losses, func(l aclmap.Loss) bool {
				return l.Effect == effect && l.Reason == reason && l.Who == owners && l.Rights == rights
			})
		}
		if to.Model == aclmap.POSIXACL {
			if !said(aclmap.Lost, aclmap.RightNotRepresentable, nfs4acl.WriteACL) {
				t.Errorf("to %v: the report does not say that the members of the owning group can no longer change the ACL:\n%s\n%s", to, text, res.Report)
			}
			continue
		}
		var a nfs4acl.ACL
		if err := nfs4acl.Decode(&a, res.ACL); err != nil {
			t.Fatal(err)
		}
		member := aclmaptest.Requester{UID: 1001, User: "bob@example.com", GIDs: []uint32{4000}, Groups: []string{"admins@example.com"}}
		granted := aclmaptest.NFS4Granted(&a, aclmaptest.Object{OwnerUID: res.UID, OwnerGID: res.GID}, &member)
		if granted&nfs4acl.WriteACL == 0 || granted&nfs4acl.ReadACL == 0 {
			t.Errorf("to %v: a member of the owning group gets %#x and may not change the ACL:\n%s", to, granted, text)
		}
		if granted&nfs4acl.WriteData != 0 {
			t.Errorf("to %v: a member of the owning group may write:\n%s", to, text)
		}
		if !said(aclmap.Exact, aclmap.EntriesManufactured, 0) {
			t.Errorf("to %v: the report does not mention the entry that was added:\n%s", to, res.Report)
		}
	}
}

// counting counts what a resolver is asked.
type counting struct {
	inner aclmap.Resolver
	asked map[aclmap.Principal]int
	to    map[aclmap.Namespace]int
}

func (c *counting) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	for _, p := range in {
		c.asked[p]++
	}
	c.to[to] += len(in)
	return c.inner.Resolve(ctx, to, in, out)
}

func newCounting(r aclmap.Resolver) *counting {
	return &counting{inner: r, asked: map[aclmap.Principal]int{}, to: map[aclmap.Namespace]int{}}
}

// TestAccountSIDs: the SIDs a resolver may answer with are those of accounts,
// and each family of them is taken.
func TestAccountSIDs(t *testing.T) {
	w := newWorld(t)
	src := aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), Mode: 0o660, UID: ownerUID, GID: ownerGID}
	bob := map[aclmap.Principal]bool{aclmap.Principal{NS: aclmap.NSUnix, ID: namedUID}: true}
	for _, sid := range []string{
		"S-1-5-21-3623811015-3361044348-30300820-1013", // of a domain or a machine
		"S-1-5-32-545", // a built-in group
		"S-1-12-1-1627582230-1129139428-1166874558-1204230146", // Microsoft Entra ID
		"S-1-5-18", "S-1-5-19", "S-1-5-20", // the system and the two service accounts
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // a service
		"S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415",  // an application pool
		"S-1-5-83-1-1273385621-1175085064-3350610838-2909012606",         // a virtual machine
		"S-1-22-1-1001", "S-1-5-88-1-1001", // an id
	} {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, CacheSize: -1,
			Resolver: answering{w.table, bob, aclmap.Mapping{To: aclmap.SID(sid), OK: true}}})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), src)
		if err != nil {
			t.Errorf("%s: %v", sid, err)
			continue
		}
		taken := false
		sd := decodeSD(t, res.ACL)
		for _, e := range sd.DACL.ACEs {
			taken = taken || e.SID.String() == sid
		}
		if !taken {
			text, _ := resultText(&res)
			t.Errorf("%s is not taken as an account:\n%s\n%v", sid, text, res.Report)
		}
	}
}

// TestUnixSIDsAreOneKind: a SID that stands for a uid is a user and nothing
// else. Every SID of a descriptor is asked about as a user and as a group,
// and with the same answer to both the user arrived twice under one name:
// a clash with itself, which left a descriptor of Samba with no way to an
// NFSv4 system. Each id is asked about once.
func TestUnixSIDsAreOneKind(t *testing.T) {
	w := newWorld(t)
	want := map[aclmap.System]string{
		aclmap.NFSv4: "A::alice@example.com:rwaxdDtTnNcCoy\nA:g:staff@example.com:rtncy\nA::bob@example.com:rtncy\nA:g:eng@example.com:rtncy\n",
		aclmap.System{Model: aclmap.NFS4ACL, NumericIDs: true}: "A::1000:rwaxdDtTnNcCoy\nA:g:100:rtncy\nA::1001:rtncy\nA:g:2001:rtncy\n",
		aclmap.POSIX:          "user::rwx\nuser:1001:r--\ngroup::r--\ngroup:2001:r--\nmask::r--\nother::---\n",
		aclmap.LinuxNFSServer: "A::OWNER@:rwaxtTcCy\nA::bob@example.com:rtcy\nA::GROUP@:rtcy\nA:g:eng@example.com:rtcy\nA::EVERYONE@:tcy\n",
	}
	for _, sddl := range []string{
		"O:S-1-22-1-1000G:S-1-22-2-100D:P(A;;FA;;;S-1-22-1-1000)(A;;FR;;;S-1-22-2-100)(A;;FR;;;S-1-22-1-1001)(A;;FR;;;S-1-22-2-2001)",
		"O:S-1-5-88-1-1000G:S-1-5-88-2-100D:P(A;;FA;;;S-1-5-88-1-1000)(A;;FR;;;S-1-5-88-2-100)(A;;FR;;;S-1-5-88-1-1001)(A;;FR;;;S-1-5-88-2-2001)",
	} {
		src := aclmap.Source{System: aclmap.SMB, ACL: mustSDDL(t, sddl)}
		for to, text := range want {
			r := newCounting(w.table)
			tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: to, Resolver: r, CacheSize: -1})
			if err != nil {
				t.Fatal(err)
			}
			res, err := tr.Translate(context.Background(), src)
			if err != nil {
				t.Errorf("%s to %v: %v", sddl, to, err)
				continue
			}
			if got, _ := resultText(&res); strings.TrimSpace(got) != strings.TrimSpace(text) {
				t.Errorf("%s to %v:\n%s\nwant\n%s%v", sddl, to, got, text, res.Report)
			}
			if !res.HasOwner || !res.HasGroup || res.UID != ownerUID || res.GID != ownerGID {
				t.Errorf("%s to %v: owner %d (%v), group %d (%v)", sddl, to, res.UID, res.HasOwner, res.GID, res.HasGroup)
			}
			if res.Report.Has(aclmap.PrincipalAmbiguous) || res.Report.Has(aclmap.PrincipalUnmapped) {
				t.Errorf("%s to %v: %v", sddl, to, res.Report)
			}
			for p, n := range r.asked {
				if n != 1 {
					t.Errorf("%s to %v: the resolver was asked %d times about %v", sddl, to, n, p)
				}
			}
		}
	}
}

// TestTheIDOfNobody: 4294967295 is what chown takes for "leave it as it is",
// and no user and no group. It is nobody whichever way it comes in: as the
// number in a SID that stands for an id, or as the digits of an NFSv4
// principal. No result names it, as an owner or in an entry.
func TestTheIDOfNobody(t *testing.T) {
	w := newWorld(t)
	sources := map[string]aclmap.Source{
		"as the owner of a descriptor":        {System: aclmap.SMB, ACL: mustSDDL(t, "O:S-1-22-1-4294967295G:S-1-22-2-100D:P(A;;FA;;;S-1-22-1-4294967295)(A;;FR;;;S-1-22-2-100)")},
		"as the group of a descriptor":        {System: aclmap.SMB, ACL: mustSDDL(t, "O:S-1-22-1-1000G:S-1-22-2-4294967295D:P(A;;FA;;;S-1-22-1-1000)(A;;FR;;;S-1-22-2-4294967295)")},
		"as the owner, the other way":         {System: aclmap.SMB, ACL: mustSDDL(t, "O:S-1-5-88-1-4294967295G:S-1-5-88-2-100D:P(A;;FA;;;S-1-5-88-1-4294967295)")},
		"in an entry of a descriptor":         {System: aclmap.SMB, ACL: mustSDDL(t, "O:S-1-22-1-1000G:S-1-22-2-100D:P(A;;FA;;;S-1-22-1-1000)(A;;FR;;;S-1-22-1-4294967295)(A;;FR;;;S-1-5-88-2-4294967295)")},
		"as the digits of an NFSv4 principal": {System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA::4294967295:rtcy\nA:g:4294967295:rtcy\nA::EVERYONE@:tcy")},
		"with zeros in front":                 {System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA::04294967295:rtcy\nA::EVERYONE@:tcy")},
	}
	numeric := aclmap.System{Model: aclmap.NFS4ACL, NumericIDs: true}
	for name, src := range sources {
		for _, to := range []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, numeric, aclmap.SMB, {Model: aclmap.SecurityDescriptor, UnixSIDs: true}} {
			if to.Model == src.System.Model && !to.POSIXBacked {
				continue // passed on as it is
			}
			tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: w.table, CacheSize: -1})
			if err != nil {
				t.Fatal(err)
			}
			res, err := tr.Translate(context.Background(), src)
			if err != nil {
				if !errors.Is(err, aclmap.ErrUnmappable) {
					t.Errorf("%s, to %v: %v", name, to, err)
				}
				continue
			}
			text, _ := resultText(&res)
			if (res.HasOwner && res.UID == 0xffffffff) || (res.HasGroup && res.GID == 0xffffffff) {
				t.Errorf("%s, to %v: the result has nobody as owner or group: uid %d (%v), gid %d (%v)", name, to, res.UID, res.HasOwner, res.GID, res.HasGroup)
			}
			if strings.Contains(text, "4294967295") {
				t.Errorf("%s, to %v: the result names nobody:\n%s", name, to, text)
			}
			if !res.Report.Has(aclmap.PrincipalUnmapped) || res.Level > aclmap.Conservative {
				t.Errorf("%s, to %v: level %v, and the report does not say that a principal is left out:\n%s%v", name, to, res.Level, text, res.Report)
			}
		}
	}
}

// TestNumericDestination: a destination that writes ids as digits needs no
// names, so the resolver is asked for ids and never for a name. A mapping
// from SIDs to ids is all it takes to bring a descriptor there.
func TestNumericDestination(t *testing.T) {
	w := newWorld(t)
	onlyIDs := idmap.Func(func(ctx context.Context, to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool, error) {
		if to != aclmap.NSUnix {
			t.Errorf("asked for %v of %v", to, p)
			return aclmap.Principal{}, false, nil
		}
		var out [1]aclmap.Mapping
		err := w.table.Resolve(ctx, to, []aclmap.Principal{p}, out[:])
		return out[0].To, out[0].OK, err
	})
	numeric := aclmap.System{Model: aclmap.NFS4ACL, NumericIDs: true}
	cases := []struct {
		name string
		src  aclmap.Source
		to   aclmap.System
		want string
	}{
		{"a descriptor", aclmap.Source{System: aclmap.SMB, ACL: mustSDDL(t, "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-1001)(D;;FW;;;S-1-5-21-1-2-3-2002)(A;;0x1301bf;;;S-1-5-21-1-2-3-2001)")},
			numeric, "A::1000:rwaxdDtTnNcCoy\nA::1001:rtncy\nD:g:2002:waTNcy\nA:g:2001:rwaxdtTnNcy\n"},
		{"a descriptor, to the Linux NFS server", aclmap.Source{System: aclmap.SMB, ACL: mustSDDL(t, "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-1001)(A;;FR;;;S-1-5-21-1-2-3-2001)")},
			aclmap.System{Model: aclmap.NFS4ACL, POSIXBacked: true, NumericIDs: true}, "A::OWNER@:rwaxtTcCy\nA::1001:rtcy\nA::GROUP@:tcy\nA:g:2001:rtcy\nA::EVERYONE@:tcy\n"},
		{"a POSIX ACL", aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), Mode: 0o660, UID: ownerUID, GID: ownerGID},
			numeric, ""},
	}
	for _, c := range cases {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: c.to, Resolver: onlyIDs, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), c.src)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got, _ := resultText(&res)
		if c.want != "" && strings.TrimSpace(got) != strings.TrimSpace(c.want) {
			t.Errorf("%s:\n%s\nwant\n%s%v", c.name, got, c.want, res.Report)
		}
		for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
			if who := strings.Split(line, ":"); len(who) == 4 && !strings.HasSuffix(who[2], "@") && strings.Trim(who[2], "0123456789") != "" {
				t.Errorf("%s: %q is not made of digits", c.name, line)
			}
		}
		if res.Report.Has(aclmap.PrincipalUnmapped) || res.Report.Has(aclmap.PrincipalAmbiguous) {
			t.Errorf("%s: %v", c.name, res.Report)
		}
	}
}

// faces is a resolver for one SID that names a user and a group, as Samba
// gives a group a uid beside its gid. It answers about nothing else. says
// is the kind it states for the SID, if any.
//
// A resolver that says what the SID is knows it, and has no answer when it is
// asked about the SID as the other kind. With half set it says so from half
// of what there is to know, as the part of a resolver that holds the users
// does of a SID that another part holds as a group: asked about the SID as
// the other kind, the resolver as a whole has an answer.
type faces struct {
	sid      string
	uid, gid uint32
	user     string // the names of the two at an NFSv4 system
	group    string
	says     aclmap.Kind
	half     bool
	// noGID and noGroupName make the group one that is known in one form
	// alone: by its name, or by its gid. noUID does the same to the user.
	noGID       bool
	noGroupName bool
	noUID       bool
	asked       []string
}

func (f *faces) Resolve(_ context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	for i, p := range in {
		out[i] = aclmap.Mapping{}
		f.asked = append(f.asked, fmt.Sprintf("%v as %s, to %v", p, [...]string{"nothing", "user", "group"}[p.Kind], to))
		if p.NS == aclmap.NSSID && p.Name == f.sid && f.says != aclmap.KindUnknown && p.Kind != f.says && !f.half {
			continue
		}
		var kind aclmap.Kind
		switch {
		case p == aclmap.UID(f.uid), p == aclmap.NFS4User(f.user), p.NS == aclmap.NSSID && p.Name == f.sid && p.Kind == aclmap.KindUser:
			kind = aclmap.KindUser
		case p == aclmap.GID(f.gid), p == aclmap.NFS4Group(f.group), p.NS == aclmap.NSSID && p.Name == f.sid && p.Kind == aclmap.KindGroup:
			kind = aclmap.KindGroup
		default:
			continue
		}
		if kind == aclmap.KindGroup && (to == aclmap.NSUnix && f.noGID || to == aclmap.NSNFS4 && f.noGroupName) {
			continue
		}
		if kind == aclmap.KindUser && to == aclmap.NSUnix && f.noUID {
			continue
		}
		switch to {
		case aclmap.NSSID:
			out[i] = aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSSID, Kind: f.says, Name: f.sid}, OK: true}
		case aclmap.NSUnix:
			out[i] = aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSUnix, Kind: kind, ID: map[aclmap.Kind]uint32{aclmap.KindUser: f.uid, aclmap.KindGroup: f.gid}[kind]}, OK: true}
		case aclmap.NSNFS4:
			out[i] = aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSNFS4, Kind: kind, Name: map[aclmap.Kind]string{aclmap.KindUser: f.user, aclmap.KindGroup: f.group}[kind]}, OK: true}
		}
	}
	return nil
}

// TestSIDWithTwoFaces is the case by hand. A group has a uid beside its gid,
// and one SID for both. An entry for that uid alone, written for the SID,
// would be an entry for every member of the group, who had nothing at the
// source. The resolver is asked the other way round whether the SID is also
// of the other kind, and one that is counts as no answer.
//
// For a user that question is asked whatever the resolver said of the SID:
// "a user" can come from a part of the resolver that knows no groups. For a
// group it is asked only where the resolver said nothing. A SID said to be of
// the other kind than was asked for is no answer, and nothing more is asked.
//
// The question is asked for an id and for a name, whichever of the two the
// source had: a group can be known by its gid alone, or by its name alone.
// What the first of the two questions finds is not asked about again.
func TestSIDWithTwoFaces(t *testing.T) {
	w := newWorld(t)
	const sid = "S-1-5-21-1-2-3-7001"
	entry := ";;;" + sid + ")"
	user := aclmap.Source{System: aclmap.POSIX, Mode: 0o660, UID: ownerUID, GID: ownerGID,
		ACL: mustPOSIX(t, "user::rw-\nuser:7001:rw-\ngroup::r--\nmask::rw-\nother::---")}
	group := aclmap.Source{System: aclmap.POSIX, Mode: 0o660, UID: ownerUID, GID: ownerGID,
		ACL: mustPOSIX(t, "user::rw-\ngroup::r--\ngroup:7002:rw-\nmask::rw-\nother::---")}
	named := aclmap.Source{System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID,
		ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA::eng-as-user@example.com:rwatcy\nA::EVERYONE@:tcy")}
	owned := aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 7001, GID: ownerGID,
		ACL: mustPOSIX(t, "user::rw-\ngroup::r--\nother::---")}
	grouped := aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: ownerUID, GID: 7002,
		ACL: mustPOSIX(t, "user::rw-\ngroup::r--\nother::---")}
	asGroup, asUser := "sid:"+sid+" as group, to unix", "sid:"+sid+" as user, to unix"
	asGroupByName, asUserByName := "sid:"+sid+" as group, to nfs4", "sid:"+sid+" as user, to nfs4"
	type q = []string
	cases := []struct {
		name        string
		src         aclmap.Source
		says        aclmap.Kind
		half        bool
		noGID       bool
		noGroupName bool
		noUID       bool
		keeps       bool // the entry is written for the SID
		back        q    // the questions that are asked the other way round, each once
		refuse      bool
	}{
		{name: "an entry for the user, and nothing said", src: user, back: q{asGroup}},
		{name: "an entry for the group, and nothing said", src: group, back: q{asUser}},
		{name: "an entry for the user by name, and nothing said", src: named, back: q{asGroup}},
		{name: "an entry for the user, and the SID said to be a user's", src: user, says: aclmap.KindUser, keeps: true, back: q{asGroup, asGroupByName}},
		{name: "an entry for the user, and the SID said to be a user's by a part that knows no groups", src: user, says: aclmap.KindUser, half: true, back: q{asGroup}},
		{name: "an entry for the user by name, and the SID said to be a user's by a part that knows no groups", src: named, says: aclmap.KindUser, half: true, back: q{asGroup}},
		{name: "an entry for the user, and the SID said to be a group's", src: user, says: aclmap.KindGroup},
		{name: "an entry for the group, and the SID said to be a group's", src: group, says: aclmap.KindGroup, keeps: true},
		{name: "an entry for the group, and the SID said to be a user's", src: group, says: aclmap.KindUser},
		{name: "the owner, and nothing said", src: owned, back: q{asGroup}, refuse: true},
		{name: "the owner, and the SID said to be a user's by a part that knows no groups", src: owned, says: aclmap.KindUser, half: true, back: q{asGroup}, refuse: true},
		{name: "the owner, and the SID said to be a group's", src: owned, says: aclmap.KindGroup, refuse: true},
		{name: "the owning group, and nothing said", src: grouped, back: q{asUser}, refuse: true},
		{name: "the owning group, and the SID said to be a group's", src: grouped, says: aclmap.KindGroup, keeps: true},

		// The group in one form alone. The source names the user in the
		// other form, and the group is found all the same.
		{name: "an entry for the user by name, and the group has a gid and no name", src: named, noGroupName: true, back: q{asGroup}},
		{name: "an entry for the user by name, the group has a gid and no name, and the SID said to be a user's by a part that knows no groups", src: named, says: aclmap.KindUser, half: true, noGroupName: true, back: q{asGroup}},
		{name: "an entry for the user, and the group has a name and no gid", src: user, noGID: true, back: q{asGroup, asGroupByName}},
		{name: "an entry for the user, the group has a name and no gid, and the SID said to be a user's by a part that knows no groups", src: user, says: aclmap.KindUser, half: true, noGID: true, back: q{asGroup, asGroupByName}},
		{name: "the owner, and the group has a name and no gid", src: owned, noGID: true, back: q{asGroup, asGroupByName}, refuse: true},
		{name: "an entry for the group, nothing said, and the user has a name and no uid", src: group, noUID: true, back: q{asUser, asUserByName}},
	}
	for _, c := range cases {
		f := &faces{sid: sid, uid: 7001, gid: 7002, user: "eng-as-user@example.com", group: "eng@example.com", says: c.says, half: c.half, noGID: c.noGID, noGroupName: c.noGroupName, noUID: c.noUID}
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: idmap.Chain{f, w.table}, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), c.src)
		asked := strings.Join(f.asked, "; ")
		if n := strings.Count(asked, "sid:"+sid); n != len(c.back) {
			t.Errorf("%s: the resolver was asked about the SID %d times, want %d: %s", c.name, n, len(c.back), asked)
		}
		for _, back := range c.back {
			if strings.Count(asked, back) != 1 {
				t.Errorf("%s: the resolver was not asked %q once: %s", c.name, back, asked)
			}
		}
		if c.refuse {
			if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(fmt.Sprint(err), sid) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		text, _ := resultText(&res)
		switch {
		case c.keeps && (!strings.Contains(text, entry) || res.Report.Has(aclmap.PrincipalAmbiguous) || res.Level < aclmap.Equivalent):
			t.Errorf("%s: level %v\n%s\n%v", c.name, res.Level, text, res.Report)
		case !c.keeps && (strings.Contains(text, entry) || !res.Report.Has(aclmap.PrincipalAmbiguous) || res.Level > aclmap.Conservative):
			t.Errorf("%s: an entry for a SID that is not one principal's; level %v\n%s\n%v", c.name, res.Level, text, res.Report)
		}
	}
}

// mustTable parses the lines of an identity table.
func mustTable(t testing.TB, text string) *idmap.Table {
	t.Helper()
	table, err := idmap.ParseTable(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// outcome prints all of a translation that a caller can see, so that two can
// be compared.
func outcome(t testing.TB, res aclmap.Result, err error) string {
	t.Helper()
	if err != nil {
		return "error: " + err.Error()
	}
	text, terr := resultText(&res)
	if terr != nil {
		t.Fatal(terr)
	}
	return fmt.Sprintf("%s\nmode %04o trivial %v owner %d:%d (%v, %v) level %v\n%v", text, res.Mode, res.Trivial, res.UID, res.GID, res.HasOwner, res.HasGroup, res.Level, res.Report)
}

// TestChainOfUsersAndGroups: a SID that is a group's and, as Samba gives a
// group that owns files, a uid's as well. The lines are kept as a table of
// users and a table of groups and joined with idmap.Chain. The table of
// users says "a user" of the SID, because it holds no groups, and an entry
// for that uid written for the SID would reach every member of the group.
// (The kind an answer came with was believed, and it was.) The chain has to
// give what one table with all the lines gives.
//
// The same with a group that the table knows by its gid and its SID and has
// no NFSv4 name for. A source that names the user by name then finds the
// group only when it is asked for by its id. (It was asked for by name.)
func TestChainOfUsersAndGroups(t *testing.T) {
	for _, group := range []string{"eng@example.com", "-"} {
		chainOfUsersAndGroups(t, group)
	}
}

func chainOfUsersAndGroups(t *testing.T, group string) {
	const users = `
		u1000  alice@example.com      S-1-5-21-1-2-3-1000
		u3001  eng-owner@example.com  S-1-5-21-1-2-3-2001
	`
	groups := `
		g100   staff@example.com  S-1-5-21-1-2-3-513
		g2001  ` + group + `    S-1-5-21-1-2-3-2001
	`
	const shared = "S-1-5-21-1-2-3-2001"
	one := mustTable(t, users+groups)
	for _, c := range []struct {
		name   string
		src    aclmap.Source
		writes bool // an entry for the SID is right: the group is named
		refuse bool
	}{
		{"the uid in a POSIX ACL", aclmap.Source{System: aclmap.POSIX, Mode: 0o770, UID: 1000, GID: 100,
			ACL: mustPOSIX(t, "user::rwx\nuser:3001:rwx\ngroup::---\nmask::rwx\nother::---")}, false, false},
		{"the user by name in an NFSv4 ACL", aclmap.Source{System: aclmap.NFSv4, UID: 1000, GID: 100,
			ACL: mustNFS4(t, "A::OWNER@:rwaxtTcCy\nA::eng-owner@example.com:rwaxtcy\nA::EVERYONE@:tcy")}, false, false},
		{"the group in a POSIX ACL", aclmap.Source{System: aclmap.POSIX, Mode: 0o750, UID: 1000, GID: 100,
			ACL: mustPOSIX(t, "user::rwx\ngroup::---\ngroup:2001:r-x\nmask::r-x\nother::---")}, true, false},
		{"both in a POSIX ACL", aclmap.Source{System: aclmap.POSIX, Mode: 0o770, UID: 1000, GID: 100,
			ACL: mustPOSIX(t, "user::rwx\nuser:3001:rwx\ngroup::---\ngroup:2001:r-x\nmask::rwx\nother::---")}, true, false},
		{"the uid as the owner", aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 3001, GID: 100,
			ACL: mustPOSIX(t, "user::rw-\ngroup::r--\nother::---")}, false, true},
		{"the group as the owning group", aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 1000, GID: 2001,
			ACL: mustPOSIX(t, "user::rw-\ngroup::r--\nother::---")}, true, false},
	} {
		for _, order := range []struct {
			name  string
			chain idmap.Chain
		}{
			{"users first, the group as " + group, idmap.Chain{mustTable(t, users), mustTable(t, groups)}},
			{"groups first, the group as " + group, idmap.Chain{mustTable(t, groups), mustTable(t, users)}},
		} {
			var got [2]string
			for i, ids := range []aclmap.Resolver{one, order.chain} {
				tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: ids, CacheSize: -1})
				if err != nil {
					t.Fatal(err)
				}
				res, err := tr.Translate(context.Background(), c.src)
				got[i] = outcome(t, res, err)
				switch {
				case c.refuse && !errors.Is(err, aclmap.ErrUnmappable):
					t.Errorf("%s, %s: the owner has a SID that is a group's, and the translation did not fail for it: %v", c.name, order.name, err)
				case c.refuse:
				case err != nil:
					t.Errorf("%s, %s: %v", c.name, order.name, err)
				case !c.writes && strings.Contains(got[i], shared):
					t.Errorf("%s, %s: an entry for the uid is written for %s, which is the group eng at the destination, and every member gets it:\n%s", c.name, order.name, shared, got[i])
				case !c.writes && !res.Report.Has(aclmap.PrincipalAmbiguous):
					t.Errorf("%s, %s: the entry is left out and the report does not say why:\n%s", c.name, order.name, got[i])
				case c.writes && !strings.Contains(got[i], shared):
					t.Errorf("%s, %s: the group lost its entry:\n%s", c.name, order.name, got[i])
				}
			}
			if !c.refuse && got[0] != got[1] {
				t.Errorf("%s: one table gives\n%s\nand the chain, %s, gives\n%s", c.name, got[0], order.name, got[1])
			}
		}
	}
}

// TestEachQuestionOnce: rule I2. A descriptor that names uid 1001 and gid
// 2001 in the two forms a SID has for an id, the one of Samba and the one of
// the NFS services of Windows. The two forms come to one question each.
func TestEachQuestionOnce(t *testing.T) {
	w := newWorld(t)
	sd := mustSDDL(t, "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-22-1-1001)(A;;FR;;;S-1-5-88-1-1001)(A;;FR;;;S-1-22-2-2001)(A;;FR;;;S-1-5-88-2-2001)")
	for _, to := range []aclmap.System{aclmap.NFSv4, aclmap.POSIX, aclmap.LinuxNFSServer} {
		var twice []string
		calls := 0
		ids := aclmapResolverFunc(func(ctx context.Context, ns aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
			calls++
			had := map[aclmap.Principal]bool{}
			for _, p := range in {
				if had[p] {
					twice = append(twice, p.String())
				}
				had[p] = true
			}
			return w.table.Resolve(ctx, ns, in, out)
		})
		tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: to, Resolver: ids, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Translate(context.Background(), aclmap.Source{ACL: sd}); err != nil {
			t.Errorf("to %v: %v", to, err)
		}
		if len(twice) > 0 || calls == 0 {
			t.Errorf("to %v: %d calls, asked more than once in one batch: %v", to, calls, twice)
		}
	}
}

// TestSecondCallThatFails: on the way to Windows the resolver is asked a
// second time, the other way round (I10). When that call cannot be made, the
// translation fails like any other that could not ask: with ErrUnavailable,
// and without the failure being remembered.
func TestSecondCallThatFails(t *testing.T) {
	w := newWorld(t)
	down := true
	calls := 0
	ids := aclmapResolverFunc(func(ctx context.Context, ns aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
		calls++
		if down && ns != aclmap.NSSID {
			return errors.New("the directory service does not answer")
		}
		return w.table.Resolve(ctx, ns, in, out)
	})
	tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: ids})
	if err != nil {
		t.Fatal(err)
	}
	src := aclmap.Source{Mode: 0o660, UID: ownerUID, GID: ownerGID, ACL: mustPOSIX(t, "user::rw-\nuser:1001:rw-\ngroup::r--\nmask::rw-\nother::---")}
	if _, err := tr.Translate(context.Background(), src); !errors.Is(err, aclmap.ErrUnavailable) {
		t.Errorf("while the second call fails: %v", err)
	}
	if calls != 2 {
		t.Errorf("%d calls of the resolver, want the first and the one the other way round", calls)
	}
	down = false
	res, err := tr.Translate(context.Background(), src)
	if err != nil || res.Level != aclmap.Equivalent {
		t.Errorf("once it answers again: level %v, %v", res.Level, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	gone := aclmapResolverFunc(func(ctx context.Context, ns aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
		if ns != aclmap.NSSID {
			return ctx.Err()
		}
		return w.table.Resolve(ctx, ns, in, out)
	})
	tr, _ = aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: gone, CacheSize: -1})
	if _, err := tr.Translate(ctx, src); !errors.Is(err, context.Canceled) || errors.Is(err, aclmap.ErrUnavailable) {
		t.Errorf("a context that ended during the second call: %v", err)
	}
}

// TestUserAndGroupOfTwoNamespaces: rule I9, "a user and a group with one
// answer are a clash, across namespaces too". The owner of an NFSv4 file is a
// uid, and its ACL names a group by name. A resolver gives both one SID, and
// says of each that it is what was asked for. Written out, every member of
// the group would have what the owner has.
func TestUserAndGroupOfTwoNamespaces(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-2001"
	ids := idmap.Func(func(_ context.Context, to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool, error) {
		if to != aclmap.NSSID {
			return aclmap.Principal{}, false, nil
		}
		switch {
		case p == aclmap.UID(ownerUID), p == aclmap.UID(namedUID):
			return aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindUser, Name: sid}, true, nil
		case p == aclmap.NFS4Group("eng@example.com"):
			return aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindGroup, Name: sid}, true, nil
		case p == aclmap.GID(ownerGID):
			return aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindGroup, Name: "S-1-5-21-1-2-3-513"}, true, nil
		case p == aclmap.UID(strangerUID):
			return aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindUser, Name: "S-1-5-21-1-2-3-1999"}, true, nil
		}
		return aclmap.Principal{}, false, nil
	})
	tr, err := aclmap.New(aclmap.Config{From: aclmap.NFSv4, To: aclmap.SMB, Resolver: ids, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	acl := mustNFS4(t, "A::OWNER@:rwatTcCy\nA:g:eng@example.com:rtcy\nA::EVERYONE@:tcy")
	// The owner is one of the two: nothing can be written.
	res, err := tr.Translate(context.Background(), aclmap.Source{ACL: acl, Mode: 0o640, UID: ownerUID, GID: ownerGID})
	if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(fmt.Sprint(err), sid) {
		t.Errorf("the owner and a group of the ACL with one SID: %v\n%s", err, outcome(t, res, err))
	}
	// Somebody else owns the file, and the ACL names the user by its uid
	// and the group by its name: neither gets the SID.
	acl = mustNFS4(t, "A::OWNER@:rwatTcCy\nA::1001:rwatcy\nA:g:eng@example.com:rtcy\nA::EVERYONE@:tcy")
	res, err = tr.Translate(context.Background(), aclmap.Source{ACL: acl, Mode: 0o660, UID: strangerUID, GID: ownerGID})
	text := outcome(t, res, err)
	if err != nil || strings.Contains(text, ";;;"+sid+")") || !res.Report.Has(aclmap.PrincipalAmbiguous) {
		t.Errorf("a user and a group of the ACL with one SID:\n%s", text)
	}
}

// TestNumericNamesAreOneSpelling: rule I5, "a name made of digits is an id
// and is written without zeros in front, so that one id has one spelling". A
// resolver answers with numbers, as one in front of a server without names
// does, and spells one id in two ways for two users.
func TestNumericNamesAreOneSpelling(t *testing.T) {
	ids := idmap.Func(func(_ context.Context, to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool, error) {
		if to != aclmap.NSNFS4 || p.NS != aclmap.NSUnix || p.Kind != aclmap.KindUser {
			return aclmap.Principal{}, false, nil
		}
		name, ok := map[uint32]string{1001: "01001", 1002: "1001", 1003: "0001003"}[p.ID]
		return aclmap.NFS4User(name), ok, nil
	})
	tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.NFSv4, Resolver: ids, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.Translate(context.Background(), aclmap.Source{Mode: 0o664, UID: ownerUID, GID: ownerGID,
		ACL: mustPOSIX(t, "user::rw-\nuser:1003:rw-\ngroup::r--\nmask::rw-\nother::r--")})
	text := outcome(t, res, err)
	if err != nil || strings.Contains(text, "0001003") || !strings.Contains(text, ":1003:") {
		t.Errorf("an id answered as 0001003 is not written as 1003:\n%s", text)
	}
	res, err = tr.Translate(context.Background(), aclmap.Source{Mode: 0o664, UID: ownerUID, GID: ownerGID,
		ACL: mustPOSIX(t, "user::rw-\nuser:1001:rw-\nuser:1002:r--\ngroup::r--\nmask::rw-\nother::r--")})
	text = outcome(t, res, err)
	if err != nil || strings.Contains(text, ":01001:") || strings.Contains(text, ":1001:") || !res.Report.Has(aclmap.PrincipalAmbiguous) {
		t.Errorf("two users answered as 01001 and 1001 are one id, and the result keeps them apart:\n%s", text)
	}
}

// withPrivateGroups returns the world as a host with private groups has it
// (rules I11 to I13). owners maps a gid to the uid whose private group it
// is: the group has that user as its one member and goes by the SID of the
// user, and the table says so. Nobody else is in the group, so the
// requesters that were are gone.
func (w *world) withPrivateGroups(t testing.TB, owners map[uint32]uint32) *world {
	t.Helper()
	var text strings.Builder
	for line := range strings.Lines(worldTable) {
		f := strings.Fields(line)
		if len(f) == 3 && f[0][0] == 'g' {
			var gid uint32
			if _, err := fmt.Sscanf(f[0], "g%d", &gid); err != nil {
				t.Fatal(err)
			}
			if uid, ok := owners[gid]; ok {
				fmt.Fprintf(&text, "p%d %s %s\n", gid, f[1], w.sids[aclmap.UID(uid)])
				continue
			}
		}
		text.WriteString(line)
	}
	table, err := idmap.ParseTable(strings.NewReader(text.String()))
	if err != nil {
		t.Fatal(err)
	}
	out := *w
	out.table, out.privateGroups = table, true
	out.sids = make(map[aclmap.Principal]ntsd.SID, len(w.sids))
	for p, sid := range w.sids {
		out.sids[p] = sid
	}
	for gid, uid := range owners {
		out.sids[aclmap.GID(gid)] = w.sids[aclmap.UID(uid)]
	}
	member := func(list []aclmaptest.Requester) []aclmaptest.Requester {
		var kept []aclmaptest.Requester
	next:
		for _, r := range list {
			for gid, uid := range owners {
				if slices.Contains(r.GIDs, gid) != (r.UID == uid) {
					continue next
				}
			}
			// The group has no SID of its own. Its member holds the SID
			// that stands for it as a user.
			r.GroupSIDs = slices.Clone(r.GroupSIDs)
			for gid := range owners {
				if at := slices.Index(r.GIDs, gid); at >= 0 {
					r.GroupSIDs[at] = r.SID
				}
			}
			kept = append(kept, r)
		}
		return kept
	}
	out.requesters, out.everyone = member(w.requesters), member(w.everyone)
	return &out
}

// privateWorlds are the hosts the tests of private groups run on: the group
// that owns every source is the private group of its owner, as with the
// files of a home directory; a group the ACLs name is the private group of
// a user they name as well; one is the private group of a user they do not
// name; and all three at once.
var privateWorlds = []struct {
	name   string
	owners map[uint32]uint32
}{
	{"the owning group is the owner's", map[uint32]uint32{ownerGID: ownerUID}},
	{"a named group is a named user's", map[uint32]uint32{groupA: namedUID}},
	{"a named group is a stranger's", map[uint32]uint32{groupB: strangerUID}},
	{"all three", map[uint32]uint32{ownerGID: ownerUID, groupA: namedUID, groupB: strangerUID}},
}

// TestPrivateGroups holds translations on a host with private groups against
// the same rules as everywhere else: never wider, the level true and earned
// (T2 to T5), for the object and for what is created below it. The group and
// its user share one SID there, and neither loses it (I11): no translation
// fails for a principal, and none is reported as sharing a name.
func TestPrivateGroups(t *testing.T) {
	base := newWorld(t)
	all := []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB}
	for _, pw := range privateWorlds {
		t.Run(pw.name, func(t *testing.T) {
			w := base.withPrivateGroups(t, pw.owners)
			careful := w.targets(t, all, []aclmap.Policy{{}})
			compatible := w.targets(t, all, []aclmap.Policy{{Compatible: true}})
			widening := w.targets(t, all, []aclmap.Policy{{Widen: aclmap.WidenImplicit | aclmap.WidenChildren}})
			children := w.targets(t, all, []aclmap.Policy{{Widen: aclmap.WidenChildren}})
			sum := inShards(t, func(t *testing.T, shard int, c *tally) {
				rng := rand.New(rand.NewPCG(43, uint64(shard)))
				for i := range rounds(60, 900) {
					isDir := i%2 == 1
					a := randomPOSIX(rng)
					src := posixSource(t, &a, isDir)
					describe := a.String
					if isDir && i%4 == 1 {
						def := randomPOSIX(rng)
						var err error
						if src.DefaultACL, err = posixacl.Append(nil, &def); err != nil {
							t.Fatal(err)
						}
						describe = func() string { return posixacl.Format(&a, &def) }
					}
					s := newSubject(t, src, describe)
					for _, tg := range slices.Concat(careful, compatible) {
						w.check(t, c, s, tg)
						if isDir {
							w.checkChildren(t, c, s, tg)
						}
					}

					n := randomNFS4(rng, isDir, i%4 >= 2, i%3 == 0)
					s = newSubject(t, nfs4Source(t, &n, isDir), n.String)
					for _, tg := range slices.Concat(careful, widening) {
						w.check(t, c, s, tg)
					}
					if isDir {
						// As in TestInheritance: without the entries that
						// deny what a POSIX file system always gives.
						n = randomNFS4(rng, true, false, i%3 == 0)
						s = newSubject(t, nfs4Source(t, &n, true), n.String)
						for _, tg := range slices.Concat(careful, children) {
							w.checkChildren(t, c, s, tg)
						}
					}

					sd := w.randomSD(rng, isDir, i%4 >= 2)
					s = newSubject(t, sdSource(t, &sd, isDir), func() string { text, _ := sd.SDDL(); return text })
					for _, tg := range slices.Concat(careful, widening) {
						w.check(t, c, s, tg)
					}
					if isDir {
						sd = w.randomSD(rng, true, false)
						s = newSubject(t, sdSource(t, &sd, true), func() string { text, _ := sd.SDDL(); return text })
						for _, tg := range slices.Concat(careful, children) {
							w.checkChildren(t, c, s, tg)
						}
					}
				}
			})
			t.Log(sum.String())
			if sum.errUnmappable != 0 {
				t.Errorf("%d translations failed for a principal although all are mapped", sum.errUnmappable)
			}
		})
	}
}

// TestPrivateGroupOfTheOwner pins what a file of a user and of that user's
// private group looks like at a Windows destination and on the way back
// (I11, I12): the SID of the user as owner and as group, entries for that
// one SID in the order that keeps the owner's rights first, and nothing
// reported as lost for it.
func TestPrivateGroupOfTheOwner(t *testing.T) {
	w := newWorld(t).withPrivateGroups(t, map[uint32]uint32{ownerGID: ownerUID})
	alice := w.sids[aclmap.UID(ownerUID)].String()
	toSMB := w.target(t, aclmap.SMB, aclmap.Policy{})
	toPOSIX := w.target(t, aclmap.POSIX, aclmap.Policy{})
	for _, c := range []struct {
		mode     uint32
		want     string
		backMode uint32
	}{
		{0o644, "O:" + alice + "G:" + alice + "D:P(A;;0x16019f;;;" + alice + ")(A;;FR;;;" + alice + ")(A;;FR;;;WD)", 0o644},
		{0o600, "O:" + alice + "G:" + alice + "D:P(A;;0x16019f;;;" + alice + ")(A;;0x120080;;;" + alice + ")(A;;0x120080;;;WD)", 0o600},
		{0o664, "O:" + alice + "G:" + alice + "D:P(A;;0x16019f;;;" + alice + ")(A;;0x12019f;;;" + alice + ")(A;;FR;;;WD)", 0o644},
		{0o640, "O:" + alice + "G:" + alice + "D:P(A;;0x16019f;;;" + alice + ")(A;;FR;;;" + alice + ")(A;;0x120080;;;WD)", 0o600},
	} {
		a := posixacl.FromMode(c.mode)
		src := posixSource(t, &a, false)
		src.Mode = c.mode
		res, err := toSMB.tr.Translate(context.Background(), src)
		if err != nil {
			t.Fatalf("mode %04o: %v", c.mode, err)
		}
		sd := decodeSD(t, res.ACL)
		got, _ := sd.SDDL()
		if got != c.want || res.Level != aclmap.Equivalent {
			t.Errorf("mode %04o, level %v:\n%s\nwant level equivalent and\n%s", c.mode, res.Level, got, c.want)
		}
		for _, l := range res.Report.Losses {
			if l.Effect != aclmap.Exact {
				t.Errorf("mode %04o: reported %v", c.mode, l)
			}
		}
		back, err := toPOSIX.tr.Translate(context.Background(), aclmap.Source{System: aclmap.SMB, ACL: res.ACL})
		if err != nil {
			t.Fatalf("mode %04o, back: %v", c.mode, err)
		}
		// The group comes back as the private group and the owner as the
		// user. What the mode shows for the group is what the ACL gives
		// everybody: the entries of the one SID are the user's.
		if !back.HasOwner || !back.HasGroup || back.UID != ownerUID || back.GID != ownerGID || back.Mode != c.backMode {
			t.Errorf("mode %04o came back as %04o for %d:%d (owner %v, group %v), want %04o for %d:%d",
				c.mode, back.Mode, back.UID, back.GID, back.HasOwner, back.HasGroup, c.backMode, ownerUID, ownerGID)
		}
		b := decodePOSIX(t, back.ACL)
		if len(b.Entries) != 3 {
			t.Errorf("mode %04o came back with entries by name:\n%s", c.mode, b.String())
		}
	}
}

// over answers from the table of the world, but for the questions that say
// has an answer of its own for.
func (w *world) over(say func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool)) aclmap.Resolver {
	return resolverFunc(func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
		if err := w.table.Resolve(ctx, to, in, out); err != nil {
			return err
		}
		for i, p := range in {
			if m, ok := say(to, p); ok {
				out[i] = m
			}
		}
		return nil
	})
}

// TestPrivateGroupWord covers what the word "private group" does and does
// not do (I11, I12): it lets one group share the SID of its user, and it
// lets nothing else through that was refused before.
func TestPrivateGroupWord(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.sids[aclmap.UID(ownerUID)].String(), w.sids[aclmap.UID(namedUID)].String()
	sidOf := func(sid string, kind aclmap.Kind, private bool) aclmap.Mapping {
		return aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSSID, Kind: kind, Name: sid}, OK: true, PrivateGroup: private}
	}
	toSMB := func(r aclmap.Resolver, acl string, uid, gid uint32) (aclmap.Result, string, error) {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: r, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: mustPOSIX(t, acl), UID: uid, GID: gid})
		if err != nil {
			return res, "", err
		}
		sd := decodeSD(t, res.ACL)
		text, _ := sd.SDDL()
		return res, text, nil
	}
	const plain = "user::rw-\ngroup::r--\nother::---"
	const twoGroups = "user::rw-\ngroup::r--\ngroup:2001:r--\ngroup:2002:rw-\nmask::rw-\nother::---"

	t.Run("the word about a user is no answer", func(t *testing.T) {
		r := w.over(func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool) {
			return sidOf(alice, aclmap.KindUser, true), to == aclmap.NSSID && p == aclmap.UID(ownerUID)
		})
		if _, _, err := toSMB(r, plain, ownerUID, ownerGID); !errors.Is(err, aclmap.ErrUnmappable) {
			t.Errorf("got %v, want ErrUnmappable: the owner has no SID", err)
		}
	})

	t.Run("the word with a SID that is called a group's is no answer", func(t *testing.T) {
		r := w.over(func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool) {
			return sidOf(alice, aclmap.KindGroup, true), to == aclmap.NSSID && p == aclmap.GID(ownerGID)
		})
		if _, _, err := toSMB(r, plain, ownerUID, ownerGID); !errors.Is(err, aclmap.ErrUnmappable) {
			t.Errorf("got %v, want ErrUnmappable: the owning group has no SID", err)
		}
	})

	t.Run("a group with the SID of a user and no word is refused as before", func(t *testing.T) {
		r := w.over(func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool) {
			return sidOf(alice, aclmap.KindUser, false), to == aclmap.NSSID && p == aclmap.GID(ownerGID)
		})
		if _, _, err := toSMB(r, plain, ownerUID, ownerGID); !errors.Is(err, aclmap.ErrUnmappable) {
			t.Errorf("got %v, want ErrUnmappable", err)
		}
	})

	t.Run("two private groups do not share one SID", func(t *testing.T) {
		r := w.over(func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool) {
			return sidOf(alice, aclmap.KindUser, true), to == aclmap.NSSID && (p == aclmap.GID(groupA) || p == aclmap.GID(groupB))
		})
		// Bob owns the file, so that the clash costs the two groups their
		// entries and not the file its owner.
		res, text, err := toSMB(r, twoGroups, namedUID, ownerGID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(text, alice) || res.Level != aclmap.Conservative || !res.Report.Has(aclmap.PrincipalAmbiguous) {
			t.Errorf("level %v\n%s\n%v", res.Level, text, res.Report)
		}
		// With alice as the owner the clash takes her SID as well.
		if _, _, err := toSMB(r, twoGroups, ownerUID, ownerGID); !errors.Is(err, aclmap.ErrUnmappable) {
			t.Errorf("with the user of the SID as owner: %v, want ErrUnmappable", err)
		}
	})

	t.Run("a private group and a group that is not do not share one SID", func(t *testing.T) {
		r := w.over(func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool) {
			switch {
			case to == aclmap.NSSID && p == aclmap.GID(groupA):
				return sidOf(alice, aclmap.KindUser, true), true
			case to == aclmap.NSSID && p == aclmap.GID(groupB):
				return sidOf(alice, aclmap.KindGroup, false), true
			}
			return aclmap.Mapping{}, false
		})
		res, text, err := toSMB(r, twoGroups, namedUID, ownerGID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(text, alice) || res.Level != aclmap.Conservative || !res.Report.Has(aclmap.PrincipalAmbiguous) {
			t.Errorf("level %v\n%s\n%v", res.Level, text, res.Report)
		}
	})

	t.Run("a SID that stands for a gid is that group's own", func(t *testing.T) {
		r := w.over(func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool) {
			return sidOf("S-1-22-2-2001", aclmap.KindUnknown, true), to == aclmap.NSSID && p == aclmap.GID(groupA)
		})
		res, text, err := toSMB(r, twoGroups, ownerUID, ownerGID)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text, "(A;;FR;;;S-1-22-2-2001)") || res.Level != aclmap.Equivalent {
			t.Errorf("level %v\n%s\n%v", res.Level, text, res.Report)
		}
	})

	// From a SID. The descriptor is a file of alice and of her own group.
	fromSMB := func(r aclmap.Resolver, sddl string) (aclmap.Result, string) {
		t.Helper()
		tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.POSIX, Resolver: r, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		sd, err := ntsd.ParseSDDL(sddl)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), sdSource(t, &sd, false))
		if err != nil {
			t.Fatal(err)
		}
		a := decodePOSIX(t, res.ACL)
		return res, strings.ReplaceAll(strings.TrimSpace(a.String()), "\n", ",")
	}
	groupFace := func(private bool) aclmap.Resolver {
		return w.over(func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool) {
			if to == aclmap.NSUnix && p == (aclmap.Principal{NS: aclmap.NSSID, Kind: aclmap.KindGroup, Name: alice}) {
				return aclmap.Mapping{To: aclmap.GID(ownerGID), OK: true, PrivateGroup: private}, true
			}
			if p.NS == aclmap.NSSID && p.Kind == aclmap.KindGroup && p.Name == w.sids[aclmap.GID(ownerGID)].String() {
				return aclmap.Mapping{}, true // the gid is alice's now, and nobody else's
			}
			return aclmap.Mapping{}, false
		})
	}
	own := "O:" + alice + "G:" + alice + "D:P(A;;FA;;;" + alice + ")(A;;FR;;;WD)"

	t.Run("an entry for the SID is the user's alone", func(t *testing.T) {
		res, text := fromSMB(groupFace(true), own)
		if text != "user::rwx,group::r--,other::r--" || res.UID != ownerUID || res.GID != ownerGID || !res.HasOwner || !res.HasGroup || res.Level != aclmap.Equivalent {
			t.Errorf("level %v, %d:%d\n%s\n%v", res.Level, res.UID, res.GID, text, res.Report)
		}
	})

	t.Run("without the word the SID is a user and a group, and both get the entry", func(t *testing.T) {
		res, text := fromSMB(groupFace(false), own)
		if text != "user::rwx,group::rwx,other::r--" || res.UID != ownerUID || res.GID != ownerGID {
			t.Errorf("level %v, %d:%d\n%s\n%v", res.Level, res.UID, res.GID, text, res.Report)
		}
	})

	t.Run("where only the group answers, the entry is the group's", func(t *testing.T) {
		r := w.over(func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Mapping, bool) {
			if p.NS != aclmap.NSSID || p.Name != alice {
				return aclmap.Mapping{}, false
			}
			if to == aclmap.NSUnix && p.Kind == aclmap.KindGroup {
				return aclmap.Mapping{To: aclmap.GID(groupA), OK: true, PrivateGroup: true}, true
			}
			return aclmap.Mapping{}, true // nobody knows the SID as a user
		})
		res, text := fromSMB(r, "O:"+bob+"G:"+w.sids[aclmap.GID(ownerGID)].String()+"D:P(A;;FA;;;"+bob+")(A;;FR;;;"+alice+")")
		if text != "user::rwx,group::---,group:2001:r--,mask::r--,other::---" || res.Level != aclmap.Equivalent {
			t.Errorf("level %v\n%s\n%v", res.Level, text, res.Report)
		}
	})
}

// answers is a resolver that says whatever its two tables say, true or not:
// one for the way to SIDs and one for the questions the other way round,
// by SID and the kind asked for.
type answers struct {
	toSID map[aclmap.Principal]aclmap.Mapping
	back  map[aclmap.Principal]aclmap.Mapping
}

func (a *answers) Resolve(_ context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	for i, p := range in {
		switch {
		case to == aclmap.NSSID && p.NS == aclmap.NSUnix:
			out[i] = a.toSID[p]
		case to == aclmap.NSUnix && p.NS == aclmap.NSSID:
			out[i] = a.back[p]
		}
	}
	return nil
}

// An answer that is not used is no mapping for its principal, and the name
// in it still counts (I9): the resolver gave that SID to this principal too.
// Each case here used to leave the SID with the principal whose answer
// happened to pass, and so gave it what was meant for the other.
func TestAnswersNotUsedStillCount(t *testing.T) {
	const alice, bob, staff, shared = "S-1-5-21-1-2-3-1000", "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-7777"
	sid := func(s string, kind aclmap.Kind, private bool) aclmap.Mapping {
		return aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSSID, Kind: kind, Name: s}, OK: true, PrivateGroup: private}
	}
	asked := func(s string, kind aclmap.Kind) aclmap.Principal {
		return aclmap.Principal{NS: aclmap.NSSID, Kind: kind, Name: s}
	}
	const none, user, group = aclmap.KindUnknown, aclmap.KindUser, aclmap.KindGroup
	translate := func(t *testing.T, r aclmap.Resolver, text string, uid uint32) (aclmap.Result, string, error) {
		t.Helper()
		a, _, err := posixacl.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := posixacl.Append(nil, &a)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: r, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw, UID: uid, GID: 100})
		if err != nil {
			return res, "", err
		}
		sd := decodeSD(t, res.ACL)
		out, err := sd.SDDL()
		if err != nil {
			t.Fatal(err)
		}
		return res, out, nil
	}
	ambiguous := func(res aclmap.Result) string {
		var who []string
		for _, l := range res.Report.Losses {
			if l.Reason == aclmap.PrincipalAmbiguous {
				who = append(who, l.Who.String())
			}
		}
		slices.Sort(who)
		return strings.Join(slices.Compact(who), " ")
	}

	t.Run("a second group with the SID of a user who has a private group", func(t *testing.T) {
		// Asked back, the SID is alice's and the group of it her
		// private group. The resolver gave it to gid 2001 as well.
		r := &answers{
			toSID: map[aclmap.Principal]aclmap.Mapping{
				aclmap.UID(1000): sid(alice, none, false),
				aclmap.UID(1001): sid(bob, none, false),
				aclmap.GID(100):  sid(staff, none, false),
				aclmap.GID(5000): sid(alice, none, true),
				aclmap.GID(2001): sid(alice, none, false),
			},
			back: map[aclmap.Principal]aclmap.Mapping{
				asked(alice, user):  {To: aclmap.UID(1000), OK: true},
				asked(alice, group): {To: aclmap.GID(5000), OK: true, PrivateGroup: true},
				asked(bob, user):    {To: aclmap.UID(1001), OK: true},
				asked(staff, group): {To: aclmap.GID(100), OK: true},
			},
		}
		for _, text := range []string{
			"user::rwx\ngroup::r-x\ngroup:2001:r-x\nmask::r-x\nother::r-x",
			"user::rwx\ngroup::r-x\ngroup:2001:r-x\ngroup:5000:r-x\nmask::r-x\nother::r-x",
		} {
			// Alice owns the file, so there is nothing to write it for.
			_, _, err := translate(t, r, text, 1000)
			if !errors.Is(err, aclmap.ErrUnmappable) {
				t.Fatalf("a file of alice: %v, want ErrUnmappable", err)
			}
			for _, name := range []string{"uid:1000", "gid:2001"} {
				if !strings.Contains(err.Error(), name) {
					t.Errorf("the error does not name %s: %v", name, err)
				}
			}
		}
		// In a file of bob's she is a name in the ACL. Nothing is written
		// for the SID, for her or for either group.
		res, out, err := translate(t, r, "user::rwx\nuser:1000:rwx\ngroup::r-x\ngroup:2001:r-x\ngroup:5000:r-x\nmask::rwx\nother::r-x", 1001)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, alice+")") {
			t.Errorf("an entry for the shared SID: %s", out)
		}
		if got, want := ambiguous(res), "gid:2001 gid:5000 uid:1000"; got != want {
			t.Errorf("reported as sharing a name: %s, want %s\n%v", got, want, res.Report)
		}
		if res.Level != aclmap.Conservative {
			t.Errorf("level %v, want conservative", res.Level)
		}
	})

	// The word "private" makes these answers void. A void answer must not
	// get further than the same answer without the word, which is a clash.
	for _, c := range []struct {
		name string
		text string
		a, b aclmap.Principal
		kind aclmap.Kind
		want string
	}{
		{"the word about a user", "user::rwx\nuser:1001:rwx\nuser:1999:r--\ngroup::r--\nmask::rwx\nother::r--", aclmap.UID(1001), aclmap.UID(1999), none, "uid:1001 uid:1999"},
		{"the word with a SID called a group's", "user::rwx\ngroup::r--\ngroup:2001:r--\ngroup:2002:rwx\nmask::rwx\nother::r--", aclmap.GID(2002), aclmap.GID(2001), group, "gid:2001 gid:2002"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var outs [2]string
			for i, word := range []bool{false, true} {
				r := &answers{toSID: map[aclmap.Principal]aclmap.Mapping{
					aclmap.UID(1000): sid(alice, none, false),
					aclmap.GID(100):  sid(staff, none, false),
					c.a:              sid(shared, c.kind, false),
					c.b:              sid(shared, c.kind, word),
				}}
				res, out, err := translate(t, r, c.text, 1000)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(out, shared) {
					t.Errorf("word %v: an entry for the shared SID: %s", word, out)
				}
				if got := ambiguous(res); got != c.want {
					t.Errorf("word %v: reported as sharing a name: %s, want %s", word, got, c.want)
				}
				if res.Level != aclmap.Conservative {
					t.Errorf("word %v: level %v, want conservative", word, res.Level)
				}
				outs[i] = out + "\n" + res.Report.String()
			}
			if outs[0] != outs[1] {
				t.Errorf("the word changes the result:\n%s\n\n%s", outs[0], outs[1])
			}
		})
	}

	t.Run("questions the other way round answered for users alone", func(t *testing.T) {
		// No word anywhere. The group loses the SID for being a user's
		// as well, and the user must not keep it for that.
		r := &answers{
			toSID: map[aclmap.Principal]aclmap.Mapping{
				aclmap.UID(1000): sid(alice, none, false),
				aclmap.GID(100):  sid(staff, none, false),
				aclmap.GID(2001): sid(alice, none, false),
			},
			back: map[aclmap.Principal]aclmap.Mapping{
				asked(alice, user): {To: aclmap.UID(1000), OK: true},
			},
		}
		_, _, err := translate(t, r, "user::rwx\ngroup::r-x\ngroup:2001:r-x\nmask::r-x\nother::r-x", 1000)
		if !errors.Is(err, aclmap.ErrUnmappable) {
			t.Fatalf("%v, want ErrUnmappable", err)
		}
	})

	t.Run("a SID called a group's in the answer for one user and given to another", func(t *testing.T) {
		r := &answers{toSID: map[aclmap.Principal]aclmap.Mapping{
			aclmap.UID(1000): sid(alice, none, false),
			aclmap.GID(100):  sid(staff, none, false),
			aclmap.UID(1001): sid(shared, none, false),
			aclmap.UID(1999): sid(shared, group, false),
		}}
		res, out, err := translate(t, r, "user::rwx\nuser:1001:rwx\nuser:1999:r--\ngroup::r--\nmask::rwx\nother::r--", 1000)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, shared) {
			t.Errorf("an entry for the shared SID: %s", out)
		}
		if got, want := ambiguous(res), "uid:1001 uid:1999"; got != want {
			t.Errorf("reported as sharing a name: %s, want %s", got, want)
		}
	})

	// The uid a group has so that it can own files, beside the group
	// itself, is no clash (I10), and the group keeps its SID: where the
	// answer for the uid calls the SID a group's, and where the answer for
	// the group does, however the uid lost the SID.
	const both = "user::rwx\nuser:3000:rwx\ngroup::r--\ngroup:2002:rwx\nmask::rwx\nother::r--"
	for _, c := range []struct {
		name       string
		uid, gid   aclmap.Kind // what the two answers call the SID
		backAsUser bool        // asked back, the SID is the uid's as well
	}{
		{"both answers call the SID a group's", group, group, false},
		{"the answer for the uid calls the SID a group's", group, none, false},
		{"the answer for the group does, and the uid loses the SID when it is asked back", user, group, true},
	} {
		t.Run("the uid of a group beside the group: "+c.name, func(t *testing.T) {
			r := &answers{
				toSID: map[aclmap.Principal]aclmap.Mapping{
					aclmap.UID(1000): sid(alice, none, false),
					aclmap.GID(100):  sid(staff, none, false),
					aclmap.UID(3000): sid(shared, c.uid, false),
					aclmap.GID(2002): sid(shared, c.gid, false),
				},
				back: map[aclmap.Principal]aclmap.Mapping{
					asked(shared, group): {To: aclmap.GID(2002), OK: true},
				},
			}
			if c.backAsUser {
				r.back[asked(shared, user)] = aclmap.Mapping{To: aclmap.UID(3000), OK: true}
			}
			res, out, err := translate(t, r, both, 1000)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, "(A;;0x1201bf;;;"+shared+")") {
				t.Errorf("no entry for the group: %s", out)
			}
			if got, want := ambiguous(res), "uid:3000"; got != want {
				t.Errorf("reported as sharing a name: %s, want %s", got, want)
			}
		})
	}

	t.Run("a uid and a gid with one SID, and nothing said of what it is", func(t *testing.T) {
		// Asked back, the SID is the group's and no user's. The uid
		// was given it all the same, so the group does not keep it:
		// a resolver that states no kinds loses that mapping (I10).
		r := &answers{
			toSID: map[aclmap.Principal]aclmap.Mapping{
				aclmap.UID(1000): sid(alice, none, false),
				aclmap.GID(100):  sid(staff, none, false),
				aclmap.UID(3000): sid(shared, none, false),
				aclmap.GID(2002): sid(shared, none, false),
			},
			back: map[aclmap.Principal]aclmap.Mapping{
				asked(shared, group): {To: aclmap.GID(2002), OK: true},
			},
		}
		res, out, err := translate(t, r, both, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, shared) {
			t.Errorf("an entry for the shared SID: %s", out)
		}
		if got, want := ambiguous(res), "gid:2002 uid:3000"; got != want {
			t.Errorf("reported as sharing a name: %s, want %s", got, want)
		}
	})
}

// withRole returns the world with every requester in it twice: as before,
// and as a holder of the role.
func (w *world) withRole(role string) *world {
	out := *w
	double := func(list []aclmaptest.Requester) []aclmaptest.Requester {
		all := slices.Clone(list)
		for _, r := range list {
			r.Special = append(slices.Clone(r.Special), role)
			all = append(all, r)
		}
		return all
	}
	out.requesters, out.everyone = double(w.requesters), double(w.everyone)
	return &out
}

// TestRolePrincipals translates entry lists that name a role, AUTHENTICATED@
// or Authenticated Users. No id says who holds a role, so a POSIX ACL has no
// entry for one: what the role is denied may be denied to anyone, and what
// it is allowed arrives for nobody. Every requester asks twice, with the role
// and without it. Between NFSv4 and Windows the role is carried as it is.
func TestRolePrincipals(t *testing.T) {
	w := newWorld(t).withRole(nfs4acl.Authenticated)
	tgs := w.targets(t,
		[]aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB},
		[]aclmap.Policy{{}})
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(53, uint64(shard)))
		for i := range rounds(150, 2000) {
			isDir := i%2 == 1
			a := randomNFS4(rng, isDir, false, i%3 == 0)
			for j := range a.ACEs {
				if rng.IntN(3) == 0 {
					a.ACEs[j].Who = nfs4acl.Authenticated
					a.ACEs[j].Flags &^= nfs4acl.IdentifierGroup
				}
			}
			s := newSubject(t, nfs4Source(t, &a, isDir), a.String)
			for _, tg := range tgs {
				w.check(t, c, s, tg)
				if isDir {
					w.checkChildren(t, c, s, tg)
				}
			}

			sd := w.randomSD(rng, isDir, false)
			for j := range sd.DACL.ACEs {
				e := &sd.DACL.ACEs[j]
				if e.SID != ntsd.CreatorOwner && e.SID != ntsd.CreatorGroup && e.SID != ntsd.OwnerRights && rng.IntN(3) == 0 {
					e.SID = ntsd.AuthenticatedUsers
				}
			}
			s = newSubject(t, sdSource(t, &sd, isDir), func() string { text, _ := sd.SDDL(); return text })
			for _, tg := range tgs {
				w.check(t, c, s, tg)
				if isDir {
					w.checkChildren(t, c, s, tg)
				}
			}
		}
	})
	t.Log(sum.String())
	if sum.errUnmappable != 0 {
		t.Errorf("%d translations failed for a principal although all are mapped", sum.errUnmappable)
	}
}

// hiding is a resolver that does not know some of the world's identities,
// in either direction. They still exist on both sides and ask for access
// like everybody else; only the translator cannot connect their two names.
type hiding struct {
	inner  aclmap.Resolver
	hidden map[aclmap.Principal]bool
}

func (h hiding) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	if err := h.inner.Resolve(ctx, to, in, out); err != nil {
		return err
	}
	for i := range in {
		if h.hidden[in[i]] || (out[i].OK && h.hidden[out[i].To]) {
			out[i] = aclmap.Mapping{}
		}
	}
	return nil
}

// hide returns a resolver that knows everybody but the given uids and gids.
func (w *world) hide(t testing.TB, ids ...aclmap.Principal) hiding {
	t.Helper()
	h := hiding{inner: w.table, hidden: map[aclmap.Principal]bool{}}
	out := make([]aclmap.Mapping, len(ids))
	for _, ns := range []aclmap.Namespace{aclmap.NSNFS4, aclmap.NSSID} {
		if err := w.table.Resolve(context.Background(), ns, ids, out); err != nil {
			t.Fatal(err)
		}
		for i, m := range out {
			if !m.OK {
				t.Fatalf("%v is not in the table", ids[i])
			}
			h.hidden[m.To] = true
		}
	}
	for _, id := range ids {
		h.hidden[id] = true
	}
	return h
}

func (w *world) targetsWith(t testing.TB, r aclmap.Resolver, dests []aclmap.System, policies []aclmap.Policy) []target {
	t.Helper()
	var list []target
	for _, p := range dests {
		for _, pol := range policies {
			tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: p, Policy: pol, Resolver: r, CacheSize: -1})
			if err != nil {
				t.Fatal(err)
			}
			list = append(list, target{tr, pol})
		}
	}
	return list
}

// TestUnmappedPrincipals covers rules A8, N6, P10 and K5: a user and a group the
// resolver does not know. Whatever is left out for them, nobody gains by it,
// and the level and the report say what they lose.
func TestUnmappedPrincipals(t *testing.T) {
	w := newWorld(t)
	all := []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB}
	resolvers := []hiding{
		w.hide(t, aclmap.UID(namedUID)),
		w.hide(t, aclmap.GID(groupB)),
		w.hide(t, aclmap.UID(namedUID), aclmap.GID(groupA), aclmap.GID(groupB)),
	}
	// A SID does not say whether it stands for a user or a group. Where the
	// SID of the hidden user has no mapping, it may as well be that of a
	// group for all the translator can tell, and a Windows source is then
	// asked by members of that group too. (Where it has a mapping, the
	// mapping says that it is a user.)
	members := w.withMembersOf(namedUID)
	var tgs, tgsUserHidden []target
	for _, r := range resolvers {
		list := w.targetsWith(t, r, all, []aclmap.Policy{{}})
		if r.hidden[aclmap.UID(namedUID)] {
			tgsUserHidden = append(tgsUserHidden, list...)
		} else {
			tgs = append(tgs, list...)
		}
	}
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(37, uint64(shard)))
		for i := range rounds(150, 2500) {
			isDir := i%4 == 3
			a := randomPOSIX(rng)
			s := newSubject(t, posixSource(t, &a, isDir), a.String)
			if isDir && i%8 == 3 {
				def := randomPOSIX(rng)
				src := s.src
				var err error
				if src.DefaultACL, err = posixacl.Append(nil, &def); err != nil {
					t.Fatal(err)
				}
				s = newSubject(t, src, func() string { return posixacl.Format(&a, &def) })
			}
			for _, tg := range slices.Concat(tgs, tgsUserHidden) {
				w.check(t, c, s, tg)
			}

			n := randomNFS4(rng, isDir, false, i%3 == 0)
			s = newSubject(t, nfs4Source(t, &n, isDir), n.String)
			for _, tg := range slices.Concat(tgs, tgsUserHidden) {
				w.check(t, c, s, tg)
			}

			sd := w.randomSD(rng, isDir, false)
			s = newSubject(t, sdSource(t, &sd, isDir), func() string { text, _ := sd.SDDL(); return text })
			for _, tg := range tgs {
				w.check(t, c, s, tg)
			}
			for _, tg := range tgsUserHidden {
				members.check(t, c, s, tg)
			}

			// What a server that keeps POSIX ACLs shows for the POSIX ACL.
			shown, err := w.target(t, aclmap.LinuxNFSServer, aclmap.Policy{}).tr.Translate(context.Background(), posixSource(t, &a, isDir))
			if err != nil {
				t.Fatal(err)
			}
			s = w.serverSubject(t, shown.ACL, isDir, true)
			for _, tg := range slices.Concat(tgs, tgsUserHidden) {
				w.check(t, c, s, tg)
			}
		}
	})
	t.Log(sum.String())
	if sum.errUnmappable == 0 || sum.levels[aclmap.Conservative] == 0 {
		t.Error("the test met no unmapped principal")
	}
}
