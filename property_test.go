package aclmap_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/aclmaptest"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
)

// The tests in this file do not look at what the translator writes. They ask
// what the source lets each requester do and what the result lets it do, with
// the evaluators of package aclmaptest, which share no code with the
// translator, and compare the answers:
//
//   - never wider: what the result allows, the source allowed (rule T2);
//   - the level is true: "equivalent" means no answer differs (T3);
//   - the level is earned: "conservative" means some answer really is
//     stricter, and "widened" appears only with an opt-in (T4, T5).
//
// A requester is a user and the set of groups it is in. All of them are
// tried: the owner, a user with an entry by name and a user with none, each
// in every combination of the groups an ACL can name.
//
// By default the enumerations are sampled and the random tests are short.
// ACLMAP_FULL=1 runs all of it, which takes more than the ten minutes go test
// allows by default: run it with -timeout 60m.

const (
	ownerUID, namedUID, strangerUID = 1000, 1001, 1999
	ownerGID, groupA, groupB        = 100, 2001, 2002
	// outsiderUID owns nothing, creates nothing and is named by no ACL. On
	// an object created by the stranger it is the one user who is neither
	// the owner nor somebody with an entry.
	outsiderUID = 1998
)

const worldTable = `
u1000  alice@example.com     S-1-5-21-1-2-3-1000
u1001  bob@example.com       S-1-5-21-1-2-3-1001
u1999  mallory@example.com   S-1-5-21-1-2-3-1999
u1998  trent@example.com     S-1-5-21-1-2-3-1998
g100   staff@example.com     S-1-5-21-1-2-3-513
g2001  eng@example.com       S-1-5-21-1-2-3-2001
g2002  qa@example.com        S-1-5-21-1-2-3-2002
`

// world is the set of identities the tests use, in every namespace.
type world struct {
	table *idmap.Table
	// requesters ask about an object owned by ownerUID. everyone has the
	// outsider as well, for objects that somebody else creates.
	requesters []aclmaptest.Requester
	everyone   []aclmaptest.Requester
	names      map[aclmap.Principal]string
	byName     map[string]aclmap.Principal
	sids       map[aclmap.Principal]ntsd.SID
	// noCreator, where set, says who is left out when new objects are
	// created.
	noCreator func(creator) bool
	// privateGroups says that some groups of this world are private: they
	// have one member each (rules I11 to I13). The translator reckons
	// with any membership when it words a report, so it may name a loss
	// for a requester this world does not have: somebody in a private
	// group who is not its user. Whether a reported loss is earned (T4)
	// is therefore not asked here. Never wider (T2) and a true level (T3)
	// are.
	privateGroups bool
}

func newWorld(t testing.TB) *world {
	t.Helper()
	table, err := idmap.ParseTable(strings.NewReader(worldTable))
	if err != nil {
		t.Fatal(err)
	}
	w := &world{table: table, names: map[aclmap.Principal]string{}, byName: map[string]aclmap.Principal{}, sids: map[aclmap.Principal]ntsd.SID{}}
	ids := []aclmap.Principal{
		aclmap.UID(ownerUID), aclmap.UID(namedUID), aclmap.UID(strangerUID), aclmap.UID(outsiderUID),
		aclmap.GID(ownerGID), aclmap.GID(groupA), aclmap.GID(groupB),
	}
	out := make([]aclmap.Mapping, len(ids))
	if err := table.Resolve(context.Background(), aclmap.NSNFS4, ids, out); err != nil {
		t.Fatal(err)
	}
	for i, m := range out {
		w.names[ids[i]] = m.To.Name
		w.byName[m.To.Name] = ids[i]
	}
	if err := table.Resolve(context.Background(), aclmap.NSSID, ids, out); err != nil {
		t.Fatal(err)
	}
	for i, m := range out {
		sid, err := ntsd.ParseSID(m.To.Name)
		if err != nil {
			t.Fatal(err)
		}
		w.sids[ids[i]] = sid
	}
	gids := []uint32{ownerGID, groupA, groupB}
	for _, uid := range []uint32{ownerUID, namedUID, strangerUID, outsiderUID} {
		for set := 0; set < 1<<len(gids); set++ {
			r := aclmaptest.Requester{UID: uid, User: w.names[aclmap.UID(uid)], SID: w.sids[aclmap.UID(uid)]}
			for i, gid := range gids {
				if set&(1<<i) != 0 {
					r.GIDs = append(r.GIDs, gid)
					r.Groups = append(r.Groups, w.names[aclmap.GID(gid)])
					r.GroupSIDs = append(r.GroupSIDs, w.sids[aclmap.GID(gid)])
				}
			}
			w.everyone = append(w.everyone, r)
		}
	}
	w.requesters = w.everyone[:3<<len(gids)]
	return w
}

// withMembersOf returns the world with more requesters in it: every user
// once more as a member of a group that has the SID of the given user. A SID
// does not say whether it stands for a user or a group, so a translator that
// finds no mapping for one has to reckon with both, and so do the tests. For
// sources that name principals in another way the added requesters ask what
// the others ask.
func (w *world) withMembersOf(uid uint32) *world {
	sid := w.sids[aclmap.UID(uid)]
	out := *w
	out.requesters = slices.Clone(w.requesters)
	for _, r := range w.requesters {
		if r.UID == uid {
			continue
		}
		r.GroupSIDs = append(slices.Clone(r.GroupSIDs), sid)
		out.requesters = append(out.requesters, r)
	}
	out.everyone = out.requesters
	return &out
}

// target is a translator and the policy it was made with.
type target struct {
	tr     *aclmap.Translator
	policy aclmap.Policy
}

func (w *world) target(t testing.TB, p aclmap.System, policy aclmap.Policy) target {
	t.Helper()
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: p, Policy: policy, Resolver: w.table, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	return target{tr, policy}
}

func (w *world) targets(t testing.TB, dests []aclmap.System, policies []aclmap.Policy) []target {
	var list []target
	for _, p := range dests {
		for _, pol := range policies {
			list = append(list, w.target(t, p, pol))
		}
	}
	return list
}

// decider says whether a requester may use all the rights in bits.
type decider func(r *aclmaptest.Requester, bits uint32) bool

// lettersFor returns the POSIX permissions that cover bits, and false when
// bits holds a right POSIX permissions do not stand for.
func lettersFor(bits uint32, isDir bool) (posixacl.Perm, bool) {
	var p posixacl.Perm
	for _, one := range []posixacl.Perm{posixacl.Read, posixacl.Write, posixacl.Execute} {
		if bits&aclmaptest.DataBits(one, isDir) != 0 {
			p |= one
		}
	}
	return p, bits&^aclmaptest.DataBits(p, isDir) == 0
}

// stickyBit is the sticky bit of a mode.
const stickyBit = 0o1000

// posixDecider reads a POSIX ACL as Linux does, or with linux false as
// acl(5) defines it. sticky says that the object is a sticky directory: w
// then lets anyone but the owner add to the directory and remove what they
// own, and the right to remove any child is the owner's alone.
func posixDecider(a *posixacl.ACL, obj aclmaptest.Object, linux, sticky bool) decider {
	return func(r *aclmaptest.Requester, bits uint32) bool {
		removes := obj.IsDir
		if sticky && obj.IsDir && r.UID != obj.OwnerUID {
			if bits&nfs4acl.DeleteChild != 0 {
				return false
			}
			removes = false
		}
		p, ok := lettersFor(bits, removes)
		if !ok {
			return false
		}
		if linux {
			return aclmaptest.LinuxAllows(a, obj, r, p)
		}
		return aclmaptest.PosixAllows(a, obj, r, p)
	}
}

// nfs4Decider reads the ACL by the rules of RFC 8881 and adds what the
// servers add: the owner of an object may read and change its ACL whatever
// the ACL says.
func nfs4Decider(a *nfs4acl.ACL, obj aclmaptest.Object) decider {
	return func(r *aclmaptest.Requester, bits uint32) bool {
		granted := aclmaptest.NFS4Granted(a, obj, r)
		if r.UID == obj.OwnerUID {
			granted |= nfs4acl.ReadACL | nfs4acl.WriteACL
		}
		return bits&^granted == 0
	}
}

func ntDecider(sd *ntsd.SD) decider {
	return func(r *aclmaptest.Requester, bits uint32) bool { return bits&^aclmaptest.NTGranted(sd, r) == 0 }
}

func decodeNFS4(t testing.TB, raw []byte, flagged bool) nfs4acl.ACL {
	t.Helper()
	var a nfs4acl.ACL
	var err error
	if flagged {
		err = nfs4acl.DecodeFlagged(&a, raw)
	} else {
		err = nfs4acl.Decode(&a, raw)
	}
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func decodeSD(t testing.TB, raw []byte) ntsd.SD {
	t.Helper()
	var sd ntsd.SD
	if err := ntsd.Decode(&sd, raw); err != nil {
		t.Fatal(err)
	}
	return sd
}

func decodePOSIX(t testing.TB, raw []byte) posixacl.ACL {
	t.Helper()
	var a posixacl.ACL
	if err := posixacl.Decode(&a, raw); err != nil {
		t.Fatal(err)
	}
	return a
}

// subject is a source with what the tests need to know about it.
type subject struct {
	src      aclmap.Source
	describe func() string
	model    aclmap.Model // POSIX for a source that is only a mode
	// from reads the source as it really behaves, which for a POSIX ACL is
	// what Linux does. floor reads a POSIX ACL as acl(5) defines it, which
	// is never more and in one corner less.
	from, floor decider
	// inherits says that the source has something for new objects to
	// inherit.
	inherits bool
	// modeShown says that the mode of the source is the mode of the object
	// the ACL was read from, for a source of a server that keeps POSIX
	// ACLs. maskKept is the mask that server keeps, where it holds more
	// than the entries do.
	modeShown bool
	maskKept  posixacl.Perm
}

func newSubject(t testing.TB, src aclmap.Source, describe func() string) *subject {
	t.Helper()
	s := &subject{src: src, describe: describe, model: src.System.Model}
	obj := aclmaptest.Object{OwnerUID: src.UID, OwnerGID: src.GID, IsDir: src.IsDir}
	switch {
	case src.System.Model == aclmap.POSIXACL || (src.System.Model == aclmap.NFS4ACL && len(src.ACL) == 0):
		s.model = aclmap.POSIXACL
		a := posixacl.FromMode(src.Mode)
		if len(src.ACL) > 0 {
			a = decodePOSIX(t, src.ACL)
		}
		sticky := src.IsDir && src.Mode&stickyBit != 0
		s.from, s.floor = posixDecider(&a, obj, true, sticky), posixDecider(&a, obj, false, sticky)
		s.inherits = src.IsDir && len(src.DefaultACL) > 0
	case src.System.Model == aclmap.NFS4ACL:
		a := decodeNFS4(t, src.ACL, src.System.ACLFlags)
		s.from = nfs4Decider(&a, obj)
		s.floor = s.from
		s.inherits = src.IsDir && slices.ContainsFunc(a.ACEs, func(e nfs4acl.ACE) bool {
			return e.Flags&(nfs4acl.FileInherit|nfs4acl.DirectoryInherit) != 0
		})
	default:
		sd := decodeSD(t, src.ACL)
		s.from = ntDecider(&sd)
		s.floor = s.from
		s.inherits = src.IsDir && slices.ContainsFunc(sd.DACL.ACEs, func(e ntsd.ACE) bool {
			return e.Flags&(ntsd.ObjectInherit|ntsd.ContainerInherit) != 0
		})
	}
	return s
}

// serverSubject is an NFSv4 ACL as a server that keeps POSIX ACLs shows it.
// What that server lets a requester do is what the POSIX ACL behind it says,
// and that ACL comes from the model in asServer.
func (w *world) serverSubject(t testing.TB, raw []byte, isDir, withMode bool) *subject {
	return w.stickyServerSubject(t, raw, isDir, withMode, false)
}

// stickyServerSubject is serverSubject for a directory that may have the
// sticky bit.
func (w *world) stickyServerSubject(t testing.TB, raw []byte, isDir, withMode, sticky bool) *subject {
	t.Helper()
	access, def := w.asServer(t, raw, isDir)
	src := aclmap.Source{System: aclmap.LinuxNFSServer, ACL: raw, UID: ownerUID, GID: ownerGID, IsDir: isDir}
	if withMode {
		src.Mode = access.Mode()
	}
	sticky = sticky && isDir
	if sticky {
		src.Mode |= stickyBit
	}
	obj := aclmaptest.Object{OwnerUID: ownerUID, OwnerGID: ownerGID, IsDir: isDir}
	return &subject{
		src:   src,
		model: aclmap.POSIXACL,
		describe: func() string {
			a := decodeNFS4(t, raw, false)
			return fmt.Sprintf("%s\nwhich the server keeps as:\n%s", a.String(), posixacl.Format(&access, &def))
		},
		from:      posixDecider(&access, obj, true, sticky),
		floor:     posixDecider(&access, obj, false, sticky),
		inherits:  len(def.Entries) > 0,
		modeShown: withMode,
	}
}

// widerMaskSubject is serverSubject for a server that keeps a mask beyond
// what its entries hold: one set by a chmod or by hand, or one that stayed
// when a named entry went. The entries it shows are the same, since a mask
// that holds them all hides nothing, and the group bits of the mode are that
// mask. It returns false when the mask the server makes is everything
// already.
func (w *world) widerMaskSubject(t testing.TB, rng *rand.Rand, raw []byte, isDir bool) (*subject, bool) {
	t.Helper()
	access, def := w.asServer(t, raw, isDir)
	at := slices.IndexFunc(access.Entries, func(e posixacl.Entry) bool { return e.Tag == posixacl.Mask })
	if at < 0 {
		group := access.Entries[slices.IndexFunc(access.Entries, func(e posixacl.Entry) bool { return e.Tag == posixacl.GroupObj })].Perm
		access.Entries = append(access.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: group, ID: posixacl.UndefinedID})
		access.Sort()
		at = slices.IndexFunc(access.Entries, func(e posixacl.Entry) bool { return e.Tag == posixacl.Mask })
	}
	more := posixacl.Perm(1+rng.IntN(7)) &^ access.Entries[at].Perm
	if more == 0 {
		return nil, false
	}
	access.Entries[at].Perm |= more
	if err := access.Valid(); err != nil {
		t.Fatal(err)
	}
	obj := aclmaptest.Object{OwnerUID: ownerUID, OwnerGID: ownerGID, IsDir: isDir}
	return &subject{
		src:   aclmap.Source{System: aclmap.LinuxNFSServer, ACL: raw, UID: ownerUID, GID: ownerGID, IsDir: isDir, Mode: access.Mode()},
		model: aclmap.POSIXACL,
		describe: func() string {
			a := decodeNFS4(t, raw, false)
			return fmt.Sprintf("%s\nbeside mode %04o, which the server keeps as:\n%s", a.String(), access.Mode(), posixacl.Format(&access, &def))
		},
		from:      posixDecider(&access, obj, true, false),
		floor:     posixDecider(&access, obj, false, false),
		inherits:  len(def.Entries) > 0,
		modeShown: true,
		maskKept:  access.Entries[at].Perm,
	}, true
}

// asServer returns the POSIX ACLs that a server which keeps POSIX ACLs
// stores for an NFSv4 ACL it is sent, by the model in package aclmaptest,
// which shares nothing with the translator.
func (w *world) asServer(t testing.TB, raw []byte, isDir bool) (access, def posixacl.ACL) {
	t.Helper()
	acl := decodeNFS4(t, raw, false)
	access, def, err := aclmaptest.POSIXServer(&acl, func(who string, group bool) (uint32, bool) {
		p, ok := w.byName[who]
		return p.ID, ok && (p.Kind == aclmap.KindGroup) == group
	}, isDir)
	if err != nil {
		t.Fatalf("%v\n%s", err, acl.String())
	}
	return access, def
}

// resultDecider reads the result of a translation as its destination would.
// uid and gid are the owner and group the object has there.
func (w *world) resultDecider(t testing.TB, res *aclmap.Result, dest aclmap.System, uid, gid uint32, isDir bool) decider {
	t.Helper()
	obj := aclmaptest.Object{OwnerUID: uid, OwnerGID: gid, IsDir: isDir}
	// The destination has the sticky bit if the result carries it.
	sticky := isDir && res.Mode&stickyBit != 0
	switch res.System.Model {
	case aclmap.POSIXACL:
		a := decodePOSIX(t, res.ACL)
		if err := a.Valid(); err != nil {
			t.Fatalf("the result is not a valid POSIX ACL: %v\n%s", err, a.String())
		}
		return posixDecider(&a, obj, true, sticky)
	case aclmap.NFS4ACL:
		if dest.POSIXBacked {
			a, _ := w.asServer(t, res.ACL, isDir)
			return posixDecider(&a, obj, true, sticky)
		}
		a := decodeNFS4(t, res.ACL, res.System.ACLFlags)
		return nfs4Decider(&a, obj)
	default:
		sd := decodeSD(t, res.ACL)
		return ntDecider(&sd)
	}
}

// The rights two entry lists are compared on: the thirteen both models have,
// SYNCHRONIZE excepted.
const comparedBits = 0x000f01ff

var (
	questionsMu    sync.Mutex
	questionsCache = map[[2]bool][]uint32{}
)

// questions returns the sets of rights each requester is asked about. Between
// a POSIX ACL and an entry list those are all combinations of the data
// rights; between two entry lists every right on its own is enough, since
// both sides grant rights one by one.
func questions(entryLists, isDir bool) []uint32 {
	questionsMu.Lock()
	defer questionsMu.Unlock()
	key := [2]bool{entryLists, isDir}
	if q, ok := questionsCache[key]; ok {
		return q
	}
	var q []uint32
	if entryLists {
		for b := uint32(1); b <= comparedBits; b <<= 1 {
			if b&comparedBits != 0 {
				q = append(q, b)
			}
		}
	} else {
		var single []uint32
		all := aclmaptest.DataBits(posixacl.All, isDir)
		for b := uint32(1); b <= all; b <<= 1 {
			if b&all != 0 {
				single = append(single, b)
			}
		}
		for set := 1; set < 1<<len(single); set++ {
			var bits uint32
			for i, b := range single {
				if set&(1<<i) != 0 {
					bits |= b
				}
			}
			q = append(q, bits)
		}
	}
	questionsCache[key] = q
	return q
}

// difference is what comparing a source and a result found.
type difference struct {
	wider, stricter   bool
	widerAt, strictAt string
}

// compare asks every requester every question on both sides. from says what
// the source did, floor what it allowed at least, to what the result allows.
func (w *world) compare(from, floor, to decider, qs []uint32) difference {
	return compareAmong(w.requesters, from, floor, to, qs)
}

func compareAmong(requesters []aclmaptest.Requester, from, floor, to decider, qs []uint32) difference {
	var d difference
	for i := range requesters {
		r := &requesters[i]
		for _, q := range qs {
			b := to(r, q)
			if b && !d.wider && !floor(r, q) {
				d.wider, d.widerAt = true, fmt.Sprintf("uid %d in groups %v gets %s", r.UID, r.GIDs, aclmap.RightsString(q))
			}
			if !b && !d.stricter && from(r, q) {
				d.stricter, d.strictAt = true, fmt.Sprintf("uid %d in groups %v loses %s", r.UID, r.GIDs, aclmap.RightsString(q))
			}
		}
	}
	return d
}

type tally struct {
	total, failed    int
	levels           [4]int
	errUnmappable    int
	errRepresentable int
}

func (c *tally) add(o *tally) {
	c.total += o.total
	c.failed += o.failed
	c.errUnmappable += o.errUnmappable
	c.errRepresentable += o.errRepresentable
	for i := range c.levels {
		c.levels[i] += o.levels[i]
	}
}

func (c *tally) String() string {
	return fmt.Sprintf("%d translations: %d lossless, %d equivalent, %d conservative, %d widened, %d refused",
		c.total, c.levels[aclmap.Lossless], c.levels[aclmap.Equivalent], c.levels[aclmap.Conservative], c.levels[aclmap.Widened], c.failed)
}

// check translates a subject for a target and holds the result against the
// rules.
func (w *world) check(t *testing.T, c *tally, s *subject, tg target) {
	src, dest, policy := s.src, tg.tr.To(), tg.policy
	c.total++
	res, err := tg.tr.Translate(context.Background(), src)
	if err != nil {
		c.failed++
		switch {
		case errors.Is(err, aclmap.ErrNotRepresentable):
			c.errRepresentable++
		case errors.Is(err, aclmap.ErrUnmappable):
			c.errUnmappable++
		default:
			t.Fatalf("%s\nto %s: %v", s.describe(), dest.String(), err)
		}
		return
	}
	c.levels[res.Level]++
	fail := func(format string, args ...any) {
		t.Helper()
		got, _ := resultText(&res)
		t.Fatalf("%s\nto %s (policy %+v), level %v:\n%s\nreport:\n%s\n%s", s.describe(), dest.String(), policy, res.Level, got, res.Report, fmt.Sprintf(format, args...))
	}

	if res.System != dest || res.IsDir != src.IsDir {
		fail("E5: the result says it is for %v, directory %v; it was made for %v from a source with directory %v", res.System, res.IsDir, dest, src.IsDir)
	}
	uid, gid := src.UID, src.GID
	if src.System.Model == aclmap.SecurityDescriptor && res.System.Model != aclmap.SecurityDescriptor {
		if !res.HasOwner || !res.HasGroup {
			fail("the result names no owner")
		}
		uid, gid = res.UID, res.GID
	}
	dstModel := res.System.Model
	if dest.POSIXBacked {
		dstModel = aclmap.POSIXACL
	}
	// What was gained is measured against the stricter reading of a POSIX
	// source, unless the destination keeps a POSIX ACL too and so reads it
	// the same way the source did.
	floor := s.floor
	if dstModel == aclmap.POSIXACL {
		floor = s.from
	}
	entryLists := s.model != aclmap.POSIXACL && dstModel != aclmap.POSIXACL
	to := w.resultDecider(t, &res, dest, uid, gid, src.IsDir)
	d := w.compare(s.from, floor, to, questions(entryLists, src.IsDir))

	if problem := w.modeProblem(t, &res, dest, to, uid, gid); problem != "" {
		fail("%s", problem)
	}

	hasEffect := func(e aclmap.Effect) bool {
		return slices.ContainsFunc(res.Report.Losses, func(l aclmap.Loss) bool { return l.Effect == e })
	}
	optIn := policy.Compatible || policy.Widen != 0

	if d.wider && !optIn {
		fail("T2: wider than the source: %s", d.widerAt)
	}
	if hasEffect(aclmap.Wider) != (res.Level == aclmap.Widened) {
		fail("T4: level and report disagree about wider")
	}
	if res.Level == aclmap.Widened && !optIn {
		fail("T5: widened without an opt-in")
	}
	if d.wider && res.Level != aclmap.Widened {
		fail("T3: wider (%s) and not said so", d.widerAt)
	}
	if res.Level >= aclmap.Equivalent && (d.stricter || d.wider) {
		fail("T3: the level says nothing differs, but: %s %s", d.strictAt, d.widerAt)
	}
	if res.Level == aclmap.Conservative {
		if !hasEffect(aclmap.Stricter) {
			fail("T4: conservative without a stricter line")
		}
		// What an inherited entry loses shows in the children, not in the
		// object; TestInheritance looks at those. And between two entry
		// lists an allow that is left out for want of a mapping counts as
		// stricter unless the translator can show that its rights arrive
		// by another entry. It does not look for the requester who loses,
		// and there may be none among the ones here: the principal that
		// has no mapping might be the owner, for all it knows (rules T4, N6).
		unproven := entryLists && (res.Report.Has(aclmap.PrincipalUnmapped) || res.Report.Has(aclmap.PrincipalAmbiguous))
		// And what the sticky bit gave, the removal of what one owns, is
		// not a right of the directory that could be asked about.
		unproven = unproven || res.Report.Has(aclmap.StickyNotPreserved)
		// Generic rights in an entry for the object itself are read the
		// careful way and reported whether or not anyone here had use
		// for them (rule N2). The deciders of this test read them the
		// other way, as the file rights they stand for, so that anything
		// they gave would count as lost and nothing as gained.
		unproven = unproven || res.Report.Has(aclmap.GenericRightsUnmapped)
		unproven = unproven || w.privateGroups
		if !s.inherits && !d.stricter && !unproven {
			fail("T4: conservative, but no requester loses anything")
		}
	}
	if res.Level == aclmap.Widened && policy.Compatible && policy.Widen == 0 && !s.inherits && !d.wider && !w.privateGroups {
		fail("T4: widened, but no requester gains anything")
	}
	if res.Level != res.Report.Level {
		fail("the result and its report disagree on the level")
	}
	if line := repeated(res.Report.Losses); line != "" {
		fail("R: the report says one thing twice: %s", line)
	}
	if who := w.invented(t, &src, &res); who != "" {
		fail("I4: the result names %s, which neither the source nor the identity table knows", who)
	}
	if src.System.Model == res.System.Model && !dest.POSIXBacked && !src.System.POSIXBacked && len(src.ACL) > 0 && res.Level != aclmap.Lossless && !hasEffect(aclmap.Lost) && !res.Report.Has(aclmap.GenericRightsUnmapped) {
		fail("T9: the same model, and not lossless")
	}
	if s.modeShown && res.Level == aclmap.Lossless && res.System.Model != aclmap.SecurityDescriptor && res.Mode&0o777 != src.Mode&0o777 {
		fail("T3: lossless, with mode %04o beside a source that showed %04o", res.Mode&0o777, src.Mode&0o777)
	}
	if s.maskKept != 0 && res.System.Model == aclmap.POSIXACL && !res.Report.Has(aclmap.PrincipalUnmapped) {
		// K4: the mask the server keeps is put back, and with it the mode
		// the source showed.
		a := decodePOSIX(t, res.ACL)
		at := slices.IndexFunc(a.Entries, func(e posixacl.Entry) bool { return e.Tag == posixacl.Mask })
		if at < 0 || a.Entries[at].Perm != s.maskKept || res.Mode&0o777 != src.Mode&0o777 {
			fail("K4: the server keeps the mask %v and shows mode %04o; the result has mode %04o", s.maskKept, src.Mode&0o777, res.Mode&0o777)
		}
	}
}

// full reports whether the long version of the tests was asked for.
func full() bool { return os.Getenv("ACLMAP_FULL") != "" }

// rounds picks the size of a generated test. Under the race detector the
// default is an eighth: these tests check arithmetic, not concurrency, they
// run some ten times slower there, and a full-size run would pass the ten
// minutes go test allows. The cache tests are the ones the detector is for.
func rounds(short, long int) int {
	switch {
	case full():
		return long
	case raceDetector:
		return max(2, short/8)
	}
	return short
}

const shardCount = 16

// inShards runs work in parallel pieces and adds up what they counted.
func inShards(t *testing.T, work func(t *testing.T, shard int, c *tally)) tally {
	var tallies [shardCount]tally
	t.Run("shards", func(t *testing.T) {
		for shard := range shardCount {
			t.Run(fmt.Sprint(shard), func(t *testing.T) {
				t.Parallel()
				work(t, shard, &tallies[shard])
			})
		}
	})
	var sum tally
	for i := range tallies {
		sum.add(&tallies[i])
	}
	return sum
}

func posixSource(t testing.TB, a *posixacl.ACL, isDir bool) aclmap.Source {
	raw, err := posixacl.Append(nil, a)
	if err != nil {
		t.Fatalf("%v\n%s", err, a.String())
	}
	return aclmap.Source{System: aclmap.POSIX, ACL: raw, UID: ownerUID, GID: ownerGID, IsDir: isDir}
}

// TestPOSIXSourcesEnumerated translates the POSIX ACLs with up to one named
// user and two named groups over reading and writing: every eighth of them
// by default. With ACLMAP_FULL it takes all of them, for files and for
// directories, and then every sixteenth of those over all three permissions.
func TestPOSIXSourcesEnumerated(t *testing.T) {
	two := []posixacl.Perm{0, posixacl.Read, posixacl.Write, posixacl.Read | posixacl.Write}
	if !full() {
		stride := 8
		if raceDetector {
			stride = 64
		}
		enumeratePOSIX(t, two, stride, []bool{false})
		return
	}
	enumeratePOSIX(t, two, 1, []bool{false, true})
	enumeratePOSIX(t, []posixacl.Perm{0, 1, 2, 3, 4, 5, 6, 7}, 16, []bool{false, true})
}

func enumeratePOSIX(t *testing.T, perms []posixacl.Perm, stride int, kinds []bool) {
	w := newWorld(t)
	optional := []int{-1}
	for i := range perms {
		optional = append(optional, i)
	}
	tgs := w.targets(t,
		[]aclmap.System{aclmap.NFSv4, aclmap.SMB, aclmap.LinuxNFSServer, aclmap.POSIX},
		[]aclmap.Policy{{}, {Compatible: true}})
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		n := 0
		for _, isDir := range kinds {
			for _, owner := range perms {
				for _, group := range perms {
					for _, other := range perms {
						for _, user := range optional {
							for _, ga := range optional {
								for _, gb := range optional {
									named := user >= 0 || ga >= 0 || gb >= 0
									masks := []posixacl.Perm{0}
									if named {
										masks = perms
									}
									for _, mask := range masks {
										n++
										if n%shardCount != shard || (n/shardCount)%stride != 0 {
											continue
										}
										a := posixacl.ACL{Entries: []posixacl.Entry{
											{Tag: posixacl.UserObj, Perm: owner, ID: posixacl.UndefinedID},
											{Tag: posixacl.GroupObj, Perm: group, ID: posixacl.UndefinedID},
											{Tag: posixacl.Other, Perm: other, ID: posixacl.UndefinedID},
										}}
										if user >= 0 {
											a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.User, Perm: perms[user], ID: namedUID})
										}
										if ga >= 0 {
											a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Group, Perm: perms[ga], ID: groupA})
										}
										if gb >= 0 {
											a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Group, Perm: perms[gb], ID: groupB})
										}
										if named {
											a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: mask, ID: posixacl.UndefinedID})
										}
										a.Sort()
										s := newSubject(t, posixSource(t, &a, isDir), a.String)
										for _, tg := range tgs {
											w.check(t, c, s, tg)
										}
									}
								}
							}
						}
					}
				}
			}
		}
	})
	t.Log(sum.String())
	if sum.failed != 0 {
		t.Errorf("%d translations of a POSIX ACL with every principal mapped were refused", sum.failed)
	}
}

// The principals an enumerated or random entry list can name.
var listWhos = []struct {
	who   string
	group bool
}{
	{nfs4acl.Owner, false}, {nfs4acl.Group, false}, {nfs4acl.Everyone, false},
	{"bob@example.com", false}, {"eng@example.com", true}, {"qa@example.com", true},
	{"alice@example.com", false}, {"staff@example.com", true},
}

func nfs4Source(t testing.TB, a *nfs4acl.ACL, isDir bool) aclmap.Source {
	raw, err := nfs4acl.Append(nil, a)
	if err != nil {
		t.Fatal(err)
	}
	src := aclmap.Source{System: aclmap.NFSv4, ACL: raw, UID: ownerUID, GID: ownerGID, IsDir: isDir}
	if a.HasFlags {
		src.System.ACLFlags = true
	}
	return src
}

// TestNFS4SourcesEnumerated translates every NFSv4 ACL of up to two entries
// (three with ACLMAP_FULL) over the data rights, to every other model.
func TestNFS4SourcesEnumerated(t *testing.T) {
	w := newWorld(t)
	masks := []uint32{
		nfs4acl.ReadData, nfs4acl.WriteData, nfs4acl.ReadData | nfs4acl.WriteData,
		nfs4acl.WriteData | nfs4acl.AppendData, nfs4acl.ReadData | nfs4acl.WriteData | nfs4acl.AppendData,
	}
	var entries []nfs4acl.ACE
	for _, typ := range []uint32{nfs4acl.Allow, nfs4acl.Deny} {
		for _, who := range listWhos[:6] {
			for _, mask := range masks {
				e := nfs4acl.ACE{Type: typ, Mask: mask, Who: who.who}
				if who.group {
					e.Flags = nfs4acl.IdentifierGroup
				}
				entries = append(entries, e)
			}
		}
	}
	maxLen := rounds(2, 3)
	tgs := w.targets(t,
		[]aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.SMB, aclmap.NFSv41},
		[]aclmap.Policy{{}})
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		var walk func(prefix []nfs4acl.ACE)
		walk = func(prefix []nfs4acl.ACE) {
			if len(prefix) > 0 {
				a := nfs4acl.ACL{ACEs: prefix}
				s := newSubject(t, nfs4Source(t, &a, false), a.String)
				for _, tg := range tgs {
					w.check(t, c, s, tg)
				}
			}
			if len(prefix) == maxLen {
				return
			}
			for i, e := range entries {
				if len(prefix) == 0 && i%shardCount != shard {
					continue
				}
				walk(append(prefix[:len(prefix):len(prefix)], e))
			}
		}
		walk(nil)
	})
	t.Log(sum.String())
	if sum.failed != 0 {
		t.Errorf("%d translations were refused although no entry denies an implicit right and every principal is mapped", sum.failed)
	}
}

// Masks a random entry may carry: data rights alone and together, the
// companions tools add, and rights POSIX has no place for.
var randomMasks = []uint32{
	nfs4acl.ReadData, nfs4acl.WriteData, nfs4acl.AppendData, nfs4acl.Execute,
	nfs4acl.ReadData | nfs4acl.Execute,
	nfs4acl.WriteData | nfs4acl.AppendData,
	nfs4acl.ReadData | nfs4acl.WriteData | nfs4acl.AppendData,
	nfs4acl.ReadData | nfs4acl.WriteData | nfs4acl.AppendData | nfs4acl.Execute,
	nfs4acl.WriteData | nfs4acl.AppendData | nfs4acl.DeleteChild,
	nfs4acl.DeleteChild,
	nfs4acl.ReadData | nfs4acl.ReadAttributes | nfs4acl.ReadACL | nfs4acl.Synchronize,
	nfs4acl.ReadData | nfs4acl.Execute | nfs4acl.ReadAttributes | nfs4acl.ReadACL | nfs4acl.Synchronize | nfs4acl.ReadNamedAttrs,
	nfs4acl.WriteData | nfs4acl.AppendData | nfs4acl.WriteAttributes | nfs4acl.WriteNamedAttrs,
	nfs4acl.Delete, nfs4acl.WriteOwner, nfs4acl.WriteACL, nfs4acl.WriteAttributes,
	0x001f01ff,
}

// The rights a deny may hold without touching what a POSIX file system gives
// by construction.
const plainDenies = nfs4acl.ReadData | nfs4acl.WriteData | nfs4acl.AppendData | nfs4acl.Execute | nfs4acl.DeleteChild |
	nfs4acl.Delete | nfs4acl.WriteOwner | nfs4acl.ReadNamedAttrs | nfs4acl.WriteNamedAttrs

func randomNFS4(rng *rand.Rand, isDir, implicitDenies, flagged bool) nfs4acl.ACL {
	a := nfs4acl.ACL{HasFlags: flagged}
	if flagged {
		a.Flags = rng.Uint32N(8)
	}
	n := 1 + rng.IntN(7)
	for range n {
		who := listWhos[rng.IntN(len(listWhos))]
		e := nfs4acl.ACE{Type: nfs4acl.Allow, Who: who.who, Mask: randomMasks[rng.IntN(len(randomMasks))]}
		if rng.IntN(3) == 0 {
			e.Type = nfs4acl.Deny
			if !implicitDenies {
				if e.Mask &= plainDenies; e.Mask == 0 {
					e.Mask = nfs4acl.WriteData
				}
			}
		}
		if who.group {
			e.Flags |= nfs4acl.IdentifierGroup
		}
		if isDir && rng.IntN(3) == 0 {
			e.Flags |= rng.Uint32N(16) // the four inheritance flags
		}
		if flagged && rng.IntN(8) == 0 {
			e.Flags |= nfs4acl.Inherited
		}
		a.ACEs = append(a.ACEs, e)
	}
	return a
}

func TestNFS4SourcesRandom(t *testing.T) {
	w := newWorld(t)
	tgs := w.targets(t,
		[]aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.SMB, aclmap.NFSv4, aclmap.NFSv41},
		[]aclmap.Policy{{}, {Widen: aclmap.WidenImplicit | aclmap.WidenChildren}})
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(4, uint64(shard)))
		for i := range rounds(200, 2500) {
			isDir := i%2 == 1
			a := randomNFS4(rng, isDir, i%4 >= 2, i%3 == 0)
			src, describe := nfs4Source(t, &a, isDir), a.String
			if isDir && i%8 >= 5 {
				src.Mode = stickyBit
				describe = func() string { return "sticky directory\n" + a.String() }
			}
			s := newSubject(t, src, describe)
			for _, tg := range tgs {
				w.check(t, c, s, tg)
			}
		}
	})
	t.Log(sum.String())
	if sum.errUnmappable != 0 {
		t.Errorf("%d translations failed for a principal although all are mapped", sum.errUnmappable)
	}
}

// randomSD builds a descriptor over the SIDs of the world, with the entry
// types and generic rights a Windows file system really holds.
func (w *world) randomSD(rng *rand.Rand, isDir, implicitDenies bool) ntsd.SD {
	sids := []ntsd.SID{
		w.sids[aclmap.UID(ownerUID)], w.sids[aclmap.UID(namedUID)],
		w.sids[aclmap.GID(ownerGID)], w.sids[aclmap.GID(groupA)], w.sids[aclmap.GID(groupB)],
		ntsd.Everyone, ntsd.Everyone, ntsd.OwnerRights, ntsd.CreatorOwner, ntsd.CreatorGroup,
	}
	masks := []uint32{
		ntsd.FileGenericRead, ntsd.FileGenericWrite, ntsd.FileGenericExecute, ntsd.FileAllAccess,
		ntsd.FileGenericRead | ntsd.FileGenericExecute, 0x001301bf,
		ntsd.GenericRead, ntsd.GenericWrite, ntsd.GenericAll, ntsd.GenericExecute,
		ntsd.ReadData, ntsd.WriteData, ntsd.AppendData, ntsd.WriteData | ntsd.AppendData, ntsd.Execute,
		ntsd.Delete, ntsd.WriteDAC, ntsd.WriteOwner, ntsd.DeleteChild, ntsd.ReadData | ntsd.WriteData | ntsd.AppendData,
	}
	sd := ntsd.SD{
		Control: ntsd.SelfRelative | ntsd.DACLPresent,
		Owner:   w.sids[aclmap.UID(ownerUID)],
		Group:   w.sids[aclmap.GID(ownerGID)],
	}
	if rng.IntN(4) == 0 {
		sd.Control |= ntsd.DACLProtected
	}
	if rng.IntN(4) == 0 {
		sd.Control |= ntsd.DACLAutoInherited
	}
	if rng.IntN(40) == 0 {
		sd.DACL.Null = true
		return sd
	}
	if !isDir {
		// The two creators stand for whoever makes a new object. Their
		// entries are for heirs, and a file has none.
		sids = sids[:len(sids)-2]
	}
	n := rng.IntN(7)
	for range n {
		e := ntsd.ACE{Type: ntsd.AccessAllowed, SID: sids[rng.IntN(len(sids))], Mask: masks[rng.IntN(len(masks))]}
		if rng.IntN(4) == 0 {
			e.Type = ntsd.AccessDenied
			if !implicitDenies {
				if e.Mask = ntsd.MapGeneric(e.Mask) & plainDenies; e.Mask == 0 {
					e.Mask = ntsd.WriteData
				}
			}
		}
		if e.SID == ntsd.CreatorOwner || e.SID == ntsd.CreatorGroup {
			e.Flags = ntsd.InheritOnly | ntsd.ObjectInherit | ntsd.ContainerInherit
		} else if isDir && rng.IntN(3) == 0 {
			e.Flags = uint8(rng.UintN(16))
		}
		if rng.IntN(8) == 0 {
			e.Flags |= ntsd.Inherited
		}
		sd.DACL.ACEs = append(sd.DACL.ACEs, e)
	}
	return sd
}

func sdSource(t testing.TB, sd *ntsd.SD, isDir bool) aclmap.Source {
	raw, err := ntsd.Append(nil, sd)
	if err != nil {
		t.Fatal(err)
	}
	return aclmap.Source{System: aclmap.SMB, ACL: raw, IsDir: isDir}
}

func TestWindowsSourcesRandom(t *testing.T) {
	w := newWorld(t)
	tgs := w.targets(t,
		[]aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB},
		[]aclmap.Policy{{}, {Widen: aclmap.WidenImplicit | aclmap.WidenChildren}})
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(7, uint64(shard)))
		for i := range rounds(200, 2500) {
			isDir := i%2 == 1
			sd := w.randomSD(rng, isDir, i%4 >= 2)
			s := newSubject(t, sdSource(t, &sd, isDir), func() string { text, _ := sd.SDDL(); return text })
			for _, tg := range tgs {
				w.check(t, c, s, tg)
			}
		}
	})
	t.Log(sum.String())
	if sum.errUnmappable != 0 {
		t.Errorf("%d translations failed for a principal although all are mapped", sum.errUnmappable)
	}
}

func randomPOSIX(rng *rand.Rand) posixacl.ACL {
	perm := func() posixacl.Perm { return posixacl.Perm(rng.UintN(8)) }
	a := posixacl.ACL{Entries: []posixacl.Entry{
		{Tag: posixacl.UserObj, Perm: perm(), ID: posixacl.UndefinedID},
		{Tag: posixacl.GroupObj, Perm: perm(), ID: posixacl.UndefinedID},
		{Tag: posixacl.Other, Perm: perm(), ID: posixacl.UndefinedID},
	}}
	named := false
	for _, uid := range []uint32{namedUID, ownerUID} {
		if rng.IntN(3) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.User, Perm: perm(), ID: uid})
			named = true
		}
	}
	for _, gid := range []uint32{groupA, groupB, ownerGID} {
		if rng.IntN(3) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Group, Perm: perm(), ID: gid})
			named = true
		}
	}
	if named || rng.IntN(6) == 0 {
		a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: perm(), ID: posixacl.UndefinedID})
	}
	a.Sort()
	return a
}

// TestPOSIXSourcesRandom uses all three permissions, entries for the owner's
// own uid and the owning group's own gid, and default ACLs.
func TestPOSIXSourcesRandom(t *testing.T) {
	w := newWorld(t)
	tgs := w.targets(t,
		[]aclmap.System{aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB, aclmap.LinuxNFSServer, aclmap.POSIX},
		[]aclmap.Policy{{}, {Compatible: true}})
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(11, uint64(shard)))
		for i := range rounds(200, 2500) {
			a := randomPOSIX(rng)
			src := posixSource(t, &a, i%2 == 1)
			describe := a.String
			if src.IsDir && i%8 >= 5 {
				src.Mode = stickyBit
				describe = func() string { return "sticky directory\n" + a.String() }
			}
			if src.IsDir && i%4 == 1 {
				def := randomPOSIX(rng)
				var err error
				if src.DefaultACL, err = posixacl.Append(nil, &def); err != nil {
					t.Fatal(err)
				}
				sticky := src.Mode&stickyBit != 0
				describe = func() string {
					text := posixacl.Format(&a, &def)
					if sticky {
						text = "sticky directory\n" + text
					}
					return text
				}
			}
			s := newSubject(t, src, describe)
			for _, tg := range tgs {
				w.check(t, c, s, tg)
			}
		}
	})
	t.Log(sum.String())
	if sum.failed != 0 {
		t.Errorf("%d translations of a POSIX ACL with every principal mapped were refused", sum.failed)
	}
}

// TestModeOnlySources: a source that is only a mode keeps exactly that mode
// (T3, T8).
func TestModeOnlySources(t *testing.T) {
	w := newWorld(t)
	var c tally
	for _, model := range []aclmap.Model{aclmap.POSIXACL, aclmap.NFS4ACL} {
		for _, dest := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer, aclmap.SMB} {
			tg := w.target(t, dest, aclmap.Policy{})
			for mode := uint32(0); mode < 0o1000; mode++ {
				for _, isDir := range []bool{false, true} {
					src := aclmap.Source{System: aclmap.System{Model: model}, Mode: mode, UID: ownerUID, GID: ownerGID, IsDir: isDir}
					s := newSubject(t, src, func() string { return fmt.Sprintf("%v mode %04o", model, mode) })
					w.check(t, &c, s, tg)
					res, err := tg.tr.Translate(context.Background(), src)
					if err != nil {
						t.Fatalf("%v mode %04o to %s: %v", model, mode, dest.String(), err)
					}
					if dest.Model == aclmap.SecurityDescriptor {
						if res.Trivial || res.Level != aclmap.Equivalent {
							t.Fatalf("%v mode %04o to %s: trivial %v, level %v", model, mode, dest.String(), res.Trivial, res.Level)
						}
						continue
					}
					if res.Mode != mode || !res.Trivial || res.Level != aclmap.Lossless || len(res.Report.Losses) != 0 {
						t.Fatalf("%v mode %04o to %s: mode %04o, trivial %v, level %v, report %q",
							model, mode, dest.String(), res.Mode, res.Trivial, res.Level, res.Report)
					}
				}

				// The same mode on a sticky directory (S1 to S3).
				src := aclmap.Source{System: aclmap.System{Model: model}, Mode: mode | stickyBit, UID: ownerUID, GID: ownerGID, IsDir: true}
				s := newSubject(t, src, func() string { return fmt.Sprintf("%v sticky directory, mode %04o", model, mode) })
				w.check(t, &c, s, tg)
				res, err := tg.tr.Translate(context.Background(), src)
				if err != nil {
					t.Fatalf("%v sticky mode %04o to %s: %v", model, mode, dest.String(), err)
				}
				if dest.Model == aclmap.SecurityDescriptor {
					// Somebody else may add to the directory: they could
					// remove what they own, and on Windows they cannot.
					want := aclmap.Equivalent
					if mode&0o022 != 0 {
						want = aclmap.Conservative
					}
					if res.Level != want || res.Report.Has(aclmap.StickyNotPreserved) != (want == aclmap.Conservative) {
						t.Fatalf("%v sticky mode %04o to %s: level %v, report %q", model, mode, dest.String(), res.Level, res.Report)
					}
					continue
				}
				if res.Mode != mode|stickyBit || !res.Trivial || res.Level != aclmap.Lossless || len(res.Report.Losses) != 0 {
					t.Fatalf("%v sticky mode %04o to %s: mode %04o, trivial %v, level %v, report %q",
						model, mode, dest.String(), res.Mode, res.Trivial, res.Level, res.Report)
				}
			}
		}
	}
	t.Log(c.String())
}

// TestRoundTrips: a POSIX ACL that goes to another model and comes back
// decides exactly as before (T10), whenever the way there lost nothing.
func TestRoundTrips(t *testing.T) {
	w := newWorld(t)
	back := w.target(t, aclmap.POSIX, aclmap.Policy{})
	ways := []struct {
		there target
		model aclmap.Model
	}{
		{w.target(t, aclmap.NFSv4, aclmap.Policy{}), aclmap.NFS4ACL},
		{w.target(t, aclmap.LinuxNFSServer, aclmap.Policy{}), aclmap.NFS4ACL},
		{w.target(t, aclmap.SMB, aclmap.Policy{}), aclmap.SecurityDescriptor},
	}
	rng := rand.New(rand.NewPCG(17, 2))
	done := 0
	for i := range rounds(3000, 40000) {
		a := randomPOSIX(rng)
		isDir := i%2 == 1
		src := posixSource(t, &a, isDir)
		sticky := isDir && i%8 >= 5
		if sticky {
			src.Mode = stickyBit
		}
		obj := aclmaptest.Object{OwnerUID: ownerUID, OwnerGID: ownerGID, IsDir: isDir}
		for _, way := range ways {
			dest := way.there.tr.To()
			res, err := way.there.tr.Translate(context.Background(), src)
			if err != nil {
				t.Fatalf("%s\nto %s: %v", a.String(), dest.String(), err)
			}
			if res.Level < aclmap.Equivalent {
				continue
			}
			// The mode comes back as the destination shows it, the sticky
			// bit included wherever the result carried it.
			from := aclmap.Source{System: aclmap.System{Model: way.model}, ACL: res.ACL, UID: ownerUID, GID: ownerGID, IsDir: isDir, Mode: res.Mode}
			if sticky != (res.Mode&stickyBit != 0) && way.model != aclmap.SecurityDescriptor {
				t.Fatalf("%s\nto %s: sticky %v, and the result has mode %04o", a.String(), dest.String(), sticky, res.Mode)
			}
			before := posixDecider(&a, obj, true, sticky)
			if dest.POSIXBacked {
				// The server stores the ACL itself, with its own mask, and
				// what comes back is what it shows of that.
				srv, _ := w.asServer(t, res.ACL, isDir)
				d := w.compare(before, before, posixDecider(&srv, obj, true, sticky), questions(false, isDir))
				if d.wider || d.stricter {
					text, _ := resultText(&res)
					t.Fatalf("%s\nto %s:\n%s\nwhich the server keeps as:\n%s\n%s %s", a.String(), dest.String(), text, srv.String(), d.widerAt, d.strictAt)
				}
				from.System.POSIXBacked, from.Mode = true, srv.Mode()|res.Mode&stickyBit
			}
			again, err := back.tr.Translate(context.Background(), from)
			if err != nil {
				text, _ := resultText(&res)
				t.Fatalf("%s\nto %s:\n%s\nand back: %v", a.String(), dest.String(), text, err)
			}
			if again.Level < aclmap.Equivalent {
				text, _ := resultText(&res)
				t.Fatalf("%s\nto %s:\n%s\nand back loses something:\n%s", a.String(), dest.String(), text, again.Report)
			}
			if way.model == aclmap.SecurityDescriptor && (!again.HasOwner || again.UID != ownerUID || again.GID != ownerGID) {
				t.Fatalf("%s: the owner did not come back", a.String())
			}
			b := decodePOSIX(t, again.ACL)
			d := w.compare(before, before, posixDecider(&b, obj, true, again.Mode&stickyBit != 0), questions(false, isDir))
			if d.wider || d.stricter {
				text, _ := resultText(&res)
				t.Fatalf("%s\nto %s:\n%s\nand back:\n%s\n%s %s", a.String(), dest.String(), text, b.String(), d.widerAt, d.strictAt)
			}
			done++
		}
	}
	t.Logf("%d round trips", done)
}

// TestSameModel: the same model on both sides passes the canonical bytes
// through (T9).
func TestSameModel(t *testing.T) {
	w := newWorld(t)
	rng := rand.New(rand.NewPCG(23, 9))
	posix := w.target(t, aclmap.POSIX, aclmap.Policy{})
	nfs40 := w.target(t, aclmap.NFSv4, aclmap.Policy{})
	nfs41 := w.target(t, aclmap.NFSv41, aclmap.Policy{})
	windows := w.target(t, aclmap.SMB, aclmap.Policy{})
	ctx := context.Background()
	for i := range rounds(2000, 30000) {
		isDir := i%2 == 1

		a := randomPOSIX(rng)
		src := posixSource(t, &a, isDir)
		res, err := posix.tr.Translate(ctx, src)
		if err != nil || res.Level != aclmap.Lossless || !bytes.Equal(res.ACL, src.ACL) || res.Mode != a.Mode() {
			t.Fatalf("POSIX to POSIX: %v, level %v\n%s", err, res.Level, a.String())
		}
		if _, equiv := a.EquivMode(); res.Trivial != equiv {
			t.Fatalf("POSIX to POSIX: trivial = %v\n%s", res.Trivial, a.String())
		}

		n := randomNFS4(rng, isDir, true, i%2 == 0)
		nsrc := nfs4Source(t, &n, isDir)
		for _, tg := range []target{nfs40, nfs41} {
			res, err := tg.tr.Translate(ctx, nsrc)
			if err != nil {
				t.Fatalf("NFSv4 to %s: %v\n%s", tg.tr.To(), err, n.String())
			}
			got := decodeNFS4(t, res.ACL, res.System.ACLFlags)
			want := n
			want.HasFlags = res.System.ACLFlags
			lost := false
			if !want.HasFlags {
				lost = n.HasFlags && n.Flags != 0
				want.Flags = 0
				want.ACEs = slices.Clone(n.ACEs)
				for j := range want.ACEs {
					if want.ACEs[j].Flags&nfs4acl.Inherited != 0 {
						want.ACEs[j].Flags &^= nfs4acl.Inherited
						lost = true
					}
				}
			}
			if !got.Equal(&want) {
				t.Fatalf("NFSv4 to %s:\n%s\nwant:\n%s", tg.tr.To(), got.String(), want.String())
			}
			if wantLevel := map[bool]aclmap.Level{false: aclmap.Lossless, true: aclmap.Equivalent}[lost]; res.Level != wantLevel {
				t.Fatalf("NFSv4 to %s: level %v, want %v\n%s\n%s", tg.tr.To(), res.Level, wantLevel, n.String(), res.Report)
			}
			if lost != res.Report.Has(aclmap.FlagNotRepresentable) {
				t.Fatalf("NFSv4 to %s: report %q\n%s", tg.tr.To(), res.Report, n.String())
			}
		}

		sd := w.randomSD(rng, isDir, true)
		ssrc := sdSource(t, &sd, isDir)
		res, err = windows.tr.Translate(ctx, ssrc)
		if err != nil || res.Trivial {
			t.Fatalf("Windows to Windows: %v, trivial %v", err, res.Trivial)
		}
		// A descriptor goes across as it is, with one exception: generic
		// rights in an entry for the object itself (rule N2). The server
		// that gets the descriptor would turn them into file rights, which
		// the source never gave by them. An allow keeps its other bits for
		// the object, and what new objects inherit moves to an entry of its
		// own; a deny stays, and both are reported.
		const generic = ntsd.GenericRead | ntsd.GenericWrite | ntsd.GenericExecute | ntsd.GenericAll
		want := sd
		want.DACL.ACEs = nil
		reported := 0
		for _, e := range sd.DACL.ACEs {
			plain := e.Type == ntsd.AccessAllowed || e.Type == ntsd.AccessDenied
			creator := e.SID == ntsd.CreatorOwner || e.SID == ntsd.CreatorGroup
			if !plain || creator || e.Mask&generic == 0 || e.Flags&ntsd.InheritOnly != 0 {
				want.DACL.ACEs = append(want.DACL.ACEs, e)
				continue
			}
			reported++
			if e.Type == ntsd.AccessDenied {
				want.DACL.ACEs = append(want.DACL.ACEs, e)
				continue
			}
			self := e
			self.Mask &^= generic
			self.Flags &^= ntsd.ObjectInherit | ntsd.ContainerInherit | ntsd.NoPropagateInherit
			if self.Mask != 0 || e.SID == ntsd.OwnerRights {
				// OWNER RIGHTS counts by being there.
				want.DACL.ACEs = append(want.DACL.ACEs, self)
			}
			if e.Flags&(ntsd.ObjectInherit|ntsd.ContainerInherit) != 0 {
				heirs := e
				heirs.Flags |= ntsd.InheritOnly
				want.DACL.ACEs = append(want.DACL.ACEs, heirs)
			}
		}
		// What is written asks the server to keep each mark of inheritance
		// (N14), which no descriptor that was read does.
		if sd.Control&ntsd.DACLAutoInherited != 0 {
			want.Control |= ntsd.DACLAutoInheritReq
		}
		if sd.Control&ntsd.SACLAutoInherited != 0 {
			want.Control |= ntsd.SACLAutoInheritReq
		}
		wantRaw, err := ntsd.Append(nil, &want)
		if err != nil {
			t.Fatal(err)
		}
		wantLevel := aclmap.Lossless
		if reported > 0 {
			wantLevel = aclmap.Conservative
		}
		got := 0
		for _, l := range res.Report.Losses {
			if l.Reason == aclmap.GenericRightsUnmapped && l.Effect == aclmap.Stricter {
				got++
			}
		}
		if !bytes.Equal(res.ACL, wantRaw) || res.Level != wantLevel || got != reported || len(res.Report.Losses) != reported {
			text := func(d ntsd.SD) string { s, _ := d.SDDL(); return s }
			t.Fatalf("Windows to Windows: level %v, want %v; %d lines for %d entries\nsource %s\nresult %s\nwant   %s\n%v",
				res.Level, wantLevel, got, reported, text(sd), text(decodeSD(t, res.ACL)), text(want), res.Report)
		}
		if reported == 0 {
			// But for those two requests, which are two bits of the fourth
			// byte, the bytes are the bytes of the source.
			got, was := bytes.Clone(res.ACL), bytes.Clone(ssrc.ACL)
			got[3] &^= 0x03
			was[3] &^= 0x03
			if !bytes.Equal(got, was) {
				t.Fatal("Windows to Windows: the descriptor changed")
			}
		}
	}
}

// TestServerSources reads NFSv4 ACLs as a server that keeps POSIX ACLs shows
// them (sources from aclmap.LinuxNFSServer). Half of them are what the translator itself
// writes for such a server; the other half are arbitrary lists of allow and
// deny entries, which such a server accepts as well.
func TestServerSources(t *testing.T) {
	w := newWorld(t)
	toServer := w.target(t, aclmap.LinuxNFSServer, aclmap.Policy{})
	tgs := w.targets(t,
		[]aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB},
		[]aclmap.Policy{{}, {Compatible: true}})
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(29, uint64(shard)))
		for i := range rounds(200, 2500) {
			isDir := i%2 == 1
			var raw []byte
			if i%4 < 2 {
				a := randomPOSIX(rng)
				src := posixSource(t, &a, isDir)
				if isDir && i%8 == 1 {
					def := randomPOSIX(rng)
					var err error
					if src.DefaultACL, err = posixacl.Append(nil, &def); err != nil {
						t.Fatal(err)
					}
				}
				res, err := toServer.tr.Translate(context.Background(), src)
				if err != nil {
					t.Fatalf("%s: %v", a.String(), err)
				}
				raw = res.ACL
			} else {
				a := randomNFS4(rng, isDir, true, false)
				raw = nfs4Source(t, &a, isDir).ACL
			}
			s := w.serverSubject(t, raw, isDir, true)
			for _, tg := range tgs {
				w.check(t, c, s, tg)
			}
			// The same entries beside a mask that holds more than they do.
			if wide, ok := w.widerMaskSubject(t, rng, raw, isDir); ok {
				for _, tg := range tgs {
					w.check(t, c, wide, tg)
				}
			}

			// Without the mode nothing may come out wider either.
			blind := w.serverSubject(t, raw, isDir, false)
			for _, tg := range tgs[:2] {
				res, err := tg.tr.Translate(context.Background(), blind.src)
				if err != nil {
					t.Fatalf("%s\nto %s: %v", blind.describe(), tg.tr.To(), err)
				}
				to := w.resultDecider(t, &res, tg.tr.To(), ownerUID, ownerGID, isDir)
				if d := w.compare(blind.from, blind.from, to, questions(false, isDir)); d.wider {
					got, _ := resultText(&res)
					t.Fatalf("%s\nwithout its mode, to %s:\n%s\nwider: %s", blind.describe(), tg.tr.To(), got, d.widerAt)
				}
			}
		}
	})
	t.Log(sum.String())
	if sum.failed != 0 {
		t.Errorf("%d translations were refused although every principal is mapped", sum.failed)
	}
}

// repeated returns a line of a report that says nothing new: one with the
// effect, the reason, the entry and the principal of another, or one that
// says "left out, and nobody is worse off" of an entry that another line
// counts a loss for.
func repeated(losses []aclmap.Loss) string {
	type key struct {
		reason aclmap.Reason
		entry  int
		who    aclmap.Principal
	}
	seen := map[key][]aclmap.Loss{}
	for _, l := range losses {
		k := key{l.Reason, l.Entry, l.Who}
		for _, other := range seen[k] {
			if other.Effect == l.Effect {
				return l.String()
			}
			if l.Rights == 0 && l.Effect == aclmap.Exact && other.Effect == aclmap.Stricter ||
				other.Rights == 0 && other.Effect == aclmap.Exact && l.Effect == aclmap.Stricter {
				return l.String()
			}
		}
		seen[k] = append(seen[k], l)
	}
	return ""
}

// namedBy collects the principals an ACL names, in the form its model writes
// them: "u1001" and "g2001" for a POSIX ACL, the principal string and whether
// it is a group for an NFSv4 ACL, the SID for a security descriptor, the
// owner and the group of one included.
func namedBy(t testing.TB, sys aclmap.System, acl, def []byte) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	switch sys.Model {
	case aclmap.POSIXACL:
		for _, raw := range [][]byte{acl, def} {
			if len(raw) == 0 {
				continue
			}
			var a posixacl.ACL
			if err := posixacl.Decode(&a, raw); err != nil {
				t.Fatal(err)
			}
			for _, e := range a.Entries {
				switch e.Tag {
				case posixacl.User:
					out[fmt.Sprintf("u%d", e.ID)] = true
				case posixacl.Group:
					out[fmt.Sprintf("g%d", e.ID)] = true
				}
			}
		}
	case aclmap.NFS4ACL:
		if len(acl) == 0 {
			break
		}
		var a nfs4acl.ACL
		decode := nfs4acl.Decode
		if sys.ACLFlags {
			decode = nfs4acl.DecodeFlagged
		}
		if err := decode(&a, acl); err != nil {
			t.Fatal(err)
		}
		for _, e := range a.ACEs {
			if !nfs4acl.IsSpecial(e.Who) {
				out[fmt.Sprintf("%s group=%v", e.Who, e.Flags&nfs4acl.IdentifierGroup != 0)] = true
			}
		}
	case aclmap.SecurityDescriptor:
		var sd ntsd.SD
		if err := ntsd.Decode(&sd, acl); err != nil {
			t.Fatal(err)
		}
		for _, sid := range []ntsd.SID{sd.Owner, sd.Group} {
			if !sid.IsZero() {
				out[sid.String()] = true
			}
		}
		for _, e := range sd.DACL.ACEs {
			out[e.SID.String()] = true
		}
	}
	return out
}

// invented returns a principal that a result names and that is neither in
// the identity table nor in the source: something the translator made up,
// such as nobody, the id 65534 or a SID built from a uid. Rule I4 says there
// is no such thing. Roles and special principals are no identities and do
// not count.
func (w *world) invented(t testing.TB, src *aclmap.Source, res *aclmap.Result) string {
	t.Helper()
	known := namedBy(t, src.System, src.ACL, src.DefaultACL)
	for p, name := range w.names {
		known[fmt.Sprintf("%s group=%v", name, p.Kind == aclmap.KindGroup)] = true
		if p.Kind == aclmap.KindGroup {
			known[fmt.Sprintf("g%d", p.ID)] = true
		} else {
			known[fmt.Sprintf("u%d", p.ID)] = true
		}
	}
	for _, sid := range w.sids {
		known[sid.String()] = true
	}
	// A source without an ACL still has an owner and a group, and so has a
	// POSIX or NFSv4 source with one.
	if src.System.Model != aclmap.SecurityDescriptor {
		known[fmt.Sprintf("u%d", src.UID)], known[fmt.Sprintf("g%d", src.GID)] = true, true
	}
	for who := range namedBy(t, res.System, res.ACL, res.DefaultACL) {
		if known[who] {
			continue
		}
		if res.System.Model == aclmap.SecurityDescriptor {
			// What is left are the well-known SIDs of roles. The made-up
			// ones are the null SID and the SIDs that hold an id.
			if who != "S-1-0-0" && !strings.HasPrefix(who, "S-1-22-") && !strings.HasPrefix(who, "S-1-5-88-") && !strings.HasPrefix(who, "S-1-5-21-") {
				continue
			}
		}
		return who
	}
	if res.HasOwner && !known[fmt.Sprintf("u%d", res.UID)] {
		return fmt.Sprintf("the owner %d", res.UID)
	}
	if res.HasGroup && !known[fmt.Sprintf("g%d", res.GID)] {
		return fmt.Sprintf("the group %d", res.GID)
	}
	return ""
}

// modeProblem holds a result to rules T7 and T8. Where the destination keeps
// a POSIX ACL, the mode beside the ACL is the mode that ACL makes. A result
// marked trivial decides for every requester as its mode alone would, so
// that a mover may set the mode and write no ACL. And a result for Windows
// has neither a mode nor the mark.
func (w *world) modeProblem(t testing.TB, res *aclmap.Result, dest aclmap.System, to decider, uid, gid uint32) string {
	t.Helper()
	if res.System.Model == aclmap.SecurityDescriptor {
		if res.Mode != 0 || res.Trivial {
			return fmt.Sprintf("T7: a result for Windows with mode %04o, trivial %v", res.Mode, res.Trivial)
		}
		return ""
	}
	switch {
	case res.System.Model == aclmap.POSIXACL:
		a := decodePOSIX(t, res.ACL)
		if a.Mode() != res.Mode&0o777 {
			return fmt.Sprintf("T7: mode %04o beside an ACL that makes %04o", res.Mode, a.Mode())
		}
		if _, equiv := a.EquivMode(); res.Trivial != (equiv && len(res.DefaultACL) == 0) {
			return fmt.Sprintf("T8: trivial is %v for an ACL that is %v a mode, with a default ACL of %d bytes", res.Trivial, equiv, len(res.DefaultACL))
		}
	case dest.POSIXBacked:
		a, _ := w.asServer(t, res.ACL, res.IsDir)
		if a.Mode() != res.Mode&0o777 {
			return fmt.Sprintf("T7: mode %04o beside entries the server keeps as an ACL that makes %04o", res.Mode, a.Mode())
		}
	}
	if !res.Trivial {
		return ""
	}
	if len(res.DefaultACL) != 0 {
		return "T8: marked trivial with a default ACL"
	}
	alone := posixacl.FromMode(res.Mode & 0o777)
	obj := aclmaptest.Object{OwnerUID: uid, OwnerGID: gid, IsDir: res.IsDir}
	asMode := posixDecider(&alone, obj, true, res.IsDir && res.Mode&stickyBit != 0)
	if d := w.compare(asMode, asMode, to, questions(false, res.IsDir)); d.wider || d.stricter {
		return fmt.Sprintf("T8: marked trivial with mode %04o, and decides differently from that mode: %s %s", res.Mode, d.strictAt, d.widerAt)
	}
	return ""
}

// What a directory hands down shows only in the objects created below it. The
// tests in this file create them: a file and a directory in the translated
// directory, and a file and a directory in that new directory, each by three
// different users. A fourth user, who creates nothing and has no entry
// anywhere, asks about them along with the others. Every new object gets its
// ACL by the inheritance rule of its side, written here from the
// specifications and not taken from the translator:
//
//   - POSIX (acl(5)): a new object gets the default ACL of its directory as
//     its access ACL, and a new directory gets it as its default ACL too.
//     The mode the creating program asks for takes permissions away from
//     that (Created of package aclmaptest, which is held against the
//     kernel). The tests ask for everything first, which is what the
//     directory hands down, and then for less: see the modes below.
//   - NFSv4 (RFC 8881, section 6.2.1.4.1): a new file gets the entries
//     marked for files, a new directory those marked for directories. A new
//     directory also keeps them for its own children, unless they are marked
//     to go one level only, and keeps the entries meant for files as
//     inherit-only.
//   - Windows (MS-DTYP, section 2.5.3.4): the same with object-inherit and
//     container-inherit, and CREATOR OWNER and CREATOR GROUP become the
//     owner and the group of the new object.
//
// Whoever creates an object owns it, and its group is the group of its
// creator. One thing changes that, where there is a mode: in a directory
// with the set-group-id bit, a new object gets the group of the directory,
// and a new directory gets the bit as well, so the same holds all the way
// down. Windows has nothing of the kind.
//
// An object below a directory that has nothing for it to inherit gets what
// the creating program and the system decide, which no ACL says. Such an
// object is "not determined" and cannot be compared. A directory of that
// kind may still hold entries for the files below it, kept as inherit-only,
// and those files are determined and compared.
//
// # The mode a new object is created with
//
// A mode that asks for less than everything cuts the ACL of a new object
// down at a POSIX system, and with one consequence that is not a cut: when
// the mode leaves nothing of the mask, Linux does not read the ACL of the
// new object, and the users and groups it names are judged by what others
// get. So a default ACL has to be looked at with more than one mode.
//
//   - Where both sides keep POSIX ACLs, the same mode makes the object on
//     both, and the two objects are compared like any other pair.
//   - Where only the destination does, the object the mode makes there is
//     held against what the source hands down: it must not give more. What
//     it gives less is the doing of the mode and of nobody else.
//   - Where only the source does, nothing can be compared: an entry list
//     hands down the same whatever the mode.
//
// The modes are those that give the group class all they give others, which
// is what rule T2 covers. A mode such as 0604 is outside it: it leaves no
// group bits, the kernel reads no ACL, and no default ACL can change that.

// everything is the mode that takes nothing away from what a directory hands
// down.
const everything = 0o777

// modesInScope are the modes of rule T2: the group bits hold all the bits
// for others. The owner bits make no difference to anybody but the creator,
// so two values of them are enough.
var modesInScope = func() []uint32 {
	var modes []uint32
	for _, owner := range [...]uint32{7, 6} {
		for group := uint32(0); group < 8; group++ {
			for other := uint32(0); other < 8; other++ {
				if other&^group == 0 {
					modes = append(modes, owner<<6|group<<3|other)
				}
			}
		}
	}
	return modes
}()

// node is the ACL of one object on one side.
type node struct {
	model      aclmap.Model // POSIX also stands for a server that keeps POSIX ACLs
	access     posixacl.ACL
	def        posixacl.ACL
	nfs4       nfs4acl.ACL
	sd         ntsd.SD
	determined bool
	// groupOfDir is the set-group-id bit of a directory, and gid the group
	// of that directory.
	groupOfDir bool
	gid        uint32
}

// groupIn returns the group of an object that c creates in the directory n.
func (n *node) groupIn(c creator) uint32 {
	if n.groupOfDir {
		return n.gid
	}
	return c.gid
}

// creator is who creates a child: it becomes the owner, and its group the
// owning group.
type creator struct{ uid, gid uint32 }

var creators = []creator{{ownerUID, ownerGID}, {namedUID, groupA}, {strangerUID, groupB}}

// child returns the ACL of a new object created in the directory n with the
// given mode, which counts where the directory keeps POSIX ACLs.
func (w *world) child(n *node, c creator, isDir bool, mode uint32) node {
	out := node{model: n.model, gid: n.groupIn(c)}
	out.groupOfDir = n.groupOfDir && isDir
	switch n.model {
	case aclmap.POSIXACL:
		if !n.determined || len(n.def.Entries) == 0 {
			return out
		}
		out.access, out.determined = aclmaptest.Created(&n.def, mode), true
		if isDir {
			out.def = n.def
		}

	case aclmap.NFS4ACL:
		const flags = nfs4acl.FileInherit | nfs4acl.DirectoryInherit | nfs4acl.NoPropagate | nfs4acl.InheritOnly
		for _, e := range n.nfs4.ACEs {
			forFiles, forDirs := e.Flags&nfs4acl.FileInherit != 0, e.Flags&nfs4acl.DirectoryInherit != 0
			switch {
			case !isDir && forFiles:
				e.Flags &^= flags
				out.determined = true
			case isDir && forDirs:
				if e.Flags&nfs4acl.NoPropagate != 0 {
					e.Flags &^= flags
				} else {
					e.Flags &^= nfs4acl.InheritOnly
				}
				out.determined = true
			case isDir && forFiles && e.Flags&nfs4acl.NoPropagate == 0:
				e.Flags |= nfs4acl.InheritOnly
			default:
				continue
			}
			out.nfs4.ACEs = append(out.nfs4.ACEs, e)
		}

	default:
		const flags = ntsd.ObjectInherit | ntsd.ContainerInherit | ntsd.NoPropagateInherit | ntsd.InheritOnly
		owner, group := w.sids[aclmap.UID(c.uid)], w.sids[aclmap.GID(c.gid)]
		out.sd = ntsd.SD{Control: ntsd.SelfRelative | ntsd.DACLPresent, Owner: owner, Group: group}
		for _, e := range n.sd.DACL.ACEs {
			forFiles, forDirs := e.Flags&ntsd.ObjectInherit != 0, e.Flags&ntsd.ContainerInherit != 0
			applies := (!isDir && forFiles) || (isDir && forDirs)
			keeps := isDir && (forFiles || forDirs) && e.Flags&ntsd.NoPropagateInherit == 0
			if applies {
				// The copy that counts for the new object itself.
				own := e
				own.Flags = e.Flags&^flags | ntsd.Inherited
				own.Mask = ntsd.MapGeneric(e.Mask)
				switch e.SID {
				case ntsd.CreatorOwner:
					own.SID = owner
				case ntsd.CreatorGroup:
					own.SID = group
				}
				out.sd.DACL.ACEs = append(out.sd.DACL.ACEs, own)
				out.determined = true
			}
			if keeps {
				// The copy a new directory holds for its own children.
				e.Flags |= ntsd.InheritOnly | ntsd.Inherited
				out.sd.DACL.ACEs = append(out.sd.DACL.ACEs, e)
			}
		}
	}
	return out
}

// decider reads the ACL of a node. linux picks the way Linux reads a POSIX
// ACL over the way acl(5) defines it.
func (n *node) decider(obj aclmaptest.Object, linux bool) decider {
	switch n.model {
	case aclmap.POSIXACL:
		// What is created in a sticky directory is not sticky itself.
		return posixDecider(&n.access, obj, linux, false)
	case aclmap.NFS4ACL:
		return nfs4Decider(&n.nfs4, obj)
	}
	return ntDecider(&n.sd)
}

// sourceNode is the directory a source describes.
func (w *world) sourceNode(t testing.TB, s *subject) node {
	t.Helper()
	src := &s.src
	// A source with a mode: its directory may give its group to what is
	// created in it.
	n := node{determined: true, groupOfDir: src.IsDir && src.Mode&0o2000 != 0, gid: src.GID}
	switch {
	case src.System.Model == aclmap.NFS4ACL && src.System.POSIXBacked:
		n.model = aclmap.POSIXACL
		n.access, n.def = w.asServer(t, src.ACL, true)
		return n
	case s.model == aclmap.POSIXACL:
		n.model, n.access = aclmap.POSIXACL, posixacl.FromMode(src.Mode)
		if len(src.ACL) > 0 {
			n.access = decodePOSIX(t, src.ACL)
		}
		if len(src.DefaultACL) > 0 {
			n.def = decodePOSIX(t, src.DefaultACL)
		}
		return n
	case src.System.Model == aclmap.NFS4ACL:
		n.model, n.nfs4 = aclmap.NFS4ACL, decodeNFS4(t, src.ACL, src.System.ACLFlags)
		return n
	}
	return node{model: aclmap.SecurityDescriptor, sd: decodeSD(t, src.ACL), determined: true}
}

// resultNode is the directory as the destination keeps it, with gid as its
// group. Where the destination has a mode, the mode of the result says
// whether the directory gives that group to what is created in it.
func (w *world) resultNode(t testing.TB, res *aclmap.Result, dest aclmap.System, gid uint32) node {
	t.Helper()
	n := node{determined: true, groupOfDir: res.Mode&0o2000 != 0, gid: gid}
	switch {
	case res.System.Model == aclmap.POSIXACL:
		n.model, n.access = aclmap.POSIXACL, decodePOSIX(t, res.ACL)
		if len(res.DefaultACL) > 0 {
			n.def = decodePOSIX(t, res.DefaultACL)
		}
		return n
	case dest.POSIXBacked:
		n.model = aclmap.POSIXACL
		n.access, n.def = w.asServer(t, res.ACL, true)
		return n
	case res.System.Model == aclmap.NFS4ACL:
		n.model, n.nfs4 = aclmap.NFS4ACL, decodeNFS4(t, res.ACL, res.System.ACLFlags)
		return n
	}
	return node{model: aclmap.SecurityDescriptor, sd: decodeSD(t, res.ACL), determined: true}
}

// descend is what comparing the objects below a directory found.
type descend struct {
	difference
	// lost: the source decides what some object gets, and the result
	// leaves it to the creating program.
	lost string
	// made: the result decides what some object gets where the source left
	// it to the creating program, and has no reason to.
	made string
	// compared counts the objects both sides decide.
	compared int
}

// compareChildren creates the objects below the two directories and compares
// them requester by requester. handsDown says that the source directory has
// something for new objects to inherit. modes are the modes the objects are
// created with, after the one that asks for everything.
func (w *world) compareChildren(from, to *node, handsDown bool, modes []uint32) descend {
	var d descend
	var visit func(from, to *node, c creator, isDir bool, mode uint32, path string, depth int)
	visit = func(from, to *node, c creator, isDir bool, mode uint32, path string, depth int) {
		// A mode that asks for less counts for the side that keeps POSIX
		// ACLs. Where only the destination does, its object is held
		// against what the source hands down.
		oneSided := mode != everything && from.model != aclmap.POSIXACL
		a, b := w.child(from, c, isDir, mode), w.child(to, c, isDir, mode)
		below := func() {
			if isDir && depth < 2 {
				visit(&a, &b, c, false, mode, path+"/file", depth+1)
				visit(&a, &b, c, true, mode, path+"/dir", depth+1)
			}
		}
		if mode != everything {
			path = fmt.Sprintf("%s (mode %04o)", path, mode)
			// With another mode only what the objects get is looked at
			// again, not whether they are decided at all.
			if !a.determined || !b.determined {
				if !a.determined && !b.determined || !a.determined {
					below()
				}
				return
			}
		}
		switch {
		case !a.determined && !b.determined:
			below()
			return
		case a.determined && !b.determined:
			if d.lost == "" {
				d.lost = fmt.Sprintf("%s created by uid %d", path, c.uid)
			}
			return
		case !a.determined:
			// A default ACL is for files and directories alike, at every
			// depth, so a POSIX destination cannot keep something for
			// files only, or for one level only. It may then decide for
			// the other objects as well, as long as the source directory
			// handed down anything at all.
			if d.made == "" && !(to.model == aclmap.POSIXACL && handsDown) {
				d.made = fmt.Sprintf("%s created by uid %d", path, c.uid)
			}
			below()
			return
		}
		d.compared++
		// The new object on either side: its group is not the same where
		// one of the two directories gives its own.
		objA := aclmaptest.Object{OwnerUID: c.uid, OwnerGID: a.gid, IsDir: isDir}
		objB := aclmaptest.Object{OwnerUID: c.uid, OwnerGID: b.gid, IsDir: isDir}
		entryLists := a.model != aclmap.POSIXACL && b.model != aclmap.POSIXACL
		// What a POSIX source allowed at least is its acl(5) reading,
		// unless the destination keeps a POSIX ACL and reads it the same
		// way.
		floor := a.decider(objA, b.model == aclmap.POSIXACL)
		got := compareAmong(w.everyone, a.decider(objA, true), floor, b.decider(objB, true), questions(entryLists, isDir))
		if got.wider && !d.wider {
			d.wider, d.widerAt = true, fmt.Sprintf("in %s created by uid %d, %s", path, c.uid, got.widerAt)
		}
		if got.stricter && !d.stricter && !oneSided {
			d.stricter, d.strictAt = true, fmt.Sprintf("in %s created by uid %d, %s", path, c.uid, got.strictAt)
		}
		below()
	}
	all := []uint32{everything}
	if to.model == aclmap.POSIXACL {
		// Without a destination that keeps POSIX ACLs no mode changes
		// anything that can be compared.
		all = append(all, modes...)
	}
	for _, c := range creators {
		if w.noCreator != nil && w.noCreator(c) {
			continue
		}
		for _, mode := range all {
			visit(from, to, c, false, mode, "a new file", 1)
			visit(from, to, c, true, mode, "a new directory", 1)
		}
	}
	return d
}

// someModes returns the modes that the objects below the n-th directory of
// a test are created with: the two that programs ask for most, and a few of
// the others in turn, so that a test of many directories gets to all of
// them.
func someModes(n int) []uint32 {
	modes := []uint32{0o666, 0o644}
	for k := range 2 {
		modes = append(modes, modesInScope[(n*2+k)%len(modesInScope)])
	}
	return modes
}

// checkChildren translates a directory and holds what it hands down against
// the rules: never wider, and the level true and earned for the objects below
// as for the directory itself.
func (w *world) checkChildren(t *testing.T, c *tally, s *subject, tg target) {
	src, dest, policy := s.src, tg.tr.To(), tg.policy
	if !src.IsDir {
		t.Fatal("checkChildren is for directories")
	}
	c.total++
	res, err := tg.tr.Translate(context.Background(), src)
	if err != nil {
		c.failed++
		switch {
		case errors.Is(err, aclmap.ErrNotRepresentable):
			c.errRepresentable++
		case errors.Is(err, aclmap.ErrUnmappable):
			c.errUnmappable++
		default:
			t.Fatalf("%s\nto %s: %v", s.describe(), dest.String(), err)
		}
		return
	}
	c.levels[res.Level]++
	fail := func(format string, args ...any) {
		t.Helper()
		got, _ := resultText(&res)
		t.Fatalf("%s\nto %s (policy %+v), level %v:\n%s\nreport:\n%s\n%s", s.describe(), dest.String(), policy, res.Level, got, res.Report, fmt.Sprintf(format, args...))
	}

	// The directory itself, as in check.
	uid, gid := src.UID, src.GID
	if src.System.Model == aclmap.SecurityDescriptor && res.System.Model != aclmap.SecurityDescriptor {
		uid, gid = res.UID, res.GID
	}
	dstPOSIX := res.System.Model == aclmap.POSIXACL || dest.POSIXBacked
	floor := s.floor
	if dstPOSIX {
		floor = s.from
	}
	entryLists := s.model != aclmap.POSIXACL && !dstPOSIX
	self := w.compare(s.from, floor, w.resultDecider(t, &res, dest, uid, gid, true), questions(entryLists, true))

	from, to := w.sourceNode(t, s), w.resultNode(t, &res, dest, gid)
	below := w.compareChildren(&from, &to, s.inherits, someModes(c.total))

	optIn := policy.Compatible || policy.Widen != 0
	wider, stricter := self.wider || below.wider, self.stricter || below.stricter
	if wider && !optIn {
		fail("T2: wider than the source: %s %s", self.widerAt, below.widerAt)
	}
	if below.lost != "" && policy.Widen&aclmap.WidenChildren == 0 {
		fail("T2: the source says what %s gets, and the result leaves it open", below.lost)
	}
	if below.made != "" {
		fail("the result says what %s gets, and the source left it open", below.made)
	}
	if (wider || below.lost != "") && res.Level != aclmap.Widened {
		fail("T3: wider and not said so: %s %s %s", self.widerAt, below.widerAt, below.lost)
	}
	if res.Level >= aclmap.Equivalent && (wider || stricter) {
		fail("T3: the level says nothing differs, but: %s %s %s %s", self.strictAt, self.widerAt, below.strictAt, below.widerAt)
	}
	// As in check: between two entry lists an allow that is left out for
	// want of a mapping counts as stricter although nobody here may lose.
	unproven := entryLists && (res.Report.Has(aclmap.PrincipalUnmapped) || res.Report.Has(aclmap.PrincipalAmbiguous))
	// And generic rights in an entry for the object itself are reported
	// whether or not anyone had use for them (rule N2).
	unproven = unproven || res.Report.Has(aclmap.GenericRightsUnmapped)
	// And on a host with private groups a loss may be named for a
	// requester that is not there (see world.privateGroups).
	unproven = unproven || w.privateGroups
	if res.Level == aclmap.Conservative && !stricter && !unproven && to.model == aclmap.POSIXACL {
		// What is lost may show with one mode only: look with all of
		// them before saying that nothing is.
		stricter = w.compareChildren(&from, &to, s.inherits, modesInScope).stricter
	}
	if res.Level == aclmap.Conservative && !stricter && !unproven {
		fail("T4: conservative, but no requester loses anything, here or below")
	}
	// An entry that was given the rights of a Windows open (N15) may name
	// a user who has them by a group: the translator does not know who is
	// in which, and says "wider" for the entry.
	if res.Level == aclmap.Widened && !wider && below.lost == "" && !w.privateGroups && !res.Report.Has(aclmap.OpenRightsAdded) {
		fail("T4: widened, but no requester gains anything, here or below")
	}
}

// TestInheritance covers rules A7 and P7 and the inheritance half of the
// rules for NFSv4 and Windows.
func TestInheritance(t *testing.T) {
	w := newWorld(t)
	all := []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB}
	careful := w.targets(t, all, []aclmap.Policy{{}})
	compatible := w.targets(t, all, []aclmap.Policy{{Compatible: true}})
	widening := w.targets(t, all, []aclmap.Policy{{Widen: aclmap.WidenChildren}})
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(31, uint64(shard)))
		for i := range rounds(150, 1200) {
			// A POSIX directory with a default ACL.
			a, def := randomPOSIX(rng), randomPOSIX(rng)
			src := posixSource(t, &a, true)
			var err error
			if src.DefaultACL, err = posixacl.Append(nil, &def); err != nil {
				t.Fatal(err)
			}
			// Every third directory gives its group to what is created
			// in it.
			var bits uint32
			if i%3 == 1 {
				bits = 0o2000
			}
			src.Mode |= bits
			s := newSubject(t, src, func() string { return fmt.Sprintf("mode %04o\n%s", bits, posixacl.Format(&a, &def)) })
			for _, tg := range slices.Concat(careful, compatible) {
				w.checkChildren(t, c, s, tg)
			}

			// NFSv4 and Windows directories. Entries that deny what a
			// POSIX file system always gives are left out: they are
			// refused, and TestNFS4SourcesRandom covers that.
			n := randomNFS4(rng, true, false, i%3 == 0)
			nsrc := nfs4Source(t, &n, true)
			nsrc.Mode |= bits
			s = newSubject(t, nsrc, func() string { return fmt.Sprintf("mode %04o\n%s", bits, n.String()) })
			for _, tg := range slices.Concat(careful, widening) {
				w.checkChildren(t, c, s, tg)
			}
			sd := w.randomSD(rng, true, false)
			s = newSubject(t, sdSource(t, &sd, true), func() string { text, _ := sd.SDDL(); return text })
			for _, tg := range slices.Concat(careful, widening) {
				w.checkChildren(t, c, s, tg)
			}

			// The same POSIX directory as a server that keeps POSIX ACLs
			// shows it.
			if shown, err := careful[1].tr.Translate(context.Background(), src); err == nil {
				s = w.serverSubject(t, shown.ACL, true, true)
				s.src.Mode |= bits
				for _, tg := range careful {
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

// TestTwoFacedPrincipalWithUnixSIDs: rule I10. A principal whose SID is also
// another principal's has no mapping, and at a destination with UnixSIDs its
// entry is written for the SID that stands for its id, like that of every
// principal without one (I1). (With the principal taken out of the answers
// altogether, it was left out of the result as at any other destination.)
//
// As the owner or the owning group it stops the translation all the same:
// the SID that stands for the id would make the owner an id that the
// destination knows as the other principal too.
func TestTwoFacedPrincipalWithUnixSIDs(t *testing.T) {
	w := newWorld(t)
	const sid = "S-1-5-21-1-2-3-7001"
	to := aclmap.SMB
	to.UnixSIDs = true
	for _, c := range []struct {
		name   string
		src    aclmap.Source
		stands string // the SID that stands for the id
		entry  bool   // the ACL has an entry for it, which lets it read and write
	}{
		{"an entry for the user", aclmap.Source{System: aclmap.POSIX, Mode: 0o660, UID: ownerUID, GID: ownerGID,
			ACL: mustPOSIX(t, "user::rw-\nuser:7001:rw-\ngroup::r--\nmask::rw-\nother::---")}, "S-1-22-1-7001", true},
		{"an entry for the group", aclmap.Source{System: aclmap.POSIX, Mode: 0o660, UID: ownerUID, GID: ownerGID,
			ACL: mustPOSIX(t, "user::rw-\ngroup::r--\ngroup:7002:rw-\nmask::rw-\nother::---")}, "S-1-22-2-7002", true},
		{"the owner", aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 7001, GID: ownerGID,
			ACL: mustPOSIX(t, "user::rw-\ngroup::r--\nother::---")}, "S-1-22-1-7001", false},
		{"the owning group", aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: ownerUID, GID: 7002,
			ACL: mustPOSIX(t, "user::rw-\ngroup::r--\nother::---")}, "S-1-22-2-7002", false},
	} {
		f := &faces{sid: sid, uid: 7001, gid: 7002, user: "eng-as-user@example.com", group: "eng@example.com"}
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: idmap.Chain{f, w.table}, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), c.src)
		if !c.entry {
			if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(fmt.Sprint(err), sid) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		text, err := resultText(&res)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(text, sid) {
			t.Errorf("%s: the result names the SID that is not one principal's:\n%s", c.name, text)
		}
		if !strings.Contains(text, c.stands) {
			t.Errorf("%s: the result does not name %s, the SID that stands for the id:\n%s\n%v", c.name, c.stands, text, res.Report)
		}
		{
			// The entry itself, with what the source gave: read and write.
			var sd ntsd.SD
			if err := ntsd.Decode(&sd, res.ACL); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, e := range sd.DACL.ACEs {
				if e.Type == ntsd.AccessAllowed && e.SID.String() == c.stands && e.Mask&(ntsd.ReadData|ntsd.WriteData) == ntsd.ReadData|ntsd.WriteData {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: no entry that lets %s read and write:\n%s", c.name, c.stands, text)
			}
		}
	}
}

// TestAnswerBackOfAnotherKind: rule I10 asks the resolver the other way round
// whether a SID is also a principal of the other kind, and rule I5 says what
// an answer is: one that names a principal of the kind asked for. A resolver
// that answers the question "which group has this SID" with the user it
// knows the SID for has not said that the SID is a group's. (Any answer was
// taken for "yes", and the user lost the entry.)
func TestAnswerBackOfAnotherKind(t *testing.T) {
	w := newWorld(t)
	bob := w.sids[aclmap.UID(namedUID)].String()
	eng := w.sids[aclmap.GID(groupA)].String()
	for _, c := range []struct {
		name  string
		acl   string
		sid   string
		wrong aclmap.Principal // what the resolver answers the question back with
	}{
		{"a user, and the question back answered with the user", fmt.Sprintf("user::rw-\nuser:%d:rw-\ngroup::---\nmask::rw-\nother::---", namedUID), bob, aclmap.UID(namedUID)},
		{"a user, and the question back answered with the user by name", fmt.Sprintf("user::rw-\nuser:%d:rw-\ngroup::---\nmask::rw-\nother::---", namedUID), bob, aclmap.NFS4User("bob@example.com")},
		{"a group, and the question back answered with the group", fmt.Sprintf("user::rw-\ngroup::---\ngroup:%d:rw-\nmask::rw-\nother::---", groupA), eng, aclmap.GID(groupA)},
	} {
		asked := 0
		careless := resolverFunc(func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
			if err := w.table.Resolve(ctx, to, in, out); err != nil {
				return err
			}
			for i, p := range in {
				switch {
				case to == aclmap.NSSID && out[i].OK && out[i].To.Name == c.sid:
					// Nothing said of what the SID is, so that the
					// question is asked back for a group as well.
					out[i].To.Kind = aclmap.KindUnknown
				case p.NS == aclmap.NSSID && p.Name == c.sid && to == c.wrong.NS:
					asked++
					out[i] = aclmap.Mapping{To: c.wrong, OK: true} // whatever kind was asked for
				}
			}
			return nil
		})
		tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: careless, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: mustPOSIX(t, c.acl), Mode: 0o660, UID: ownerUID, GID: ownerGID})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		text, err := resultText(&res)
		if err != nil {
			t.Fatal(err)
		}
		if asked == 0 {
			t.Errorf("%s: the question was not asked back, and the test shows nothing", c.name)
		}
		if !strings.Contains(text, ";;;"+c.sid+")") || res.Report.Has(aclmap.PrincipalAmbiguous) || res.Level != aclmap.Equivalent {
			t.Errorf("%s: an answer of the other kind was taken for an answer; level %v\n%s\n%v", c.name, res.Level, text, res.Report)
		}
	}
}

// resolverFunc is a resolver that is one function for the whole batch.
type resolverFunc func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error

func (f resolverFunc) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	return f(ctx, to, in, out)
}

// TestServerModeAndAnEntryLeftOut: rule K4. The mode of a source read from a
// Linux NFS server is believed when its group bits hold all that the named
// and group entries show, and that means the entries the server shows, also
// one that has no id at the destination and is left out (K5). A mode whose
// group bits miss what such an entry shows is not the mode of this ACL.
// (It was held against the entries that were kept.)
func TestServerModeAndAnEntryLeftOut(t *testing.T) {
	w := newWorld(t)
	acl := mustNFS4(t, "A::OWNER@:rwatTcCy\nA::ghost@example.com:rwaxtcy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy")
	tr := mustTr(t, aclmap.LinuxNFSServer, aclmap.POSIX, w.table, -1)
	for _, c := range []struct {
		mode, want uint32
		why        string
	}{
		// rw for the group class does not hold the x that ghost shows.
		{0o660, 0o640, "its group bits miss what the entry for ghost shows"},
		// rwx does, and is the mask the server keeps.
		{0o670, 0o670, "its group bits hold all the entries show"},
	} {
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: acl, Mode: c.mode, UID: ownerUID, GID: ownerGID})
		if err != nil {
			t.Fatalf("mode %04o: %v", c.mode, err)
		}
		if res.Mode != c.want {
			text, _ := resultText(&res)
			t.Errorf("mode %04o (%s): the result has mode %04o, want %04o\n%s\n%v", c.mode, c.why, res.Mode, c.want, text, res.Report)
		}
		if !res.Report.Has(aclmap.PrincipalUnmapped) {
			t.Errorf("mode %04o: nothing is said of the entry that was left out: %v", c.mode, res.Report)
		}
	}
}

// TestCreatorEntryWithGenericRights: rule T9. A descriptor goes to another
// SMB server as it is, except for an allowing entry with generic rights for
// the object itself (N2). An entry for CREATOR OWNER or CREATOR GROUP is
// never one for the object itself, whatever its flags say: nobody is the
// creator of what exists, and generic rights are where they belong in what
// new objects inherit. (Such an entry was rewritten, and a descriptor that
// lost nothing was called conservative.)
func TestCreatorEntryWithGenericRights(t *testing.T) {
	const head = "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)"
	tr := mustTr(t, aclmap.SMB, aclmap.SMB, nil, -1)
	for _, c := range []struct {
		entry string
		isDir bool
	}{
		{"(A;OICI;GA;;;CO)", true}, {"(A;OICI;GRGW;;;CG)", true}, {"(A;CI;GA;;;CO)", true},
		{"(A;OICINP;GR;;;CO)", true}, {"(A;;GA;;;CO)", true}, {"(A;;GA;;;CG)", false}, {"(D;OICI;GW;;;CO)", true},
	} {
		raw := mustSDDL(t, head+c.entry)
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw, IsDir: c.isDir})
		if err != nil {
			t.Errorf("%s: %v", c.entry, err)
			continue
		}
		if !bytes.Equal(res.ACL, raw) || res.Level != aclmap.Lossless || len(res.Report.Losses) != 0 {
			text, _ := resultText(&res)
			t.Errorf("%s: the descriptor did not go across as it is: level %v\n%s\n%v", c.entry, res.Level, text, res.Report)
		}
	}
}

// TestEntryWithNothingLeft: rules T9 and N2. An allowing entry that has only
// generic rights for the object itself has nothing left when those are taken
// out on the way to another SMB server. A plain allow is then left out,
// unless it is for OWNER RIGHTS, which counts by being there: with it gone,
// the owner has the two rights to the ACL again that the entry withheld. An
// entry of the compound, object and callback types stays as well, with an
// empty mask: an entry for a kind of object has its SID in a body the
// package does not read, so it may be one for OWNER RIGHTS. (Such an entry
// was removed.) The line of the report for it names nobody.
func TestEntryWithNothingLeft(t *testing.T) {
	w := newWorld(t)
	owner, group, bob := w.sids[aclmap.UID(ownerUID)], w.sids[aclmap.GID(ownerGID)], w.sids[aclmap.UID(namedUID)]
	body, err := ntsd.OwnerRights.AppendBinary([]byte{0, 0, 0, 0}) // no GUIDs, then the SID
	if err != nil {
		t.Fatal(err)
	}
	tr := mustTr(t, aclmap.SMB, aclmap.SMB, nil, -1)
	for _, c := range []struct {
		name  string
		entry ntsd.ACE
		stays bool
		who   string // how the line of the report names the entry
	}{
		{"a plain allow for a user", ntsd.ACE{Type: ntsd.AccessAllowed, Mask: ntsd.GenericRead, SID: bob}, false, "who=sid:" + bob.String()},
		{"a plain allow for OWNER RIGHTS", ntsd.ACE{Type: ntsd.AccessAllowed, Mask: ntsd.GenericRead, SID: ntsd.OwnerRights}, true, "who=OWNER@"},
		{"an allow for a kind of object, with OWNER RIGHTS in its body", ntsd.ACE{Type: ntsd.AccessAllowedObject, Mask: ntsd.GenericRead, Data: body}, true, "who=-"},
		{"a compound allow", ntsd.ACE{Type: ntsd.AccessAllowedCompound, Mask: ntsd.GenericRead, Data: body}, true, "who=-"},
		{"an allow under a condition", ntsd.ACE{Type: ntsd.AccessAllowedCallback, Mask: ntsd.GenericRead, SID: bob, Data: []byte("artx")}, true, "who=sid:" + bob.String()},
	} {
		sd := ntsd.SD{Control: ntsd.SelfRelative | ntsd.DACLPresent | ntsd.DACLProtected, Owner: owner, Group: group}
		sd.DACL.Revision = ntsd.ACLRevisionDS
		sd.DACL.ACEs = []ntsd.ACE{c.entry, {Type: ntsd.AccessAllowed, Mask: ntsd.FileGenericRead, SID: bob}}
		raw, err := ntsd.Append(nil, &sd)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var out ntsd.SD
		if err := ntsd.Decode(&out, res.ACL); err != nil {
			t.Fatal(err)
		}
		stays := false
		for _, e := range out.DACL.ACEs {
			if e.Type == c.entry.Type && e.SID == c.entry.SID && bytes.Equal(e.Data, c.entry.Data) && e.Mask == 0 {
				stays = true
			}
			if e.Mask&ntsd.GenericRead != 0 {
				t.Errorf("%s: generic rights for the object itself go across", c.name)
			}
		}
		if stays != c.stays {
			text, _ := resultText(&res)
			t.Errorf("%s: the entry stays with an empty mask: %v, want %v\n%s", c.name, stays, c.stays, text)
		}
		if line := res.Report.String(); !strings.Contains(line, "stricter generic-rights-unmapped entry=1 "+c.who+" ") || res.Level != aclmap.Conservative {
			t.Errorf("%s: level %v, report %q", c.name, res.Level, line)
		}
	}
}

// byRule is a resolver for the tests below: it gives uids and gids the SIDs
// that sidOf says, answers a question about a SID as back says, and keeps
// every call it gets.
type byRule struct {
	sidOf func(p aclmap.Principal) string
	back  func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool)
	calls [][]aclmap.Principal
}

func (r *byRule) Resolve(_ context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	r.calls = append(r.calls, append([]aclmap.Principal(nil), in...))
	for i, p := range in {
		out[i] = aclmap.Mapping{}
		switch {
		case to == aclmap.NSSID && p.NS != aclmap.NSSID:
			if sid := r.sidOf(p); sid != "" {
				out[i] = aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSSID, Kind: p.Kind, Name: sid}, OK: true}
			}
		case p.NS == aclmap.NSSID && r.back != nil:
			if a, ok := r.back(to, p); ok {
				out[i] = aclmap.Mapping{To: a, OK: true}
			}
		}
	}
	return nil
}

// oneSIDEach gives every user and every group a SID of its own.
func oneSIDEach(p aclmap.Principal) string {
	if p.NS != aclmap.NSUnix {
		return ""
	}
	if p.Kind == aclmap.KindUser {
		return fmt.Sprintf("S-1-5-21-1-2-3-%d", p.ID)
	}
	return fmt.Sprintf("S-1-5-21-1-2-4-%d", p.ID)
}

const twoNamedUsers = "user::rw-\nuser:1001:rw-\nuser:1002:r--\ngroup::r--\nmask::rw-\nother::---"

// TestOneSIDIsAskedAboutOnceInACall: rule I2. On the way to Windows the
// resolver is asked back about the SIDs it answered with, and each SID is in
// a call once, also where two principals of the source got the same one.
// (With the look into the questions already made switched off, no test
// noticed: the answer to an earlier review was in the code and nothing held
// it there.)
func TestOneSIDIsAskedAboutOnceInACall(t *testing.T) {
	r := &byRule{sidOf: func(p aclmap.Principal) string {
		if p.Kind == aclmap.KindUser && (p.ID == 1001 || p.ID == 1002) {
			return "S-1-5-21-1-2-3-5000" // one account for both
		}
		return oneSIDEach(p)
	}}
	tr := mustTr(t, aclmap.POSIX, aclmap.SMB, r, -1)
	if _, err := tr.Translate(context.Background(), aclmap.Source{ACL: mustPOSIX(t, twoNamedUsers), Mode: 0o660, UID: 1000, GID: 100}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 3 {
		t.Errorf("%d calls to the resolver, want 3: one for the SIDs and two to ask back", len(r.calls))
	}
	for n, call := range r.calls {
		seen := map[aclmap.Principal]bool{}
		for _, q := range call {
			if seen[q] {
				t.Errorf("call %d asks about %v twice: %v", n+1, q, call)
			}
			seen[q] = true
		}
	}
}

// TestAnAnswerBackThatNamesNobody: rule I10 with I5. What comes back to the
// question "is this SID a group as well" counts when it names one group in
// the namespace that was asked for. The gid that stands for no group, an
// answer in another namespace and a role are no answer, as everywhere, and
// take nothing from the user. (With the answer taken unchecked, each of the
// three took the user's entry away and the report spoke of two faces.)
func TestAnAnswerBackThatNamesNobody(t *testing.T) {
	for _, c := range []struct {
		name string
		back func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool)
	}{
		{"the gid that stands for no group", func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool) {
			return aclmap.Principal{NS: aclmap.NSUnix, Kind: p.Kind, ID: 0xffffffff}, to == aclmap.NSUnix
		}},
		{"an answer in a namespace that was not asked for", func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool) {
			return aclmap.Principal{NS: aclmap.NSSID, Kind: p.Kind, Name: p.Name}, true
		}},
		{"a role", func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool) {
			return aclmap.Principal{NS: aclmap.NSNFS4, Kind: p.Kind, Name: "EVERYONE@"}, to == aclmap.NSNFS4
		}},
		{"a name with nothing in it", func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool) {
			return aclmap.Principal{NS: aclmap.NSNFS4, Kind: p.Kind}, to == aclmap.NSNFS4
		}},
	} {
		r := &byRule{sidOf: oneSIDEach, back: c.back}
		tr := mustTr(t, aclmap.POSIX, aclmap.SMB, r, -1)
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: mustPOSIX(t, twoNamedUsers), Mode: 0o660, UID: 1000, GID: 100})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		sd := decodeSD(t, res.ACL)
		sddl, _ := sd.SDDL()
		if !strings.Contains(sddl, "S-1-5-21-1-2-3-1001") || !strings.Contains(sddl, "S-1-5-21-1-2-3-1002") || res.Report.Has(aclmap.PrincipalAmbiguous) {
			t.Errorf("%s: the answer took the mapping of a user away: %s; report: %v", c.name, sddl, res.Report)
		}
	}
}

// TestOwnerNamedInItsACLAndTwoFaced: rule I10. An NFSv4 ACL with numbers
// that names the uid of its owner: the owner and the entry are one question
// to the resolver, and both lose the answer when the SID is a group's as
// well. So the translation is refused, as for every owner with such a SID.
//
// With only the first principal of a question losing its answer, the entry
// was left out and the owner kept the SID: the translation went through, and
// the owner of the descriptor, with the entry written for the owner, was a
// SID that every member of that group holds. Wider, and no test noticed.
func TestOwnerNamedInItsACLAndTwoFaced(t *testing.T) {
	const two = "S-1-5-21-1-2-3-5000"
	for _, c := range []struct {
		name string
		src  aclmap.Source
	}{
		{"the owner", aclmap.Source{ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA::1000:r\nA::GROUP@:rtcy\nA::EVERYONE@:tcy"), Mode: 0o640, UID: 1000, GID: 100}},
		{"the owner, named after another entry", aclmap.Source{ACL: mustNFS4(t, "A::1001:r\nA::1000:r\nA::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy"), Mode: 0o640, UID: 1000, GID: 100}},
	} {
		r := &byRule{
			sidOf: func(p aclmap.Principal) string {
				if p.NS == aclmap.NSUnix && p.Kind == aclmap.KindUser && p.ID == 1000 {
					return two
				}
				return oneSIDEach(p)
			},
			back: func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool) {
				// The SID is that of gid 2001 as well.
				return aclmap.GID(2001), to == aclmap.NSUnix && p.Kind == aclmap.KindGroup && p.Name == two
			},
		}
		tr := mustTr(t, aclmap.NFSv4, aclmap.SMB, r, -1)
		res, err := tr.Translate(context.Background(), c.src)
		if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(fmt.Sprint(err), two) {
			text := ""
			if err == nil {
				sd := decodeSD(t, res.ACL)
				text, _ = sd.SDDL()
			}
			t.Errorf("%s has a SID (%s) that is a group's as well, and the translation gave %v %s", c.name, two, err, text)
		}
	}
}

// TestTheErrorNamesTheOtherFace: rule I10. The error for an owner whose SID
// is a group's as well says what else the SID is: a group. (It could say "a
// user as well" of a user, unnoticed.)
func TestTheErrorNamesTheOtherFace(t *testing.T) {
	const two = "S-1-5-21-1-2-3-5000"
	for _, c := range []struct {
		name     string
		uid, gid uint32
		other    aclmap.Kind
		says     string
	}{
		{"an owner whose SID is a group's as well", 7001, 100, aclmap.KindGroup, "names a group as well"},
		{"an owning group whose SID is a user's as well", 1000, 7002, aclmap.KindUser, "names a user as well"},
	} {
		r := &byRule{
			sidOf: func(p aclmap.Principal) string {
				if p == aclmap.UID(7001) || p == aclmap.GID(7002) {
					// No kind stated, or the group would not be asked
					// about at all.
					return two
				}
				return oneSIDEach(p)
			},
			back: func(to aclmap.Namespace, p aclmap.Principal) (aclmap.Principal, bool) {
				if to != aclmap.NSUnix || p.Name != two || p.Kind != c.other {
					return aclmap.Principal{}, false
				}
				return aclmap.Principal{NS: aclmap.NSUnix, Kind: c.other, ID: 9000}, true
			},
		}
		tr := mustTr(t, aclmap.POSIX, aclmap.SMB, kindless{r}, -1)
		_, err := tr.Translate(context.Background(), aclmap.Source{Mode: 0o640, UID: c.uid, GID: c.gid})
		if !errors.Is(err, aclmap.ErrUnmappable) || !strings.Contains(fmt.Sprint(err), c.says) {
			t.Errorf("%s: %v; want an error that says the SID %q", c.name, err, c.says)
		}
	}
}

// kindless takes the kind off the SIDs a resolver answers with, as a
// resolver does that does not know what a SID is.
type kindless struct{ inner aclmap.Resolver }

func (k kindless) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	err := k.inner.Resolve(ctx, to, in, out)
	for i := range out {
		if out[i].OK && out[i].To.NS == aclmap.NSSID {
			out[i].To.Kind = aclmap.KindUnknown
		}
	}
	return err
}

// nfs4Lines prints the ACL of an NFSv4 result on one line.
func nfs4Lines(t testing.TB, res *aclmap.Result) string {
	t.Helper()
	a := decodeNFS4(t, res.ACL, res.System.ACLFlags)
	return strings.ReplaceAll(strings.TrimSpace(a.String()), "\n", " | ")
}

// A directory whose default ACL names a group, has a mask that is not what
// a server would make of its entries, and gives other something the entries
// hold too (x) and something they do not (r).
func dirWhereOtherHoldsMore(t testing.TB) aclmap.Source {
	return aclmap.Source{
		ACL:        mustPOSIX(t, "user::rwx\ngroup::r-x\nother::---"),
		DefaultACL: mustPOSIX(t, "user::rwx\ngroup::---\ngroup:2001:--x\nmask::rwx\nother::r-x"),
		IsDir:      true, Mode: 0o750, UID: 1000, GID: 100,
	}
}

// TestWhatOtherGivesUpInADefaultACL: rule P8, which is three conditions and
// an amount, and each could be broken without a test noticing. Other gives
// something up in a default ACL where the destination keeps a POSIX ACL
// underneath, where the default ACL names a user or a group, and then what
// it has beyond the named and group entries together and nothing else.
func TestWhatOtherGivesUpInADefaultACL(t *testing.T) {
	numeric := func(sys aclmap.System) aclmap.System { sys.NumericIDs = true; return sys }

	t.Run("a default ACL that names nobody keeps what other has", func(t *testing.T) {
		src := aclmap.Source{
			ACL:        mustPOSIX(t, "user::rwx\ngroup::r-x\nother::---"),
			DefaultACL: mustPOSIX(t, "user::rwx\ngroup::---\nother::r-x"),
			IsDir:      true, Mode: 0o750, UID: 1000, GID: 100,
		}
		res, err := mustTr(t, aclmap.POSIX, aclmap.LinuxNFSServer, nil, -1).Translate(context.Background(), src)
		if err != nil {
			t.Fatal(err)
		}
		got := nfs4Lines(t, &res)
		if res.Report.Has(aclmap.BitsNarrowed) || res.Level != aclmap.Equivalent || !strings.Contains(got, "A:fdi:EVERYONE@:rxtcy") {
			t.Errorf("%s; level %v, report: %v", got, res.Level, res.Report)
		}
	})
	t.Run("other keeps what the entries hold as well", func(t *testing.T) {
		res, err := mustTr(t, aclmap.POSIX, numeric(aclmap.LinuxNFSServer), nil, -1).Translate(context.Background(), dirWhereOtherHoldsMore(t))
		if err != nil {
			t.Fatal(err)
		}
		got := nfs4Lines(t, &res)
		if !strings.Contains(got, "A:fdi:EVERYONE@:xtcy") {
			t.Errorf("other hands down r-x and the entries hold --x, so EVERYONE@ keeps x for new objects: %s", got)
		}
		if want := "stricter bits-narrowed entry=- who=EVERYONE@ rights=r"; res.Report.String() != want || res.Level != aclmap.Conservative {
			t.Errorf("report %q, level %v; want %q", res.Report, res.Level, want)
		}
	})
	t.Run("nothing is given up toward a server that makes no mask", func(t *testing.T) {
		for _, to := range []aclmap.System{numeric(aclmap.NFSv4), numeric(aclmap.NFSv41)} {
			res, err := mustTr(t, aclmap.POSIX, to, nil, -1).Translate(context.Background(), dirWhereOtherHoldsMore(t))
			if err != nil {
				t.Fatal(err)
			}
			got := nfs4Lines(t, &res)
			if res.Report.Has(aclmap.BitsNarrowed) || !strings.Contains(got, "A:fdi:EVERYONE@:rxtcy") {
				t.Errorf("to %v: %s; report: %v", to, got, res.Report)
			}
		}
	})
}

// A Linux NFS server shows this for a directory 0750 whose default ACL is
// user::rwx,group::---,group:2001:--x,mask::?,other::r--. The mask cannot be
// seen from here.
const serverDirWithDefault = `A::OWNER@:rwaxDtTcCy
A::GROUP@:rxtcy
A::EVERYONE@:tcy
A:fdi:OWNER@:rwaxDtTcCy
A:fdi:GROUP@:tcy
A:fdig:2001:xtcy
D:fdi:GROUP@:r
D:fdig:2001:r
A:fdi:EVERYONE@:rtcy`

// TestDefaultACLReadFromALinuxNFSServer: rule K4, for the part of it that
// is about the default ACL. Three sentences of it could be broken without a
// test noticing.
func TestDefaultACLReadFromALinuxNFSServer(t *testing.T) {
	translate := func(to aclmap.System, mode uint32, acl string) aclmap.Result {
		t.Helper()
		res, err := mustTr(t, aclmap.LinuxNFSServer, to, nil, -1).Translate(context.Background(),
			aclmap.Source{ACL: mustNFS4(t, acl), IsDir: true, Mode: mode, UID: 1000, GID: 100})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	defaultOf := func(res *aclmap.Result) string {
		t.Helper()
		if len(res.DefaultACL) == 0 {
			return "(none)"
		}
		def := decodePOSIX(t, res.DefaultACL)
		return oneLinePOSIX(&def)
	}

	// "Toward a destination that keeps POSIX ACLs the report says so":
	// another Linux NFS server is such a destination, as a POSIX file
	// system is.
	numeric := aclmap.LinuxNFSServer
	numeric.NumericIDs = true
	for _, to := range []aclmap.System{aclmap.POSIX, numeric} {
		res := translate(to, 0o750, serverDirWithDefault)
		if want := "stricter mask-not-preserved entry=- who=- rights=r"; !strings.Contains(res.Report.String(), want) {
			t.Errorf("to %v the report does not say that the mask of the default ACL was not seen: %q", to, res.Report)
		}
	}

	// "A default ACL has no mode." The group bits of the directory are
	// the mask of its access ACL and say nothing about new objects: a
	// default ACL that names nobody gets no mask from them.
	res := translate(aclmap.POSIX, 0o770, `A::OWNER@:rwaxDtTcCy
A::GROUP@:rwaxDtcy
A::EVERYONE@:tcy
A:fdi:OWNER@:rwaxDtTcCy
A:fdi:GROUP@:rxtcy
A:fdi:EVERYONE@:tcy`)
	if got := defaultOf(&res); got != "user::rwx,group::r-x,other::---" {
		t.Errorf("the default ACL of a directory 0770 that names nobody: %s", got)
	}

	// "The result gets the mask of A4: all the entries hold, and what
	// other has", also where the one group it names is the group of the
	// directory, which is no more of a reader than the group entry is.
	res = translate(aclmap.POSIX, 0o2750, `A::OWNER@:rwaxDtTcCy
A::GROUP@:rxtcy
A::EVERYONE@:tcy
A:fdi:OWNER@:rwaxDtTcCy
A:fdi:GROUP@:xtcy
A:fdig:100:xtcy
D:fdi:GROUP@:r
D:fdig:100:r
A:fdi:EVERYONE@:rtcy`)
	if got := defaultOf(&res); !strings.Contains(got, "mask::r-x") {
		t.Errorf("the mask of the default ACL does not hold what other has: %s", got)
	}
}
