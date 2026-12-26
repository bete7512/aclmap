package aclmap_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/aclmaptest"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
)

var sentinels = []error{
	aclmap.ErrInvalid, aclmap.ErrUnsupported, aclmap.ErrUnmappable,
	aclmap.ErrNotRepresentable, aclmap.ErrTooLarge, aclmap.ErrUnavailable,
}

// oneSentinel checks rule T6: an error matches exactly one of the package's
// error values, or is the context's own.
func oneSentinel(t testing.TB, err error) error {
	t.Helper()
	var matched []error
	for _, s := range sentinels {
		if errors.Is(err, s) {
			matched = append(matched, s)
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		if len(matched) != 0 {
			t.Errorf("%v: a context error that also matches %v", err, matched)
		}
		return nil
	}
	if len(matched) != 1 {
		t.Errorf("%v: matches %d of the package's errors: %v", err, len(matched), matched)
		return nil
	}
	if !strings.HasPrefix(err.Error(), "aclmap: ") {
		t.Errorf("%q does not say where it comes from", err)
	}
	return matched[0]
}

func TestNew(t *testing.T) {
	for _, p := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer, aclmap.SMB,
		{Model: aclmap.NFS4ACL, NumericIDs: true}, {Model: aclmap.SecurityDescriptor, UnixSIDs: true}} {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: p})
		if err != nil || tr.To() != p {
			t.Errorf("%+v: %v", p, err)
		}
	}
	bad := []aclmap.System{
		{},
		{Model: 9},
		aclmap.AnySystem,
		{Model: aclmap.POSIXACL, ACLFlags: true},
		{Model: aclmap.POSIXACL, POSIXBacked: true},
		{Model: aclmap.POSIXACL, NumericIDs: true},
		{Model: aclmap.POSIXACL, UnixSIDs: true},
		{Model: aclmap.NFS4ACL, UnixSIDs: true},
		{Model: aclmap.SecurityDescriptor, ACLFlags: true},
		{Model: aclmap.SecurityDescriptor, POSIXBacked: true},
		{Model: aclmap.SecurityDescriptor, NumericIDs: true},
	}
	for _, p := range bad {
		if _, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: p}); oneSentinel(t, err) != aclmap.ErrUnsupported || !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("%+v: %v", p, err)
		}
	}
	if _, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Policy: aclmap.Policy{Require: 9}}); oneSentinel(t, err) != aclmap.ErrUnsupported {
		t.Errorf("a level that does not exist: %v", err)
	}
}

// TestErrors produces every kind of failure and checks what it matches.
func TestErrors(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	posix, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: w.table})
	nfs, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table})
	win, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: w.table})
	lossless, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: w.table, Policy: aclmap.Policy{Require: aclmap.Lossless}})
	bare, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX})
	linuxServer, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.LinuxNFSServer, Resolver: w.table})

	// An NFSv4 ACL that fits its own limit and is too large as a Windows
	// ACL, whose size is a 16-bit number: an entry takes 32 bytes here and
	// 36 there. And a POSIX ACL with more entries than one may have.
	var huge nfs4acl.ACL
	for range 1900 {
		huge.ACEs = append(huge.ACEs, nfs4acl.ACE{Type: nfs4acl.Allow, Mask: nfs4acl.ReadData, Who: "eng@example.com", Flags: nfs4acl.IdentifierGroup})
	}
	hugeRaw, err := nfs4acl.Append(nil, &huge)
	if err != nil {
		t.Fatal(err)
	}
	var many posixacl.ACL
	many.Entries = append(many.Entries, posixacl.Entry{Tag: posixacl.UserObj, Perm: 7, ID: posixacl.UndefinedID})
	for i := range uint32(40000) {
		many.Entries = append(many.Entries, posixacl.Entry{Tag: posixacl.User, Perm: 4, ID: 100000 + i})
	}
	many.Entries = append(many.Entries,
		posixacl.Entry{Tag: posixacl.GroupObj, Perm: 4, ID: posixacl.UndefinedID},
		posixacl.Entry{Tag: posixacl.Mask, Perm: 4, ID: posixacl.UndefinedID},
		posixacl.Entry{Tag: posixacl.Other, Perm: 4, ID: posixacl.UndefinedID})

	down := errors.New("no route to host")
	failing, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: aclmapResolverFunc(
		func(context.Context, aclmap.Namespace, []aclmap.Principal, []aclmap.Mapping) error { return down })})

	cases := []struct {
		name string
		tr   *aclmap.Translator
		src  aclmap.Source
		want error
	}{
		{"garbage as a POSIX ACL", nfs, aclmap.Source{System: aclmap.POSIX, ACL: []byte("not an ACL")}, aclmap.ErrInvalid},
		{"garbage as an NFSv4 ACL", posix, aclmap.Source{System: aclmap.NFSv4, ACL: []byte{0xff, 0xff, 0xff, 0xff}}, aclmap.ErrInvalid},
		{"garbage as a security descriptor", posix, aclmap.Source{System: aclmap.SMB, ACL: []byte{1, 2, 3}}, aclmap.ErrInvalid},
		{"no security descriptor", posix, aclmap.Source{System: aclmap.SMB}, aclmap.ErrInvalid},
		{"a POSIX ACL that breaks its own rules", nfs, aclmap.Source{System: aclmap.POSIX, ACL: mustRawPOSIX(t,
			posixacl.Entry{Tag: posixacl.UserObj, Perm: 6, ID: posixacl.UndefinedID},
			posixacl.Entry{Tag: posixacl.User, Perm: 4, ID: 1001},
			posixacl.Entry{Tag: posixacl.GroupObj, Perm: 4, ID: posixacl.UndefinedID},
			posixacl.Entry{Tag: posixacl.Other, Perm: 0, ID: posixacl.UndefinedID})}, aclmap.ErrInvalid},
		{"a default ACL on a file", nfs, aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), DefaultACL: mustPOSIX(t, sharedACL)}, aclmap.ErrInvalid},
		{"an unknown model", posix, aclmap.Source{System: aclmap.System{Model: 9}, ACL: []byte{1}}, aclmap.ErrUnsupported},
		{"a POSIX system with the options of NFSv4", posix, aclmap.Source{System: aclmap.System{Model: aclmap.POSIXACL, ACLFlags: true}, ACL: mustPOSIX(t, sharedACL)}, aclmap.ErrUnsupported},
		{"a POSIX system that is POSIX-backed", posix, aclmap.Source{System: aclmap.System{Model: aclmap.POSIXACL, POSIXBacked: true}, ACL: mustPOSIX(t, sharedACL)}, aclmap.ErrUnsupported},
		{"a source that names any system", posix, aclmap.Source{System: aclmap.AnySystem, ACL: mustPOSIX(t, sharedACL)}, aclmap.ErrUnsupported},
		{"a source that names no system, for a translator from any", posix, aclmap.Source{ACL: mustPOSIX(t, sharedACL)}, aclmap.ErrInvalid},
		{"a deny for somebody unknown", posix, aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "D::carol@example.com:r\nA::EVERYONE@:r")}, aclmap.ErrUnmappable},
		{"a deny for somebody, without a resolver", bare, aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "D::bob@example.com:r\nA::EVERYONE@:r")}, aclmap.ErrUnmappable},
		{"a deny of what POSIX always gives", posix, aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "D:g:eng@example.com:t\nA::EVERYONE@:rt")}, aclmap.ErrNotRepresentable},
		{"below the level asked for", lossless, aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA::EVERYONE@:rtcy")}, aclmap.ErrNotRepresentable},
		{"too large for a Windows ACL", win, aclmap.Source{System: aclmap.NFSv4, ACL: hugeRaw, UID: ownerUID, GID: ownerGID}, aclmap.ErrTooLarge},
		{"too many entries for anything", nfs, aclmap.Source{System: aclmap.POSIX, ACL: mustRawPOSIX(t, many.Entries...)}, aclmap.ErrInvalid},
		{"a resolver that is down", failing, aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL)}, aclmap.ErrUnavailable},

		// A mode is what fstat returns. Go's os.FileMode keeps the kind of
		// object and the three special bits elsewhere: read as a st_mode,
		// a sticky directory would lose the bit that limits who may remove
		// what, without a word.
		{"an os.FileMode of a directory as the mode", nfs, aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: uint32(fs.ModeDir | 0o755)}, aclmap.ErrInvalid},
		{"an os.FileMode of a sticky directory as the mode", nfs, aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: uint32(fs.ModeDir | fs.ModeSticky | 0o777)}, aclmap.ErrInvalid},
		{"an os.FileMode with set-user-id as the mode", posix, aclmap.Source{System: aclmap.POSIX, Mode: uint32(fs.ModeSetuid | 0o755)}, aclmap.ErrInvalid},
		{"an os.FileMode with set-group-id as the mode", posix, aclmap.Source{System: aclmap.NFSv4, Mode: uint32(fs.ModeSetgid | 0o755)}, aclmap.ErrInvalid},
		{"an os.FileMode with a descriptor", posix, aclmap.Source{System: aclmap.SMB, ACL: sdSource(t, sdOf(w), true).ACL, IsDir: true, Mode: uint32(fs.ModeDir | 0o755)}, aclmap.ErrInvalid},
		{"a mode of a directory, for a file", nfs, aclmap.Source{System: aclmap.POSIX, Mode: 0o040755}, aclmap.ErrInvalid},
		{"a mode of a file, for a directory", nfs, aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o100644}, aclmap.ErrInvalid},
		{"a mode of a symbolic link, for a directory", win, aclmap.Source{System: aclmap.NFSv4, IsDir: true, Mode: 0o120777, UID: ownerUID, GID: ownerGID}, aclmap.ErrInvalid},
		// A link has no permissions of its own, and what lstat shows for
		// it is 0777. (It was translated as the mode of a file.)
		{"a mode of a symbolic link, to POSIX", posix, aclmap.Source{System: aclmap.POSIX, Mode: 0o120777, UID: ownerUID, GID: ownerGID}, aclmap.ErrInvalid},
		{"a mode of a symbolic link, to NFSv4", nfs, aclmap.Source{System: aclmap.POSIX, Mode: 0o120777, UID: ownerUID, GID: ownerGID}, aclmap.ErrInvalid},
		{"a mode of a symbolic link, to Windows", win, aclmap.Source{System: aclmap.NFSv4, Mode: 0o120777, UID: ownerUID, GID: ownerGID}, aclmap.ErrInvalid},
		{"a mode of a symbolic link beside a descriptor", posix, aclmap.Source{System: aclmap.SMB, ACL: sdSource(t, sdOf(w), false).ACL, Mode: 0o120777}, aclmap.ErrInvalid},

		// 4294967295 is what chown takes for "leave it as it is".
		{"nobody as the owner", nfs, aclmap.Source{System: aclmap.POSIX, Mode: 0o644, UID: 0xffffffff, GID: ownerGID}, aclmap.ErrInvalid},
		{"nobody as the owning group", win, aclmap.Source{System: aclmap.NFSv4, Mode: 0o644, UID: ownerUID, GID: 0xffffffff}, aclmap.ErrInvalid},

		// Entries for heirs on something that has none: most likely a
		// directory whose source does not say so.
		{"an NFSv4 ACL of a file with an entry for heirs, to POSIX", posix, aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "A:fd:OWNER@:rwaxtTcCy\nA::EVERYONE@:rtcy"), UID: ownerUID, GID: ownerGID}, aclmap.ErrInvalid},
		{"an NFSv4 ACL of a file with an entry for heirs only, to Windows", win, aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA:fi:EVERYONE@:rtcy"), UID: ownerUID, GID: ownerGID}, aclmap.ErrInvalid},
		{"an NFSv4 ACL of a file with an entry for one level, to the Linux NFS server", linuxServer, aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA:dn:EVERYONE@:rtcy"), UID: ownerUID, GID: ownerGID}, aclmap.ErrInvalid},
		{"a descriptor of a file with entries for heirs, to POSIX", posix, aclmap.Source{System: aclmap.SMB, ACL: mustSDDL(t, "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;WD)")}, aclmap.ErrInvalid},
		{"a descriptor of a file with an entry for the creator, to NFSv4", nfs, aclmap.Source{System: aclmap.SMB, ACL: mustSDDL(t, "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;OICIIO;GA;;;CO)")}, aclmap.ErrInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := c.tr.Translate(ctx, c.src)
			if err == nil {
				got, _ := resultText(&res)
				t.Fatalf("no error; level %v:\n%s", res.Level, got)
			}
			if got := oneSentinel(t, err); got != c.want {
				t.Errorf("%v\nmatches %v, want %v", err, got, c.want)
			}
			if res.ACL != nil || res.Report != nil || res.Level != 0 {
				t.Errorf("a failed translation returned %+v", res)
			}
		})
	}
	if _, err := failing.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL)}); !errors.Is(err, down) {
		t.Errorf("the resolver's own error is lost: %v", err)
	}
}

// TestModesOfOtherObjects: rule E8. A device, a pipe and a socket have
// permissions as a file has, and a POSIX file system keeps ACLs for them:
// their st_mode is translated as that of a file.
func TestModesOfOtherObjects(t *testing.T) {
	w := newWorld(t)
	for name, typ := range map[string]uint32{"a character device": 0o020000, "a block device": 0o060000, "a pipe": 0o010000, "a socket": 0o140000} {
		for _, to := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.SMB} {
			tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: to, Resolver: w.table})
			if err != nil {
				t.Fatal(err)
			}
			got, err := tr.Translate(context.Background(), aclmap.Source{Mode: typ | 0o640, UID: ownerUID, GID: ownerGID})
			if err != nil {
				t.Errorf("%s, to %v: %v", name, to, err)
				continue
			}
			want, err := tr.Translate(context.Background(), aclmap.Source{Mode: 0o640, UID: ownerUID, GID: ownerGID})
			if err != nil {
				t.Fatal(err)
			}
			if d := differ(got, nil, want, nil); d != "" {
				t.Errorf("%s, to %v: not what the same mode of a file gives: %s", name, to, d)
			}
		}
	}
}

// mustRawPOSIX encodes entries as they are, valid or not.
// mustSDDL returns the descriptor an SDDL string stands for, as bytes.
func mustSDDL(t testing.TB, text string) []byte {
	t.Helper()
	sd, err := ntsd.ParseSDDL(text)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ntsd.Append(nil, &sd)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustRawPOSIX(t testing.TB, entries ...posixacl.Entry) []byte {
	t.Helper()
	raw := []byte{2, 0, 0, 0}
	for _, e := range entries {
		raw = append(raw, byte(e.Tag), byte(e.Tag>>8), byte(e.Perm), 0, byte(e.ID), byte(e.ID>>8), byte(e.ID>>16), byte(e.ID>>24))
	}
	return raw
}

// TestResolverContract covers rules I1 and I2: what the resolver is asked,
// how often, and what happens to an answer that cannot be right.
func TestResolverContract(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	src := aclmap.Source{
		System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID,
		ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA::bob@example.com:rtcy\nA:g:eng@example.com:rtcy\nA::bob@example.com:x\nA:g:qa@example.com:rtcy\nA::EVERYONE@:tcy"),
	}

	t.Run("one call with every principal, each once", func(t *testing.T) {
		for _, p := range []aclmap.System{aclmap.POSIX, aclmap.SMB} {
			var calls [][]aclmap.Principal
			var spaces []aclmap.Namespace
			res := aclmapResolverFunc(func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
				calls = append(calls, append([]aclmap.Principal(nil), in...))
				spaces = append(spaces, to)
				if len(in) != len(out) {
					t.Errorf("%d questions, room for %d answers", len(in), len(out))
				}
				return w.table.Resolve(ctx, to, in, out)
			})
			tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: p, Resolver: res, CacheSize: -1})
			if _, err := tr.Translate(ctx, src); err != nil {
				t.Fatal(err)
			}
			// One call with everything. On the way to Windows two more:
			// whether the SID of a user is a group's as well, asked for
			// an id and for a name (I10). The users are bob, whom the
			// ACL names, and the owner, and each SID is asked about
			// once in a call. The table says which SIDs are groups, so
			// nothing is asked about those.
			want := 1
			if p.Model == aclmap.SecurityDescriptor {
				want = 3
				users := map[string]bool{"S-1-5-21-1-2-3-1001": true, "S-1-5-21-1-2-3-1000": true}
				for i, back := range calls[1:] {
					asked := map[string]int{}
					for _, q := range back {
						if q.NS != aclmap.NSSID || q.Kind != aclmap.KindGroup || !users[q.Name] {
							t.Errorf("%s: call %d, to %v, asks about %v: want the SID of a user, asked about as a group", p.String(), i+2, spaces[i+1], q)
						}
						asked[q.Name]++
					}
					for sid := range users {
						if asked[sid] != 1 {
							t.Errorf("%s: call %d, to %v, asks about %s %d times, want once: %v", p.String(), i+2, spaces[i+1], sid, asked[sid], back)
						}
					}
				}
				if len(calls) == 3 && (spaces[1] != aclmap.NSUnix || spaces[2] != aclmap.NSNFS4) {
					t.Errorf("%s: the calls the other way round go to %v and %v, want an id and then a name", p.String(), spaces[1], spaces[2])
				}
			}
			if len(calls) != want {
				t.Fatalf("%s: %d calls, want %d: %v", p.String(), len(calls), want, calls)
			}
			seen := map[aclmap.Principal]int{}
			for _, q := range calls[0] {
				seen[q]++
				if q.NS == aclmap.NSSpecial {
					t.Errorf("%s: asked about %v", p.String(), q)
				}
			}
			for q, n := range seen {
				if n != 1 {
					t.Errorf("%s: %v asked %d times", p.String(), q, n)
				}
			}
			for _, name := range []string{"bob@example.com", "eng@example.com", "qa@example.com"} {
				kind := aclmap.KindGroup
				if name == "bob@example.com" {
					kind = aclmap.KindUser
				}
				if seen[aclmap.Principal{NS: aclmap.NSNFS4, Kind: kind, Name: name}] != 1 {
					t.Errorf("%s: not asked about %s: %v", p.String(), name, calls[0])
				}
			}
			// A Windows destination also needs the owner and the group.
			if p.Model == aclmap.SecurityDescriptor && (seen[aclmap.UID(ownerUID)] != 1 || seen[aclmap.GID(ownerGID)] != 1) {
				t.Errorf("%s: not asked for the owner and the group: %v", p.String(), calls[0])
			}
		}
	})

	t.Run("an answer that cannot be right is no answer", func(t *testing.T) {
		wrong := map[string]aclmap.Mapping{
			"another namespace":  {To: aclmap.NFS4User("bob@example.com"), OK: true},
			"no kind":            {To: aclmap.Principal{NS: aclmap.NSUnix, ID: 1001}, OK: true},
			"a group for a user": {To: aclmap.GID(1001), OK: true},
			"not OK":             {To: aclmap.UID(1001)},
		}
		for name, answer := range wrong {
			res := aclmapResolverFunc(func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
				if err := w.table.Resolve(ctx, to, in, out); err != nil {
					return err
				}
				for i, q := range in {
					if q.Name == "bob@example.com" {
						out[i] = answer
					}
				}
				return nil
			})
			tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: res})
			got, err := tr.Translate(ctx, src)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			text, _ := resultText(&got)
			if strings.Contains(text, "user:1001") || !got.Report.Has(aclmap.PrincipalUnmapped) {
				t.Errorf("%s: the answer was used:\n%s\n%v", name, text, got.Report)
			}
		}
	})

	t.Run("without a resolver", func(t *testing.T) {
		// Roles need nobody's help.
		for _, p := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41} {
			tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: p})
			got, err := tr.Translate(ctx, aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy"), UID: 1, GID: 2})
			if err != nil || got.Level < aclmap.Equivalent || got.Mode != 0o640 {
				t.Errorf("%s: %v, level %v, mode %04o", p.String(), err, got.Level, got.Mode)
			}
		}
		// Somebody with a name is left out and reported.
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX})
		got, err := tr.Translate(ctx, src)
		if err != nil || got.Level != aclmap.Conservative || !got.Report.Has(aclmap.PrincipalUnmapped) {
			t.Errorf("%v, level %v, %v", err, got.Level, got.Report)
		}
		// A Windows destination cannot do without an owner.
		win, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB})
		if _, err := win.Translate(ctx, aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 1000, GID: 100}); oneSentinel(t, err) != aclmap.ErrUnmappable {
			t.Errorf("to Windows without an owner: %v", err)
		}
	})

	t.Run("numeric ids and S-1-22 SIDs", func(t *testing.T) {
		posix := aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, "user::rw-\nuser:4242:r--\ngroup::r--\ngroup:4343:r--\nmask::r--\nother::---"), UID: 1000, GID: 100}

		asked := 0
		count := aclmapResolverFunc(func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
			asked += len(in)
			return nil
		})
		numeric, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.System{Model: aclmap.NFS4ACL, NumericIDs: true}, Resolver: count})
		got, err := numeric.Translate(ctx, posix)
		if err != nil {
			t.Fatal(err)
		}
		text, _ := resultText(&got)
		if !strings.Contains(text, "A::4242:rtcy") || !strings.Contains(text, "A:g:4343:rtcy") || asked != 0 || got.Level != aclmap.Equivalent {
			t.Errorf("level %v, %d questions:\n%s", got.Level, asked, text)
		}
		// And back: a principal made of digits is that id.
		back, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX})
		again, err := back.Translate(ctx, aclmap.Source{System: aclmap.NFSv4, ACL: got.ACL, UID: 1000, GID: 100})
		if err != nil {
			t.Fatal(err)
		}
		if text, _ = resultText(&again); !strings.Contains(text, "user:4242:r--") || !strings.Contains(text, "group:4343:r--") {
			t.Errorf("read back:\n%s", text)
		}

		unix, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.System{Model: aclmap.SecurityDescriptor, UnixSIDs: true}})
		got, err = unix.Translate(ctx, posix)
		if err != nil {
			t.Fatal(err)
		}
		text, _ = resultText(&got)
		for _, sid := range []string{"O:S-1-22-1-1000", "G:S-1-22-2-100", "S-1-22-1-4242", "S-1-22-2-4343"} {
			if !strings.Contains(text, sid) {
				t.Errorf("no %s in %s", sid, text)
			}
		}
		// And back, without a resolver.
		again, err = back.Translate(ctx, aclmap.Source{System: aclmap.SMB, ACL: got.ACL})
		if err != nil {
			t.Fatal(err)
		}
		if text, _ = resultText(&again); !strings.Contains(text, "user:4242:r--") || !again.HasOwner || again.UID != 1000 || !again.HasGroup || again.GID != 100 {
			t.Errorf("read back: owner %d, group %d\n%s", again.UID, again.GID, text)
		}
	})
}

func TestPolicy(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	translate := func(p aclmap.System, pol aclmap.Policy, src aclmap.Source) (aclmap.Result, error) {
		t.Helper()
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: p, Resolver: w.table, Policy: pol})
		if err != nil {
			t.Fatal(err)
		}
		return tr.Translate(ctx, src)
	}
	lossy := aclmap.Source{System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID,
		ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nD:g:qa@example.com:wa\nA:g:eng@example.com:rwatcy\nA::EVERYONE@:rtcy")}

	t.Run("Require", func(t *testing.T) {
		for level, ok := range map[aclmap.Level]bool{aclmap.Widened: true, aclmap.Conservative: true, aclmap.Equivalent: false, aclmap.Lossless: false} {
			res, err := translate(aclmap.POSIX, aclmap.Policy{Require: level}, lossy)
			if ok && (err != nil || res.Level != aclmap.Conservative) {
				t.Errorf("require %v: %v, level %v", level, err, res.Level)
			}
			if !ok && oneSentinel(t, err) != aclmap.ErrNotRepresentable {
				t.Errorf("require %v: %v", level, err)
			}
		}
		// What is lossless passes every requirement.
		same := aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), UID: ownerUID, GID: ownerGID}
		if res, err := translate(aclmap.POSIX, aclmap.Policy{Require: aclmap.Lossless}, same); err != nil || res.Level != aclmap.Lossless {
			t.Errorf("%v, level %v", err, res.Level)
		}
	})

	t.Run("SpecialBits", func(t *testing.T) {
		for _, p := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.LinuxNFSServer} {
			for _, src := range []aclmap.Source{
				{System: aclmap.POSIX, Mode: 0o6751, UID: ownerUID, GID: ownerGID},
				{System: aclmap.POSIX, Mode: 0o3770, UID: ownerUID, GID: ownerGID, IsDir: true, ACL: mustPOSIX(t, "user::rwx\ngroup::r-x\ngroup:2001:rwx\nmask::rwx\nother::---")},
				{System: aclmap.POSIX, Mode: 0o7770, UID: ownerUID, GID: ownerGID, IsDir: true},
				{System: aclmap.POSIX, Mode: 0o1644, UID: ownerUID, GID: ownerGID},
			} {
				without, err := translate(p, aclmap.Policy{}, src)
				if err != nil {
					t.Fatal(err)
				}
				with, err := translate(p, aclmap.Policy{SpecialBits: true}, src)
				if err != nil {
					t.Fatal(err)
				}
				// Two bits of a directory are part of what its ACL means
				// and go along in any case: the sticky bit, which limits
				// who may remove what (S2), and the set-group-id bit,
				// which gives what is created there the group of the
				// directory (G1). The others need the policy, and a
				// result without them says so.
				var always uint32
				if src.IsDir {
					always = src.Mode & 0o3000
				}
				if without.Mode&0o7000 != always || with.Mode != without.Mode|src.Mode&0o7000 || !bytes.Equal(with.ACL, without.ACL) {
					t.Errorf("%s: mode %04o without, %04o with, source %04o", p.String(), without.Mode, with.Mode, src.Mode)
				}
				left := src.Mode&0o7000&^always != 0
				if without.Report.Has(aclmap.SpecialBitsNotCarried) != left || with.Report.Has(aclmap.SpecialBitsNotCarried) {
					t.Errorf("%s, source %04o: the report without the policy: %v; with it: %v", p.String(), src.Mode, without.Report, with.Report)
				}
				if left && without.Level > aclmap.Equivalent {
					t.Errorf("%s, source %04o: %v, and bits of the mode were left behind", p.String(), src.Mode, without.Level)
				}
			}
		}
		// A security descriptor has no mode to go with it, whatever the
		// policy says, and the report says what stays behind.
		res, err := translate(aclmap.SMB, aclmap.Policy{SpecialBits: true}, aclmap.Source{System: aclmap.POSIX, Mode: 0o6751, UID: ownerUID, GID: ownerGID})
		if err != nil || res.Mode != 0 || !res.Report.Has(aclmap.SpecialBitsNotCarried) {
			t.Errorf("to Windows: %v, mode %04o, %v", err, res.Mode, res.Report)
		}
	})

	t.Run("Compatible", func(t *testing.T) {
		// Two groups whose rights do not nest.
		src := aclmap.Source{System: aclmap.POSIX, UID: ownerUID, GID: ownerGID,
			ACL: mustPOSIX(t, "user::rw-\ngroup::---\ngroup:2001:r--\ngroup:2002:-w-\nmask::rw-\nother::---")}
		careful, err := translate(aclmap.NFSv4, aclmap.Policy{}, src)
		if err != nil || careful.Level != aclmap.Conservative || !careful.Report.Has(aclmap.GroupsNotAdditive) {
			t.Fatalf("%v, level %v, %v", err, careful.Level, careful.Report)
		}
		compatible, err := translate(aclmap.NFSv4, aclmap.Policy{Compatible: true}, src)
		if err != nil || compatible.Level != aclmap.Widened || !compatible.Report.Has(aclmap.GroupsNotAdditive) {
			t.Fatalf("%v, level %v, %v", err, compatible.Level, compatible.Report)
		}
		if bytes.Equal(careful.ACL, compatible.ACL) {
			t.Error("the policy changed nothing")
		}
		if _, err := translate(aclmap.NFSv4, aclmap.Policy{Compatible: true, Require: aclmap.Conservative}, src); oneSentinel(t, err) != aclmap.ErrNotRepresentable {
			t.Errorf("widened, and conservative required: %v", err)
		}
	})

	t.Run("WidenImplicit", func(t *testing.T) {
		src := aclmap.Source{System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID,
			ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nD:g:eng@example.com:t\nA::EVERYONE@:rtcy")}
		if _, err := translate(aclmap.POSIX, aclmap.Policy{}, src); oneSentinel(t, err) != aclmap.ErrNotRepresentable {
			t.Errorf("%v", err)
		}
		res, err := translate(aclmap.POSIX, aclmap.Policy{Widen: aclmap.WidenImplicit}, src)
		if err != nil || res.Level != aclmap.Widened || !res.Report.Has(aclmap.ImplicitRight) {
			t.Errorf("%v, level %v, %v", err, res.Level, res.Report)
		}
	})

	t.Run("WidenChildren", func(t *testing.T) {
		// The only inheritable entry is for somebody the resolver does
		// not know.
		src := aclmap.Source{System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID, IsDir: true,
			ACL: mustNFS4(t, "A::OWNER@:rwaDxtTcCy\nA:fd:carol@example.com:rxtcy\nA::EVERYONE@:tcy")}
		if _, err := translate(aclmap.SMB, aclmap.Policy{}, src); oneSentinel(t, err) != aclmap.ErrUnmappable {
			t.Errorf("%v", err)
		}
		res, err := translate(aclmap.SMB, aclmap.Policy{Widen: aclmap.WidenChildren}, src)
		if err != nil || res.Level != aclmap.Widened || !res.Report.Has(aclmap.InheritanceNarrowed) {
			t.Errorf("%v, level %v, %v", err, res.Level, res.Report)
		}
		// A POSIX destination needs no such leave: it gets a default ACL
		// that grants nothing.
		res, err = translate(aclmap.POSIX, aclmap.Policy{}, src)
		if err != nil || len(res.DefaultACL) == 0 || res.Level == aclmap.Widened {
			t.Errorf("%v, level %v, default ACL of %d bytes", err, res.Level, len(res.DefaultACL))
		}
	})
}

// TestWindowsOwner covers rule A10: where the owner and the group of a
// security descriptor go.
func TestWindowsOwner(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	raw := func(sddl string) []byte {
		t.Helper()
		sd, err := ntsd.ParseSDDL(sddl)
		if err != nil {
			t.Fatal(err)
		}
		b, err := ntsd.Append(nil, &sd)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const dacl = "D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-513)"
	posix, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: w.table})
	nfs, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table})

	res, err := posix.Translate(ctx, aclmap.Source{System: aclmap.SMB, ACL: raw("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513" + dacl)})
	if err != nil || !res.HasOwner || res.UID != 1000 || !res.HasGroup || res.GID != 100 || res.Mode != 0o750 {
		t.Errorf("%v: %+v", err, res)
	}
	res, err = nfs.Translate(ctx, aclmap.Source{System: aclmap.SMB, ACL: raw("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513" + dacl)})
	if err != nil || !res.HasOwner || res.UID != 1000 || !res.HasGroup || res.GID != 100 {
		t.Errorf("%v: %+v", err, res)
	}

	// An owner nobody knows. A POSIX ACL is read relative to the owner, so
	// there is nothing to say without one.
	unknown := raw("O:S-1-5-21-9-9-9-500G:S-1-5-21-1-2-3-513" + dacl)
	if _, err = posix.Translate(ctx, aclmap.Source{System: aclmap.SMB, ACL: unknown}); oneSentinel(t, err) != aclmap.ErrUnmappable {
		t.Errorf("to POSIX: %v", err)
	}
	// An NFSv4 ACL names its principals itself and can be written; the
	// result says that it has no owner to go with it.
	res, err = nfs.Translate(ctx, aclmap.Source{System: aclmap.SMB, ACL: unknown})
	if err != nil || res.HasOwner || !res.HasGroup || !res.Report.Has(aclmap.PrincipalUnmapped) {
		t.Errorf("to NFSv4: %v: %+v\n%v", err, res, res.Report)
	}

	// No owner at all, and no DACL at all.
	if _, err = posix.Translate(ctx, aclmap.Source{System: aclmap.SMB, ACL: raw("G:S-1-5-21-1-2-3-513" + dacl)}); oneSentinel(t, err) != aclmap.ErrInvalid {
		t.Errorf("no owner: %v", err)
	}
	if _, err = posix.Translate(ctx, aclmap.Source{System: aclmap.SMB, ACL: raw("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513")}); oneSentinel(t, err) != aclmap.ErrInvalid {
		t.Errorf("no DACL: %v", err)
	}
}

func TestTally(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: w.table})
	var tally aclmap.Tally
	if c := tally.Counts(); c.Objects != 0 || c.DistinctACLs != 0 {
		t.Errorf("an empty tally: %+v", c)
	}
	sources := []aclmap.Source{
		{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), UID: ownerUID, GID: ownerGID},
		{System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nD:g:qa@example.com:wa\nA:g:eng@example.com:rwatcy\nA::EVERYONE@:rtcy")},
		{System: aclmap.NFSv4, UID: ownerUID, GID: ownerGID, ACL: mustNFS4(t, "D:g:eng@example.com:t\nA::EVERYONE@:rt")},
		{System: aclmap.POSIX, ACL: []byte{1}},
	}
	for range 5 {
		for _, src := range sources {
			tally.Add(tr.Translate(ctx, src))
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	tally.Add(aclmap.Result{}, cancelled.Err())
	tally.Add(aclmap.Result{}, errors.New("disk on fire"))

	c := tally.Counts()
	if c.Objects != 22 || c.DistinctACLs != 2 {
		t.Errorf("%d objects, %d distinct ACLs", c.Objects, c.DistinctACLs)
	}
	if c.Levels[aclmap.Lossless] != 5 || c.Levels[aclmap.Conservative] != 5 || len(c.Levels) != 2 {
		t.Errorf("levels %v", c.Levels)
	}
	if c.Reasons[aclmap.BitsNarrowed] != 5 {
		t.Errorf("reasons %v", c.Reasons)
	}
	want := map[string]int{"not-representable": 5, "invalid": 5, "canceled": 1, "other": 1}
	if fmt.Sprint(c.Failures) != fmt.Sprint(want) {
		t.Errorf("failures %v, want %v", c.Failures, want)
	}
	// The snapshot is the caller's own.
	c.Levels[aclmap.Lossless] = 99
	if tally.Counts().Levels[aclmap.Lossless] != 5 {
		t.Error("Counts hands out the tally's own map")
	}
}

// TestLeafPackages checks rule B2: the codecs and the reference checks stand
// on their own. They import the standard library and each other's codecs,
// and never the translator.
func TestLeafPackages(t *testing.T) {
	const module = "github.com/bete7512/aclmap"
	allowed := map[string][]string{
		"posixacl":   nil,
		"nfs4acl":    nil,
		"ntsd":       nil,
		"aclmaptest": {module + "/posixacl", module + "/nfs4acl", module + "/ntsd"},
	}
	for dir, may := range allowed {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v, %d files", dir, err, len(files))
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range f.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				std := !strings.Contains(strings.SplitN(path, "/", 2)[0], ".")
				ok := std
				for _, m := range may {
					ok = ok || path == m
				}
				if !ok {
					t.Errorf("%s imports %s", file, path)
				}
			}
		}
	}
	// And the module needs nothing but itself and, for the one package
	// that asks a host's identity service, sidmap (B2).
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	var needs []string
	for line := range strings.Lines(string(mod)) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "require" {
			needs = append(needs, f[1])
		}
		if len(f) >= 1 && (f[0] == "replace" || f[0] == "require" && f[1] == "(") {
			t.Errorf("go.mod: %q: one require line and nothing else is expected", strings.TrimSpace(line))
		}
	}
	if !slices.Equal(needs, []string{"github.com/bete7512/sidmap"}) {
		t.Errorf("go.mod requires %v, want sidmap and nothing else:\n%s", needs, mod)
	}
}

// FuzzTranslate covers rules C2 and T6: whatever the bytes, no panic, and either a
// result that is what it says or an error of a known kind.
func FuzzTranslate(f *testing.F) {
	w := newWorld(f)
	dests := []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer, aclmap.SMB}
	var trs []*aclmap.Translator
	for _, p := range dests {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: p, Resolver: w.table, CacheSize: -1, Policy: aclmap.Policy{Widen: aclmap.WidenImplicit | aclmap.WidenChildren}})
		if err != nil {
			f.Fatal(err)
		}
		trs = append(trs, tr)
	}
	f.Add(mustPOSIX(f, sharedACL), mustPOSIX(f, sharedACL), uint8(0), uint16(0o640))
	f.Add(mustNFS4(f, "A::OWNER@:rwatTcCy\nD:g:qa@example.com:wa\nA:fdg:eng@example.com:rwatcy\nA::EVERYONE@:rtcy"), []byte(nil), uint8(1+4), uint16(0o750))
	f.Add(mustNFS4(f, "A::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy"), []byte(nil), uint8(1+8+16), uint16(0o640))
	sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:PAI(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(D;;0x2;;;S-1-5-21-1-2-3-2002)(A;;0x1301bf;;;WD)")
	if err != nil {
		f.Fatal(err)
	}
	sdRaw, err := ntsd.Append(nil, &sd)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sdRaw, []byte(nil), uint8(2), uint16(0))
	f.Add([]byte{2, 0, 0, 0}, []byte{}, uint8(0), uint16(0))

	f.Fuzz(func(t *testing.T, raw, def []byte, shape uint8, mode uint16) {
		src := aclmap.Source{
			System:     aclmap.System{Model: aclmap.Model(shape%3 + 1)},
			IsDir:      shape&4 != 0,
			ACL:        raw,
			DefaultACL: def,
			Mode:       uint32(mode),
			UID:        ownerUID,
			GID:        ownerGID,
		}
		// The two forms of an NFSv4 ACL, and the server that keeps POSIX
		// ACLs. Other models have neither, which TestNew covers.
		if src.System.Model == aclmap.NFS4ACL {
			src.System.POSIXBacked, src.System.ACLFlags = shape&8 != 0, shape&16 != 0
		}
		for _, tr := range trs {
			res, err := tr.Translate(context.Background(), src)
			if err != nil {
				oneSentinel(t, err)
				continue
			}
			p := tr.To()
			if res.System != p || res.IsDir != src.IsDir || res.Report == nil || res.Level != res.Report.Level {
				t.Fatalf("to %s: %+v", p.String(), res)
			}
			// The result is a value of its model. (Its text form is not
			// asked for: a security descriptor that passes through to a
			// Windows destination may hold an entry type SDDL has no
			// word for.)
			switch res.System.Model {
			case aclmap.NFS4ACL:
				var a nfs4acl.ACL
				decode := nfs4acl.Decode
				if res.System.ACLFlags {
					decode = nfs4acl.DecodeFlagged
				}
				if err := decode(&a, res.ACL); err != nil {
					t.Fatalf("to %s: the result does not decode: %v", p.String(), err)
				}
			case aclmap.SecurityDescriptor:
				var sd ntsd.SD
				if err := ntsd.Decode(&sd, res.ACL); err != nil {
					t.Fatalf("to %s: the result does not decode: %v", p.String(), err)
				}
			}
			if res.System.Model == aclmap.POSIXACL {
				var a posixacl.ACL
				if len(res.ACL) > 0 {
					if err := posixacl.Decode(&a, res.ACL); err != nil {
						t.Fatal(err)
					}
					if err := a.Valid(); err != nil {
						t.Fatalf("an invalid POSIX ACL: %v\n%s", err, a.String())
					}
					if a.Mode() != res.Mode&0o777 {
						t.Fatalf("mode %04o beside an ACL that makes %04o", res.Mode, a.Mode())
					}
				}
				if len(res.DefaultACL) > 0 {
					var d posixacl.ACL
					if err := posixacl.Decode(&d, res.DefaultACL); err != nil || d.Valid() != nil || !src.IsDir {
						t.Fatalf("default ACL: %v, %v, directory %v", err, d.Valid(), src.IsDir)
					}
				}
			}
			// The same question gets the same answer.
			again, err := tr.Translate(context.Background(), src)
			if err != nil || !bytes.Equal(again.ACL, res.ACL) || again.Level != res.Level {
				t.Fatalf("to %s: a second translation differs: %v", p.String(), err)
			}
		}
	})
}

// Windows has entry types that no other model has. An allowing one that is
// left out takes something away, and the report says so. A denying one, or
// one of a type nobody knows, may refuse something and cannot be left out.
// The types that belong in a SACL decide nothing in a DACL.
func TestWindowsEntryTypes(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	owner, group := w.sids[aclmap.UID(ownerUID)], w.sids[aclmap.GID(ownerGID)]

	source := func(typ uint8) aclmap.Source {
		odd := ntsd.ACE{Type: typ, Mask: ntsd.ReadData}
		if ntsd.HasSID(typ) {
			odd.SID = ntsd.Everyone
		} else {
			// Whatever follows the mask, undecoded: here the flags word
			// of an object entry and the SID of Everyone.
			odd.Data = []byte{0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}
		}
		sd := ntsd.SD{Control: ntsd.DACLPresent, Owner: owner, Group: group}
		sd.DACL.ACEs = []ntsd.ACE{
			odd,
			{Type: ntsd.AccessAllowed, Mask: 0x1f01ff, SID: owner},
			{Type: ntsd.AccessAllowed, Mask: 0x1200a9, SID: ntsd.Everyone},
		}
		return sdSource(t, &sd, false)
	}
	lineFor := func(r *aclmap.Report) (aclmap.Loss, bool) {
		for _, l := range r.Losses {
			if l.Reason == aclmap.TypeNotRepresentable {
				return l, true
			}
		}
		return aclmap.Loss{}, false
	}

	const allowing, denying, auditing = "allowing", "denying", "auditing"
	types := map[uint8]string{
		ntsd.AccessAllowedCompound: allowing, ntsd.AccessAllowedObject: allowing,
		ntsd.AccessAllowedCallback: allowing, ntsd.AccessAllowedCallbackObject: allowing,
		ntsd.AccessDeniedObject: denying, ntsd.AccessDeniedCallback: denying, ntsd.AccessDeniedCallbackObject: denying,
		0x14: denying, 0xff: denying, // types nobody knows
		ntsd.SystemAudit: auditing, ntsd.SystemAlarm: auditing, ntsd.SystemAuditObject: auditing, ntsd.SystemAlarmObject: auditing,
		ntsd.SystemAuditCallback: auditing, ntsd.SystemAlarmCallback: auditing,
		ntsd.SystemAuditCallbackObject: auditing, ntsd.SystemAlarmCallbackObject: auditing,
		ntsd.SystemMandatoryLabel: auditing, ntsd.SystemResourceAttribute: auditing, ntsd.SystemScopedPolicyID: auditing,
	}
	for _, dest := range []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41} {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: dest, Resolver: w.table})
		if err != nil {
			t.Fatal(err)
		}
		for typ, kind := range types {
			res, err := tr.Translate(ctx, source(typ))
			switch kind {
			case denying:
				if oneSentinel(t, err) != aclmap.ErrNotRepresentable {
					t.Errorf("%s, type %#x: %v", dest.String(), typ, err)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s, type %#x: %v", dest.String(), typ, err)
				continue
			}
			line, ok := lineFor(res.Report)
			switch {
			case !ok:
				t.Errorf("%s, type %#x: nothing in the report:\n%v", dest.String(), typ, res.Report)
			case kind == allowing && (line.Effect != aclmap.Stricter || line.Entry != 1 || res.Level != aclmap.Conservative):
				t.Errorf("%s, type %#x: level %v, %v", dest.String(), typ, res.Level, line)
			case kind == auditing && (line.Effect != aclmap.Lost || line.Entry != 1 || res.Level != aclmap.Equivalent):
				t.Errorf("%s, type %#x: level %v, %v", dest.String(), typ, res.Level, line)
			}
		}
	}

	// Between two Windows systems nothing is interpreted, and every entry
	// arrives as it was.
	same, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: w.table})
	if err != nil {
		t.Fatal(err)
	}
	for typ := range types {
		src := source(typ)
		res, err := same.Translate(ctx, src)
		if err != nil || res.Level != aclmap.Lossless || !bytes.Equal(res.ACL, src.ACL) {
			t.Errorf("Windows to Windows, type %#x: %v, level %v", typ, err, res.Level)
		}
	}
}

// TestResultNamesTheOwner: a result for a destination with numeric owners
// names the owner and the group the object has to have there, since the ACL
// says "the owner" and means that one. Between POSIX and NFSv4 they are
// those of the source, for every file, though files of many owners share one
// cached answer. A result for an SMB destination names none: the descriptor
// carries its own.
func TestResultNamesTheOwner(t *testing.T) {
	table, err := idmap.ParseTable(strings.NewReader("u1000 alice@example.com S-1-5-21-1-2-3-1000\nu1001 bob@example.com S-1-5-21-1-2-3-1001\ng100 staff@example.com S-1-5-21-1-2-3-513\ng200 ops@example.com S-1-5-21-1-2-3-514"))
	if err != nil {
		t.Fatal(err)
	}
	nfs := mustNFS4(t, "A::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy")
	sources := map[string]aclmap.Source{
		"posix":            {System: aclmap.POSIX, Mode: 0o640},
		"nfs4":             {System: aclmap.NFSv4, ACL: nfs, Mode: 0o640},
		"linux-nfs-server": {System: aclmap.LinuxNFSServer, ACL: nfs, Mode: 0o640},
	}
	for from, src := range sources {
		for _, to := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer, aclmap.SMB} {
			for _, cacheSize := range []int{0, -1} {
				tr, err := aclmap.New(aclmap.Config{From: src.System, To: to, Resolver: table, CacheSize: cacheSize})
				if err != nil {
					t.Fatal(err)
				}
				// Two files with one ACL and two owners: one entry in
				// the cache, and each its own answer.
				for _, owner := range [][2]uint32{{1000, 100}, {1001, 200}, {1000, 200}, {1000, 100}} {
					s := src
					s.UID, s.GID = owner[0], owner[1]
					res, err := tr.Translate(context.Background(), s)
					if err != nil {
						t.Fatalf("%s to %v: %v", from, to, err)
					}
					if to.Model == aclmap.SecurityDescriptor {
						// A descriptor carries its own. What the result
						// does not name is the id that chown leaves
						// alone, and never 0.
						if res.HasOwner || res.HasGroup || res.UID != 0xffffffff || res.GID != 0xffffffff {
							t.Errorf("%s to %v: the result names an owner: %d, %d", from, to, res.UID, res.GID)
						}
						continue
					}
					if !res.HasOwner || !res.HasGroup || res.UID != owner[0] || res.GID != owner[1] {
						t.Errorf("%s to %v, cache %d: source of %d:%d, result for %d (%v), %d (%v)", from, to, cacheSize, owner[0], owner[1], res.UID, res.HasOwner, res.GID, res.HasGroup)
					}
				}
				// Where the translation does not depend on who the owner
				// is, the four files share one answer of the cache, and
				// the owner is added to each afterwards. Elsewhere each of
				// the three owners has an answer of its own.
				shared := from == "posix" || (from == "nfs4" && to.Model == aclmap.NFS4ACL && !to.POSIXBacked)
				want := uint64(3)
				if shared {
					want = 1
				}
				if st := tr.Stats(); cacheSize == 0 && to.Model != aclmap.SecurityDescriptor && st.Misses != want {
					t.Errorf("%s to %v: %d translations for one ACL and three owners, want %d", from, to, st.Misses, want)
				}
			}
		}
	}
}

// TestUnnamedOwnerIsNotRoot: an owner or a group that a result does not name
// is 4294967295, which chown takes to mean "leave it as it is", and never 0.
// A program that passes Result.UID and Result.GID on without looking at
// HasOwner and HasGroup then changes nothing, where 0 would give the object
// to root. The same holds for the Result of a call that failed.
func TestUnnamedOwnerIsNotRoot(t *testing.T) {
	const none = 0xffffffff
	table, err := idmap.ParseTable(strings.NewReader("g100 staff@example.com S-1-5-21-1-2-3-513\n"))
	if err != nil {
		t.Fatal(err)
	}
	// The owner of this descriptor has no id, the group has.
	sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-513)")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ntsd.Append(nil, &sd)
	if err != nil {
		t.Fatal(err)
	}
	for _, cacheSize := range []int{0, -1} {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.NFSv4, Resolver: table, CacheSize: cacheSize})
		if err != nil {
			t.Fatal(err)
		}
		for range 2 { // the second answer comes from the cache
			res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw})
			if err != nil {
				t.Fatal(err)
			}
			if res.HasOwner || res.UID != none || !res.HasGroup || res.GID != 100 {
				t.Errorf("cache %d: owner %d (%v), group %d (%v)", cacheSize, res.UID, res.HasOwner, res.GID, res.HasGroup)
			}
		}
		// A call that fails: at a POSIX destination the ACL is built
		// around the owner, who has no id.
		tr, err = aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.POSIX, Resolver: table, CacheSize: cacheSize})
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw})
			if !errors.Is(err, aclmap.ErrUnmappable) {
				t.Fatalf("cache %d: %v", cacheSize, err)
			}
			if res.HasOwner || res.HasGroup || res.UID != none || res.GID != none {
				t.Errorf("cache %d, after an error: owner %d (%v), group %d (%v)", cacheSize, res.UID, res.HasOwner, res.GID, res.HasGroup)
			}
		}
		// A call that is refused before anything is translated.
		res, err := tr.Translate(context.Background(), aclmap.Source{System: aclmap.NFSv4})
		if !errors.Is(err, aclmap.ErrUnsupported) || res.UID != none || res.GID != none {
			t.Errorf("cache %d, a source of another system: %v, owner %d, group %d", cacheSize, err, res.UID, res.GID)
		}
	}
}

// TestSystems: the names the systems print, which reports and errors use.
func TestSystems(t *testing.T) {
	numeric, unix := aclmap.NFSv4, aclmap.SMB
	numeric.NumericIDs, unix.UnixSIDs = true, true
	server41 := aclmap.LinuxNFSServer
	server41.ACLFlags = true
	for _, c := range []struct {
		sys  aclmap.System
		want string
	}{
		{aclmap.POSIX, "posix"},
		{aclmap.NFSv4, "nfs4"},
		{aclmap.NFSv41, "nfs4.1"},
		{aclmap.LinuxNFSServer, "linux-nfs-server"},
		{server41, "linux-nfs-server.1"},
		{aclmap.SMB, "smb"},
		{numeric, "nfs4 numeric-ids"},
		{unix, "smb unix-sids"},
		{aclmap.AnySystem, "any"},
		{aclmap.System{}, "unset"},
	} {
		if got := c.sys.String(); got != c.want {
			t.Errorf("%+v prints as %q, want %q", c.sys, got, c.want)
		}
	}
	// The predeclared systems are what their names say.
	if aclmap.POSIX.Model != aclmap.POSIXACL || aclmap.NFSv4.Model != aclmap.NFS4ACL || aclmap.SMB.Model != aclmap.SecurityDescriptor ||
		aclmap.NFSv4.ACLFlags || !aclmap.NFSv41.ACLFlags || !aclmap.LinuxNFSServer.POSIXBacked || aclmap.NFSv4.POSIXBacked {
		t.Error("a predeclared system is not what its name says")
	}
}

// TestFromAndTo: a translator is told both ends once, and a source says
// which system it is from only where the translator leaves that open.
func TestFromAndTo(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	acl := mustNFS4(t, "A::OWNER@:rwatTcCy\nA:g:eng@example.com:rtcy\nA::EVERYONE@:tcy")

	tr, err := aclmap.New(aclmap.Config{From: aclmap.NFSv4, To: aclmap.POSIX, Resolver: w.table})
	if err != nil {
		t.Fatal(err)
	}
	if tr.From() != aclmap.NFSv4 || tr.To() != aclmap.POSIX || tr.String() != "nfs4 to posix" {
		t.Errorf("from %v to %v, printed as %q", tr.From(), tr.To(), tr)
	}

	// A source that does not say is from the system of the translator.
	bare, err := tr.Translate(ctx, aclmap.Source{ACL: acl, UID: ownerUID, GID: ownerGID})
	if err != nil {
		t.Fatal(err)
	}
	said, err := tr.Translate(ctx, aclmap.Source{System: aclmap.NFSv4, ACL: acl, UID: ownerUID, GID: ownerGID})
	if d := differ(bare, nil, said, err); d != "" {
		t.Errorf("with the system said and without: %s", d)
	}
	if bare.System != aclmap.POSIX || bare.IsDir {
		t.Errorf("the result is for %v, directory %v", bare.System, bare.IsDir)
	}
	text, _ := resultText(&bare)
	if !strings.Contains(text, "group:2001:r--") {
		t.Errorf("the result:\n%s", text)
	}

	// What only matters for a destination does not make a source another
	// system.
	numeric := aclmap.NFSv4
	numeric.NumericIDs = true
	if _, err := tr.Translate(ctx, aclmap.Source{System: numeric, ACL: acl, UID: ownerUID, GID: ownerGID}); err != nil {
		t.Errorf("a source from %v: %v", numeric, err)
	}

	// A source from another system is refused, not read as something it
	// is not.
	for _, other := range []aclmap.System{aclmap.POSIX, aclmap.NFSv41, aclmap.LinuxNFSServer, aclmap.SMB} {
		_, err := tr.Translate(ctx, aclmap.Source{System: other, ACL: acl, UID: ownerUID, GID: ownerGID})
		if oneSentinel(t, err) != aclmap.ErrUnsupported || !strings.Contains(err.Error(), "a source from "+other.String()+" was given to a translator from nfs4") {
			t.Errorf("a source from %v: %v", other, err)
		}
	}

	// A translator for sources of any system needs each to say.
	anyFrom, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: w.table})
	if err != nil {
		t.Fatal(err)
	}
	if anyFrom.String() != "any to posix" {
		t.Errorf("printed as %q", anyFrom)
	}
	if _, err := anyFrom.Translate(ctx, aclmap.Source{ACL: acl, UID: ownerUID, GID: ownerGID}); oneSentinel(t, err) != aclmap.ErrInvalid {
		t.Errorf("a source of no system: %v", err)
	}
	mixed, err := anyFrom.Translate(ctx, aclmap.Source{System: aclmap.NFSv4, ACL: acl, UID: ownerUID, GID: ownerGID})
	if d := differ(mixed, err, bare, nil); d != "" {
		t.Errorf("the same source through a translator for any system: %s", d)
	}

	// Both ends are required.
	for name, c := range map[string]aclmap.Config{
		"no source":      {To: aclmap.POSIX},
		"no destination": {From: aclmap.NFSv4},
		"nothing":        {},
		"any to any":     {From: aclmap.AnySystem, To: aclmap.AnySystem},
	} {
		if _, err := aclmap.New(c); oneSentinel(t, err) != aclmap.ErrUnsupported {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestCacheSize: the zero value of Config has a cache, and a negative size
// has none.
func TestCacheSize(t *testing.T) {
	ctx := context.Background()
	src := aclmap.Source{Mode: 0o640, UID: ownerUID, GID: ownerGID}
	for _, c := range []struct {
		size   int
		cached bool
	}{{0, true}, {1, true}, {aclmap.DefaultCacheSize, true}, {-1, false}} {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.NFSv4, CacheSize: c.size})
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if _, err := tr.Translate(ctx, src); err != nil {
				t.Fatal(err)
			}
		}
		st := tr.Stats()
		if c.cached && (st.Misses != 1 || st.Hits != 2 || st.Entries != 1) {
			t.Errorf("size %d: %+v", c.size, st)
		}
		if !c.cached && st != (aclmap.Stats{}) {
			t.Errorf("size %d: %+v", c.size, st)
		}
	}
}

// countingResolver passes questions on to a world's table and counts them. It
// can be told to fail.
type countingResolver struct {
	inner aclmap.Resolver
	calls atomic.Int64
	asked atomic.Int64 // principals over all calls
	fail  atomic.Pointer[error]
	gate  chan struct{} // if set, Resolve waits until it is closed
}

func (r *countingResolver) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	r.calls.Add(1)
	r.asked.Add(int64(len(in)))
	if r.gate != nil {
		<-r.gate
	}
	if err := r.fail.Load(); err != nil {
		return *err
	}
	return r.inner.Resolve(ctx, to, in, out)
}

func mustPOSIX(t testing.TB, text string) []byte {
	t.Helper()
	access, _, err := posixacl.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := posixacl.Append(nil, &access)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustNFS4(t testing.TB, text string) []byte {
	t.Helper()
	acl, err := nfs4acl.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := nfs4acl.Append(nil, &acl)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const sharedACL = "user::rw-\nuser:1001:r--\ngroup::r--\ngroup:2001:rw-\nmask::rw-\nother::---"

// TestCacheHit: the answer for a source seen before costs no allocation, and
// is the very same result (H1, H2).
func TestCacheHit(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sources := map[string]aclmap.Source{
		"posix":   {System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), UID: ownerUID, GID: ownerGID},
		"nfs4":    {System: aclmap.NFSv4, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nD:g:qa@example.com:wa\nA:g:eng@example.com:rwatcy\nA::EVERYONE@:rtcy"), UID: ownerUID, GID: ownerGID},
		"mode":    {System: aclmap.POSIX, Mode: 0o640, UID: ownerUID, GID: ownerGID},
		"invalid": {System: aclmap.POSIX, ACL: []byte{1, 2, 3}},
	}
	for _, dest := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer, aclmap.SMB} {
		for name, src := range sources {
			t.Run(dest.String()+"/"+name, func(t *testing.T) {
				tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: dest, Resolver: w.table})
				if err != nil {
					t.Fatal(err)
				}
				first, firstErr := tr.Translate(ctx, src)
				allocs := testing.AllocsPerRun(200, func() {
					_, _ = tr.Translate(ctx, src)
				})
				if allocs != 0 {
					t.Errorf("a hit allocates %v times", allocs)
				}
				again, againErr := tr.Translate(ctx, src)
				if (firstErr == nil) != (againErr == nil) || (firstErr != nil && firstErr.Error() != againErr.Error()) {
					t.Fatalf("first %v, then %v", firstErr, againErr)
				}
				if firstErr != nil {
					return
				}
				if first.Report != again.Report {
					t.Error("the two results do not share one report")
				}
				if len(first.ACL) > 0 && &first.ACL[0] != &again.ACL[0] {
					t.Error("the two results do not share their bytes")
				}
				st := tr.Stats()
				if st.Misses != 1 || st.Entries != 1 || st.Hits < 200 {
					t.Errorf("stats %+v", st)
				}
			})
		}
	}
}

// TestCacheKey: sources share an entry exactly when the translation cannot
// tell them apart.
func TestCacheKey(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	raw := mustPOSIX(t, sharedACL)
	named := mustPOSIX(t, "user::rw-\nuser:1000:r--\ngroup::r--\nmask::r--\nother::---")
	plain := mustPOSIX(t, "user::rw-\ngroup::r--\nother::---")

	t.Run("the owner does not matter to an NFSv4 destination when the ACL names nobody", func(t *testing.T) {
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table})
		a, _ := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: plain, UID: 1000, GID: 100})
		b, _ := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: plain, UID: 1999, GID: 2002})
		if st := tr.Stats(); st.Entries != 1 || st.Misses != 1 || a.Report != b.Report {
			t.Errorf("stats %+v", st)
		}
	})
	t.Run("it matters as soon as the ACL names anybody", func(t *testing.T) {
		// An entry for the uid of the owner is the owner's, and a user or
		// group that would arrive under the name of the owner or the owning
		// group stops the translation (I9). Neither can be seen without
		// asking, so each owner and each owning group gets its own answer.
		for _, acl := range [][]byte{raw, named} {
			tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table})
			_, _ = tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: acl, UID: 1000, GID: 100})
			_, _ = tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: acl, UID: 1999, GID: 100})
			_, _ = tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: acl, UID: 1999, GID: 2002})
			_, _ = tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: acl, UID: 1999, GID: 2002})
			if st := tr.Stats(); st.Entries != 3 || st.Misses != 3 || st.Hits != 1 {
				t.Errorf("stats %+v", st)
			}
		}
	})
	t.Run("also when only the default ACL names somebody", func(t *testing.T) {
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table})
		def := mustPOSIX(t, "user::rwx\ngroup::r-x\ngroup:2001:rwx\nmask::rwx\nother::---")
		dir := aclmap.Source{System: aclmap.POSIX, ACL: plain, DefaultACL: def, IsDir: true, UID: 1000, GID: 100}
		_, _ = tr.Translate(ctx, dir)
		dir.GID = 2002
		_, _ = tr.Translate(ctx, dir)
		if st := tr.Stats(); st.Entries != 2 {
			t.Errorf("stats %+v", st)
		}
	})
	t.Run("the owner matters to a Windows destination", func(t *testing.T) {
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: w.table})
		a, err := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: raw, UID: 1000, GID: 100})
		if err != nil {
			t.Fatal(err)
		}
		b, err := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: raw, UID: 1999, GID: 100})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(a.ACL, b.ACL) || tr.Stats().Entries != 2 {
			t.Error("two owners, one descriptor")
		}
	})
	t.Run("the mode matters only without an ACL", func(t *testing.T) {
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table})
		_, _ = tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: raw, Mode: 0o640})
		_, _ = tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: raw, Mode: 0o600})
		if st := tr.Stats(); st.Entries != 1 {
			t.Errorf("with an ACL: %+v", st)
		}
		a, _ := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, Mode: 0o640})
		b, _ := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, Mode: 0o600})
		if st := tr.Stats(); st.Entries != 3 || a.Mode != 0o640 || b.Mode != 0o600 {
			t.Errorf("without one: %+v, modes %04o %04o", st, a.Mode, b.Mode)
		}
	})
	t.Run("a file and a directory are told apart", func(t *testing.T) {
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table})
		a, _ := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: raw})
		b, _ := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: raw, IsDir: true})
		if bytes.Equal(a.ACL, b.ACL) {
			t.Error("the same entries for a file and a directory")
		}
	})
	t.Run("the default ACL is part of the key", func(t *testing.T) {
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table})
		a, _ := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: raw, IsDir: true})
		b, _ := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, ACL: raw, DefaultACL: raw, IsDir: true})
		if bytes.Equal(a.ACL, b.ACL) {
			t.Error("the default ACL made no difference")
		}
	})
	t.Run("a server that keeps POSIX ACLs is told apart", func(t *testing.T) {
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: w.table})
		shown := mustNFS4(t, "A::OWNER@:rwatTcCy\nA:g:eng@example.com:rtcy\nA:g:qa@example.com:watcy\nA::GROUP@:tcy\nA::EVERYONE@:tcy")
		src := aclmap.Source{System: aclmap.NFSv4, ACL: shown, Mode: 0o670, UID: 1000, GID: 100}
		a, err := tr.Translate(ctx, src)
		if err != nil {
			t.Fatal(err)
		}
		src.System.POSIXBacked = true
		b, err := tr.Translate(ctx, src)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(a.ACL, b.ACL) || tr.Stats().Entries != 2 {
			t.Error("the two readings share an entry")
		}
	})
}

// TestCacheBounded: the cache holds no more than it was told to (H4).
func TestCacheBounded(t *testing.T) {
	w := newWorld(t)
	const size = 256
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: w.table, CacheSize: size})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for mode := uint32(0); mode < 0o1000; mode++ {
		for _, isDir := range []bool{false, true} {
			if _, err := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, Mode: mode, IsDir: isDir}); err != nil {
				t.Fatal(err)
			}
		}
	}
	st := tr.Stats()
	if st.Entries > size || st.Evictions == 0 || st.Misses != 1024 {
		t.Errorf("stats %+v", st)
	}
	// An evicted source is simply translated again.
	res, err := tr.Translate(ctx, aclmap.Source{System: aclmap.POSIX, Mode: 0})
	if err != nil || res.Mode != 0 || !res.Trivial {
		t.Errorf("after eviction: %+v, %v", res, err)
	}

	off, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, CacheSize: -1})
	if _, err := off.Translate(ctx, aclmap.Source{System: aclmap.POSIX, Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if st := off.Stats(); st != (aclmap.Stats{}) {
		t.Errorf("stats with the cache off: %+v", st)
	}
}

// TestCacheFailures: a failure that is an answer about the ACL is remembered;
// one that says the resolver could not be asked is not (H5, I3).
func TestCacheFailures(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()

	t.Run("remembered", func(t *testing.T) {
		res := &countingResolver{inner: w.table}
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: res})
		// A deny of reading attributes, which a POSIX file system gives
		// to everybody.
		src := aclmap.Source{System: aclmap.NFSv4, ACL: mustNFS4(t, "A::OWNER@:rwatTcCy\nD:g:eng@example.com:t\nA::EVERYONE@:rtcy"), UID: ownerUID, GID: ownerGID}
		_, err1 := tr.Translate(ctx, src)
		_, err2 := tr.Translate(ctx, src)
		if !errors.Is(err1, aclmap.ErrNotRepresentable) || err1 != err2 {
			t.Fatalf("%v, then %v", err1, err2)
		}
		if st := tr.Stats(); st.Misses != 1 || st.Hits != 1 || res.calls.Load() != 1 {
			t.Errorf("stats %+v, %d resolver calls", st, res.calls.Load())
		}
	})

	t.Run("not remembered", func(t *testing.T) {
		res := &countingResolver{inner: w.table}
		down := errors.New("directory unreachable")
		res.fail.Store(&down)
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: res})
		src := aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), UID: ownerUID, GID: ownerGID}
		for range 3 {
			_, err := tr.Translate(ctx, src)
			if !errors.Is(err, aclmap.ErrUnavailable) || !errors.Is(err, down) {
				t.Fatalf("got %v", err)
			}
		}
		if res.calls.Load() != 3 || tr.Stats().Entries != 0 {
			t.Errorf("%d resolver calls, stats %+v", res.calls.Load(), tr.Stats())
		}
		res.fail.Store(nil)
		got, err := tr.Translate(ctx, src)
		if err != nil || got.Level != aclmap.Equivalent {
			t.Fatalf("after the resolver came back: %v, %v", got.Level, err)
		}
		if _, err := tr.Translate(ctx, src); err != nil || res.calls.Load() != 4 {
			t.Errorf("%v, %d resolver calls", err, res.calls.Load())
		}
	})

	t.Run("a cancelled context is not remembered", func(t *testing.T) {
		res := aclmapResolverFunc(func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return w.table.Resolve(ctx, to, in, out)
		})
		tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: res})
		src := aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, sharedACL), UID: ownerUID, GID: ownerGID}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := tr.Translate(cancelled, src); !errors.Is(err, context.Canceled) || errors.Is(err, aclmap.ErrUnavailable) {
			t.Fatalf("got %v", err)
		}
		if _, err := tr.Translate(ctx, src); err != nil {
			t.Fatalf("with a live context: %v", err)
		}
	})
}

type aclmapResolverFunc func(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error

func (f aclmapResolverFunc) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	return f(ctx, to, in, out)
}

// TestCacheConcurrent: many workers, few ACLs. Each distinct ACL is
// translated once, whoever asks first, and everybody gets the same answer
// (H3). Run with -race.
func TestCacheConcurrent(t *testing.T) {
	w := newWorld(t)
	res := &countingResolver{inner: w.table, gate: make(chan struct{})}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: res})
	if err != nil {
		t.Fatal(err)
	}
	const distinct, workers, perWorker = 8, 32, 400
	sources := make([]aclmap.Source, distinct)
	for i := range sources {
		text := fmt.Sprintf("user::rw-\nuser:1001:r--\ngroup::r--\ngroup:2001:%s\nmask::rwx\nother::---", posixacl.Perm(i))
		sources[i] = aclmap.Source{System: aclmap.POSIX, ACL: mustPOSIX(t, text), UID: ownerUID, GID: ownerGID}
	}
	reports := make([][]*aclmap.Report, workers)
	var wg sync.WaitGroup
	for g := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reports[g] = make([]*aclmap.Report, distinct)
			for i := range perWorker {
				k := (g + i) % distinct
				got, err := tr.Translate(context.Background(), sources[k])
				if err != nil {
					t.Error(err)
					return
				}
				if reports[g][k] != nil && reports[g][k] != got.Report {
					t.Error("two reports for one source")
				}
				reports[g][k] = got.Report
			}
		}()
	}
	close(res.gate) // let the first translations through while others wait on them
	wg.Wait()
	for g := 1; g < workers; g++ {
		for k := range distinct {
			if reports[g][k] != reports[0][k] {
				t.Fatalf("workers 0 and %d got different reports for source %d", g, k)
			}
		}
	}
	// Three calls of the resolver for a translation that is made: the one
	// with every principal, and two the other way round about the SIDs of
	// its users, for an id and for a name (I10).
	if st := tr.Stats(); st.Misses != distinct || st.Entries != distinct || res.calls.Load() != 3*distinct {
		t.Errorf("stats %+v, %d resolver calls", st, res.calls.Load())
	}
}

// The benchmarks show what the cache is for: a hit is a hash and a compare.

func benchmarkSources(b *testing.B) (*world, map[string]aclmap.Source) {
	w := newWorld(b)
	return w, map[string]aclmap.Source{
		"posix": {System: aclmap.POSIX, ACL: mustPOSIX(b, sharedACL), UID: ownerUID, GID: ownerGID},
		"nfs4":  {System: aclmap.NFSv4, ACL: mustNFS4(b, "A::OWNER@:rwatTcCy\nA:g:qa@example.com:rtcy\nA:g:eng@example.com:rwatcy\nA::EVERYONE@:rtcy"), UID: ownerUID, GID: ownerGID},
	}
}

func BenchmarkTranslateHit(b *testing.B) {
	w, sources := benchmarkSources(b)
	for _, dest := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.SMB} {
		for name, src := range sources {
			b.Run(name+"-to-"+dest.String(), func(b *testing.B) {
				tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: dest, Resolver: w.table})
				ctx := context.Background()
				if _, err := tr.Translate(ctx, src); err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				for b.Loop() {
					_, _ = tr.Translate(ctx, src)
				}
			})
		}
	}
}

func BenchmarkTranslateMiss(b *testing.B) {
	w, sources := benchmarkSources(b)
	for _, dest := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.SMB} {
		for name, src := range sources {
			b.Run(name+"-to-"+dest.String(), func(b *testing.B) {
				tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: dest, Resolver: w.table, CacheSize: -1})
				ctx := context.Background()
				b.ReportAllocs()
				for b.Loop() {
					if _, err := tr.Translate(ctx, src); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkTranslateHitParallel(b *testing.B) {
	w, sources := benchmarkSources(b)
	tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: w.table})
	src := sources["posix"]
	ctx := context.Background()
	if _, err := tr.Translate(ctx, src); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _ = tr.Translate(ctx, src)
		}
	})
}

// What a default ACL hands down depends on the mode a new object is created
// with, at a system that keeps POSIX ACLs: the object gets the mask cut down
// to the group bits of the mode, and with nothing left of the mask Linux
// does not read the ACL of the new object at all. The users and groups it
// names are then judged by what others get.
//
// So the mask of a default ACL decides for which modes that happens, and a
// translation that gives a directory another mask than its source had can
// hand a named user what others have where the source refused it. The tests
// here hold what the translator writes against that, mode by mode. They go
// by Created and LinuxAllows of package aclmaptest, which are both held
// against the kernel there.

// heir is one requester class of a new object: who asks, and what the tests
// call it.
type heir struct {
	name string
	who  aclmaptest.Requester
}

// heirs returns the requesters that matter for an object which the stranger
// creates: its group is groupB then, the default ACL may name namedUID and
// ownerUID as users and groupA as a group.
func (w *world) heirs() []heir {
	pick := func(uid uint32, gids ...uint32) aclmaptest.Requester {
		slices.Sort(gids)
		for _, r := range w.everyone {
			have := slices.Clone(r.GIDs)
			slices.Sort(have)
			if r.UID == uid && slices.Equal(have, gids) {
				return r
			}
		}
		panic("no such requester")
	}
	return []heir{
		{"the creator", pick(strangerUID, groupB)},
		{"the named user", pick(namedUID)},
		{"the named user, in the owning group", pick(namedUID, groupB)},
		{"the owner of the directory", pick(ownerUID, ownerGID)},
		{"a member of the named group", pick(outsiderUID, groupA)},
		{"a member of the named group and of the owning group", pick(outsiderUID, groupA, groupB)},
		{"a member of the owning group", pick(outsiderUID, groupB)},
		{"somebody else", pick(outsiderUID)},
	}
}

// modeCheck is what comparing the new objects below two directories found.
type modeCheck struct {
	// wider and stricter are the first differences for a mode that gives
	// the group class all it gives others, which is what rule T2 covers.
	wider, stricter string
	// outside counts the modes outside it for which somebody gets more.
	outside int
}

// madeBy says what a requester may do with the object that a source makes
// with a mode.
type madeBy func(mode uint32, isDir bool) func(r *aclmaptest.Requester, want posixacl.Perm) bool

// compareByMode creates a file and a directory with every mode below two
// directories and compares what the requesters may do with them. to is the
// default ACL of the destination as a POSIX system keeps it.
func (w *world) compareByMode(heirs []heir, from madeBy, to *posixacl.ACL) modeCheck {
	var c modeCheck
	for bits := uint32(0); bits < 0o100; bits++ {
		mode := 0o700 | bits
		inScope := bits&7&^(bits>>3) == 0
		gains := false
		for _, isDir := range [...]bool{false, true} {
			obj := aclmaptest.Object{OwnerUID: strangerUID, OwnerGID: groupB, IsDir: isDir}
			made := aclmaptest.Created(to, mode)
			source := from(mode, isDir)
			for i := range heirs {
				h := &heirs[i]
				for want := posixacl.Perm(1); want <= posixacl.All; want++ {
					at, here := source(&h.who, want), aclmaptest.LinuxAllows(&made, obj, &h.who, want)
					if at == here {
						continue
					}
					what := fmt.Sprintf("an object made with mode %04o (directory: %v): %s may use %v at one end and not at the other; the destination gives it %s", mode, isDir, h.name, want, oneLinePOSIX(&made))
					switch {
					case here && !inScope:
						gains = true
					case here && c.wider == "":
						c.wider = what
					case !here && inScope && c.stricter == "":
						c.stricter = what
					}
				}
			}
		}
		if gains {
			c.outside++
		}
	}
	return c
}

func oneLinePOSIX(a *posixacl.ACL) string {
	return strings.ReplaceAll(strings.TrimSpace(a.String()), "\n", ",")
}

// asKept returns the reading of a default ACL that a POSIX system keeps:
// what a requester may do with an object made below its directory.
func asKept(def *posixacl.ACL) madeBy {
	return func(mode uint32, isDir bool) func(r *aclmaptest.Requester, want posixacl.Perm) bool {
		made := aclmaptest.Created(def, mode)
		obj := aclmaptest.Object{OwnerUID: strangerUID, OwnerGID: groupB, IsDir: isDir}
		return func(r *aclmaptest.Requester, want posixacl.Perm) bool {
			return aclmaptest.LinuxAllows(&made, obj, r, want)
		}
	}
}

// heirDefault is a default ACL for the tests of this file: the three
// entries of a mode, a named user and perhaps a named group and one more
// user, and a mask.
type heirDefault struct {
	owner, user, group, other, mask posixacl.Perm
	named, second                   posixacl.Perm
	hasNamed, hasSecond             bool
}

func (d heirDefault) acl(mask posixacl.Perm) posixacl.ACL {
	a := posixacl.ACL{Entries: []posixacl.Entry{
		{Tag: posixacl.UserObj, Perm: d.owner, ID: posixacl.UndefinedID},
		{Tag: posixacl.User, Perm: d.user, ID: namedUID},
		{Tag: posixacl.GroupObj, Perm: d.group, ID: posixacl.UndefinedID},
		{Tag: posixacl.Mask, Perm: mask, ID: posixacl.UndefinedID},
		{Tag: posixacl.Other, Perm: d.other, ID: posixacl.UndefinedID},
	}}
	if d.hasNamed {
		a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Group, Perm: d.named, ID: groupA})
	}
	if d.hasSecond {
		a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.User, Perm: d.second, ID: ownerUID})
	}
	a.Sort()
	return a
}

// shown is the default ACL as the entries of a server show it: every entry
// as the mask leaves it, and the mask the server makes of those itself.
func (d heirDefault) shown() posixacl.ACL {
	e := d
	e.user, e.group, e.named, e.second = d.user&d.mask, d.group&d.mask, d.named&d.mask, d.second&d.mask
	union := e.user | e.group
	if d.hasNamed {
		union |= e.named
	}
	if d.hasSecond {
		union |= e.second
	}
	return e.acl(union)
}

func randomHeirDefault(rng *rand.Rand) heirDefault {
	perm := func() posixacl.Perm { return posixacl.Perm(rng.IntN(8)) }
	return heirDefault{
		owner: perm() | posixacl.Read, user: perm(), group: perm(), other: perm(), mask: perm(),
		named: perm(), second: perm(), hasNamed: rng.IntN(2) == 0, hasSecond: rng.IntN(3) == 0,
	}
}

// heirDefaults are the default ACLs the tests of this file take first, by
// hand: the ones where the mask and the entries part ways.
var heirDefaults = []heirDefault{
	// A mask beyond its entries, which show x alone, and other reads.
	{owner: 6, user: 0, group: 1, mask: 5, other: 4},
	// Entries that are all empty under a full mask.
	{owner: 6, user: 0, group: 0, mask: 7, other: 4},
	// The same with the mask the server makes itself.
	{owner: 6, user: 0, group: 0, mask: 0, other: 4},
	// A group class that may write and not read, as for a drop box.
	{owner: 7, user: 3, group: 0, mask: 3, other: 5, hasNamed: true, named: 2},
	// An ordinary one: the mask is what the entries hold.
	{owner: 7, user: 5, group: 5, mask: 5, other: 5},
	{owner: 7, user: 7, group: 5, mask: 7, other: 0, hasNamed: true, named: 5},
	// A mask that takes from its entries.
	{owner: 7, user: 7, group: 7, mask: 4, other: 5, hasNamed: true, named: 6},
}

// TestNewObjectsByMode holds the default ACL of a result against the one of
// its source for every mode a new object can be created with, where both
// ends keep POSIX ACLs or the destination does.
//
//   - A directory read from a Linux NFS server, to a POSIX file system and
//     to such a server. The server does not show the mask of a default ACL,
//     so the source is taken with the mask the server makes itself and with
//     one that holds more.
//   - A POSIX directory to a Linux NFS server, which makes the mask itself.
//   - An NFSv4 directory that hands down the same, to both.
//
// For every mode that gives the group class all it gives others, nobody may
// get more below the result than below the source (T2), and a result that
// says nothing is lost has to be the same (T3). The modes outside that are
// counted: rule T2 names them as what it does not cover.
func TestNewObjectsByMode(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	toPOSIX, toServer, toNFS4 := w.target(t, aclmap.POSIX, aclmap.Policy{}), w.target(t, aclmap.LinuxNFSServer, aclmap.Policy{}), w.target(t, aclmap.NFSv4, aclmap.Policy{})
	access := posixacl.FromMode(0o755)

	dir := func(def *posixacl.ACL) aclmap.Source {
		src := posixSource(t, &access, true)
		src.Mode = 0o755
		var err error
		if src.DefaultACL, err = posixacl.Append(nil, def); err != nil {
			t.Fatalf("%v\n%s", err, def.String())
		}
		return src
	}
	// kept is the default ACL a destination keeps for a result.
	kept := func(res *aclmap.Result, tg target) (posixacl.ACL, bool) {
		if tg.tr.To().POSIXBacked {
			_, def := w.asServer(t, res.ACL, true)
			return def, len(def.Entries) > 0
		}
		if len(res.DefaultACL) == 0 {
			return posixacl.ACL{}, false
		}
		return decodePOSIX(t, res.DefaultACL), true
	}

	type count struct{ translated, refused, conservative, outside int }
	counts := map[string]*count{}
	heirs := w.heirs()
	check := func(what string, src aclmap.Source, tg target, from madeBy, describe string, oneSided bool) {
		t.Helper()
		name := what + ", to " + tg.tr.To().String()
		c := counts[name]
		if c == nil {
			c = &count{}
			counts[name] = c
		}
		res, err := tg.tr.Translate(ctx, src)
		if err != nil {
			c.refused++
			return
		}
		c.translated++
		def, ok := kept(&res, tg)
		if !ok {
			t.Fatalf("%s\n%s: the result hands nothing down", describe, name)
		}
		got := w.compareByMode(heirs, from, &def)
		if got.wider != "" {
			t.Fatalf("%s\n%s: level %v, the destination keeps default %s\nreport:\n%v\nT2: %s", describe, name, res.Level, oneLinePOSIX(&def), res.Report, got.wider)
		}
		// Where only the destination keeps POSIX ACLs, what a mode
		// takes away there is the doing of the mode.
		if got.stricter != "" && res.Level >= aclmap.Equivalent && !oneSided {
			t.Fatalf("%s\n%s: level %v, the destination keeps default %s\nT3: the level says nothing differs, but %s", describe, name, res.Level, oneLinePOSIX(&def), got.stricter)
		}
		if res.Level == aclmap.Conservative {
			c.conservative++
		}
		if got.outside > 0 {
			c.outside++
		}
	}

	defaults := slices.Clone(heirDefaults)
	rng := rand.New(rand.NewPCG(5, 2026))
	for range rounds(300, 6000) {
		defaults = append(defaults, randomHeirDefault(rng))
	}
	for _, d := range defaults {
		// What a server shows for the default ACL, by the translator,
		// and the model has to read it back as the entries the mask
		// leaves.
		effective := d.shown()
		sent, err := toServer.tr.Translate(ctx, dir(&effective))
		if err != nil {
			t.Fatalf("%s: %v", oneLinePOSIX(&effective), err)
		}
		if _, back := w.asServer(t, sent.ACL, true); oneLinePOSIX(&back) != oneLinePOSIX(&effective) {
			t.Fatalf("the server keeps %s for what stands for %s", oneLinePOSIX(&back), oneLinePOSIX(&effective))
		}
		server := aclmap.Source{System: aclmap.LinuxNFSServer, ACL: sent.ACL, IsDir: true, Mode: 0o755, UID: ownerUID, GID: ownerGID}

		// The mask it keeps: the one it makes itself, and the one of d
		// where that holds more.
		masks := []posixacl.Perm{0}
		for _, e := range effective.Entries {
			if e.Tag == posixacl.Mask {
				masks[0] = e.Perm
			}
		}
		if d.mask != masks[0] {
			masks = append(masks, d.mask)
		}
		for _, mask := range masks {
			real := d.acl(mask)
			describe := fmt.Sprintf("a Linux NFS server keeps default %s and shows it as %s", oneLinePOSIX(&real), oneLinePOSIX(&effective))
			what := "a server with the mask it makes"
			if mask != masks[0] {
				what = "a server with a mask beyond its entries"
			}
			for _, tg := range []target{toPOSIX, toServer} {
				check(what, server, tg, asKept(&real), describe, false)
			}
		}

		// The same default ACL in a POSIX directory, to the server.
		real := d.acl(d.mask)
		check("a POSIX directory", dir(&real), toServer, asKept(&real), "a POSIX directory with default "+oneLinePOSIX(&real), false)

		// And as an NFSv4 directory hands it down, which it does
		// whatever the mode.
		n4, err := toNFS4.tr.Translate(ctx, dir(&real))
		if err != nil {
			continue
		}
		acl := decodeNFS4(t, n4.ACL, false)
		source := node{model: aclmap.NFS4ACL, nfs4: acl, determined: true}
		var children [2]node
		var granted [2]map[*aclmaptest.Requester]uint32
		for i, isDir := range [...]bool{false, true} {
			children[i] = w.child(&source, creator{strangerUID, groupB}, isDir, everything)
			granted[i] = map[*aclmaptest.Requester]uint32{}
			for j := range heirs {
				granted[i][&heirs[j].who] = aclmaptest.NFS4Granted(&children[i].nfs4, aclmaptest.Object{OwnerUID: strangerUID, OwnerGID: groupB, IsDir: isDir}, &heirs[j].who)
			}
		}
		handed := func(_ uint32, isDir bool) func(r *aclmaptest.Requester, want posixacl.Perm) bool {
			i := 0
			if isDir {
				i = 1
			}
			return func(r *aclmaptest.Requester, want posixacl.Perm) bool {
				bits := aclmaptest.DataBits(want, isDir)
				return granted[i][r]&bits == bits
			}
		}
		nsrc := aclmap.Source{System: aclmap.NFSv4, ACL: n4.ACL, IsDir: true, UID: ownerUID, GID: ownerGID}
		for _, tg := range []target{toPOSIX, toServer} {
			check("an NFSv4 directory", nsrc, tg, handed, "an NFSv4 directory with\n"+acl.String(), true)
		}
	}

	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		c := counts[name]
		t.Logf("%-58s %5d translated, %4d refused, %5d conservative; %5d give somebody more for a mode that gives others what it does not give the group class", name+":", c.translated, c.refused, c.conservative, c.outside)
	}
}

// The rights rule N15 is about: what a Windows program asks for along with
// reading, writing and running a file.
const (
	withRead  = nfs4acl.ReadAttributes | nfs4acl.ReadNamedAttrs | nfs4acl.ReadACL
	withWrite = nfs4acl.WriteAttributes | nfs4acl.WriteNamedAttrs | nfs4acl.ReadACL
	withExec  = nfs4acl.ReadAttributes | nfs4acl.ReadACL
	withAny   = withRead | withWrite | withExec
)

// openWith is rule N15 as the rules document words it, written a second
// time: the rights that go along with the data rights of mask.
func openWith(mask uint32) uint32 {
	var with uint32
	if mask&nfs4acl.ReadData != 0 {
		with |= withRead
	}
	if mask&nfs4acl.WriteData != 0 && mask&nfs4acl.AppendData != 0 {
		with |= withWrite
	}
	if mask&nfs4acl.Execute != 0 {
		with |= withExec
	}
	return with &^ mask
}

// sameFailure reports whether two translations failed for the same kind of
// reason, or both did not fail.
func sameFailure(a, b error) bool {
	for _, kind := range []error{aclmap.ErrInvalid, aclmap.ErrUnsupported, aclmap.ErrUnmappable, aclmap.ErrNotRepresentable, aclmap.ErrTooLarge, aclmap.ErrUnavailable} {
		if errors.Is(a, kind) != errors.Is(b, kind) {
			return false
		}
	}
	return (a == nil) == (b == nil)
}

// TestWindowsOpen: rule N15. An NFSv4 ACL goes to Windows twice, as it is
// and with WidenWindowsOpen, and the two results are held against each
// other entry by entry and requester by requester.
func TestWindowsOpen(t *testing.T) {
	w := newWorld(t)
	plain := w.target(t, aclmap.SMB, aclmap.Policy{})
	opening := w.target(t, aclmap.SMB, aclmap.Policy{Widen: aclmap.WidenWindowsOpen})
	var changed, lines [shardCount]int
	sum := inShards(t, func(t *testing.T, shard int, c *tally) {
		rng := rand.New(rand.NewPCG(53, uint64(shard)))
		for i := range rounds(2500, 40000) {
			isDir := i%2 == 1
			a := randomNFS4(rng, isDir, i%4 == 0, i%3 == 0)
			if i%5 == 0 {
				// The ACLs a Windows program is refused by are mostly
				// short ones: a data right and little else.
				for j := range a.ACEs {
					if a.ACEs[j].Type == nfs4acl.Allow && rng.IntN(2) == 0 {
						a.ACEs[j].Mask &= nfs4acl.ReadData | nfs4acl.WriteData | nfs4acl.AppendData | nfs4acl.Execute | nfs4acl.Synchronize | uint32(rng.Uint32N(1<<21))
					}
				}
			}
			src := nfs4Source(t, &a, isDir)
			s := newSubject(t, src, func() string { return a.String() })
			fail := func(format string, args ...any) {
				t.Helper()
				t.Fatalf("%s\ndirectory %v\n%s", a.String(), isDir, fmt.Sprintf(format, args...))
			}

			// Every rule that holds for a translation holds with the
			// option, for the object and for what is created below it.
			w.check(t, c, s, opening)
			if isDir {
				w.checkChildren(t, c, s, opening)
			}

			res0, err0 := plain.tr.Translate(context.Background(), src)
			res1, err1 := opening.tr.Translate(context.Background(), src)
			if !sameFailure(err0, err1) {
				fail("the option changes what is refused:\nwithout: %v\nwith: %v", err0, err1)
			}
			if err0 != nil {
				continue
			}
			var denied uint32
			for _, e := range a.ACEs {
				if e.Type == nfs4acl.Deny {
					denied |= e.Mask
				}
			}
			sd0, sd1 := decodeSD(t, res0.ACL), decodeSD(t, res1.ACL)
			text0, _ := sd0.SDDL()
			text1, _ := sd1.SDDL()
			both := fmt.Sprintf("without: %s\n%v\nwith:    %s\n%v", text0, res0.Report, text1, res1.Report)

			// Entry by entry: nothing but the masks of allow entries
			// differs, and they differ by the rights of the rule.
			if sd0.Owner != sd1.Owner || sd0.Group != sd1.Group || sd0.Control != sd1.Control || len(sd0.DACL.ACEs) != len(sd1.DACL.ACEs) {
				fail("more than the rights of entries differs\n%s", both)
			}
			var added uint32
			for j := range sd0.DACL.ACEs {
				e0, e1 := sd0.DACL.ACEs[j], sd1.DACL.ACEs[j]
				more := e1.Mask &^ e0.Mask
				added |= more
				e1.Mask = e0.Mask
				switch {
				case e0.Type != e1.Type || e0.Flags != e1.Flags || e0.SID != e1.SID:
					fail("entry %d is another entry\n%s", j+1, both)
				case sd1.DACL.ACEs[j].Mask&e0.Mask != e0.Mask:
					fail("entry %d lost rights\n%s", j+1, both)
				case more != 0 && e0.Type != ntsd.AccessAllowed:
					fail("entry %d is not an allow and got rights\n%s", j+1, both)
				case more&^openWith(e0.Mask) != 0:
					fail("entry %d got %#x, which does not go along with what it had\n%s", j+1, more&^openWith(e0.Mask), both)
				case more&denied != 0:
					fail("entry %d got %#x, which an entry of the source denies\n%s", j+1, more&denied, both)
				}
			}

			// Requester by requester, for the object itself.
			for k := range w.requesters {
				q := &w.requesters[k]
				g0, g1 := aclmaptest.NTGranted(&sd0, q), aclmaptest.NTGranted(&sd1, q)
				switch more := g1 &^ g0; {
				case g0&^g1 != 0:
					fail("%s lost %#x\n%s", q.User, g0&^g1, both)
				case more&^withAny != 0 || more&denied != 0:
					fail("%s gained %#x\n%s", q.User, more, both)
				case g0&nfs4acl.ReadData != 0 && withRead&^denied&^g1 != 0:
					fail("%s reads the data and is short of %#x\n%s", q.User, withRead&^denied&^g1, both)
				case g0&nfs4acl.Execute != 0 && withExec&^denied&^g1 != 0:
					fail("%s runs the file and is short of %#x\n%s", q.User, withExec&^denied&^g1, both)
				}
			}

			// The two reports.
			var saidAdded, saidMissing uint32
			missing := map[int]uint32{}
			for _, l := range res0.Report.Losses {
				switch l.Reason {
				case aclmap.OpenRightsAdded:
					fail("a line about rights added, without the option\n%s", both)
				case aclmap.OpenRightsMissing:
					if l.Effect != aclmap.Exact || l.Rights == 0 || l.Rights&^withAny != 0 || l.Rights&denied != 0 || l.Entry == 0 {
						fail("a line that says the wrong thing: %v\n%s", l, both)
					}
					missing[l.Entry] |= l.Rights
					saidMissing |= l.Rights
				}
			}
			for _, l := range res1.Report.Losses {
				switch l.Reason {
				case aclmap.OpenRightsMissing:
					fail("a line about rights missing, with the option\n%s", both)
				case aclmap.OpenRightsAdded:
					if l.Effect != aclmap.Wider || l.Rights == 0 || l.Rights&^missing[l.Entry] != 0 {
						fail("a line that says the wrong thing: %v\n%s", l, both)
					}
					saidAdded |= l.Rights
					lines[shard]++
				}
			}
			if saidAdded != added {
				fail("the entries got %#x and the report says %#x\n%s", added, saidAdded, both)
			}
			if added == 0 {
				if !bytes.Equal(res0.ACL, res1.ACL) || res0.Level != res1.Level {
					fail("nothing was added, and the results differ\n%s", both)
				}
				if saidMissing != 0 {
					fail("the report without the option names rights that the option does not add\n%s", both)
				}
				continue
			}
			changed[shard]++
			if res1.Level != aclmap.Widened {
				fail("rights were added and the level is %v\n%s", res1.Level, both)
			}
		}
	})
	n, said := 0, 0
	for shard := range shardCount {
		n += changed[shard]
		said += lines[shard]
	}
	if n == 0 {
		t.Fatal("no ACL got anything: the test tests nothing")
	}
	t.Logf("%s; %d descriptors got rights, in %d entries", sum.String(), n, said)
}

// TestWindowsOpenElsewhere: the option is about NFSv4 entries on their way
// to Windows, and about nothing else. A POSIX ACL arrives there with whole
// sets of rights and has nothing to add, and toward every other system the
// option changes nothing.
func TestWindowsOpenElsewhere(t *testing.T) {
	w := newWorld(t)
	all := []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB}
	without := w.targets(t, all, []aclmap.Policy{{}})
	with := w.targets(t, all, []aclmap.Policy{{Widen: aclmap.WidenWindowsOpen}})
	same := func(t *testing.T, src aclmap.Source, describe string, never bool) {
		t.Helper()
		for i := range all {
			res0, err0 := without[i].tr.Translate(context.Background(), src)
			res1, err1 := with[i].tr.Translate(context.Background(), src)
			if !sameFailure(err0, err1) {
				t.Fatalf("%s\nto %v: without %v, with %v", describe, all[i], err0, err1)
			}
			if err0 != nil {
				continue
			}
			if never || all[i].Model != aclmap.SecurityDescriptor {
				if !bytes.Equal(res0.ACL, res1.ACL) || !bytes.Equal(res0.DefaultACL, res1.DefaultACL) || res0.Mode != res1.Mode || res0.Level != res1.Level || res0.Report.String() != res1.Report.String() {
					t.Fatalf("%s\nto %v: the option changed the result\n%v\n%v", describe, all[i], res0.Report, res1.Report)
				}
			}
			if never && (res0.Report.Has(aclmap.OpenRightsMissing) || res1.Report.Has(aclmap.OpenRightsAdded)) {
				t.Fatalf("%s\nto %v: a line about the rights of an open\n%v", describe, all[i], res0.Report)
			}
		}
	}
	rng := rand.New(rand.NewPCG(59, 1))
	for i := range rounds(1500, 20000) {
		isDir := i%2 == 1
		// A POSIX ACL, from a file system and from a server that shows it
		// as an NFSv4 ACL.
		a := randomPOSIX(rng)
		src := posixSource(t, &a, isDir)
		if isDir && i%4 == 1 {
			def := randomPOSIX(rng)
			var err error
			if src.DefaultACL, err = posixacl.Append(nil, &def); err != nil {
				t.Fatal(err)
			}
		}
		same(t, src, a.String(), true)
		// without[1] is the translator to such a server.
		if shown, err := without[1].tr.Translate(context.Background(), src); err == nil {
			same(t, w.serverSubject(t, shown.ACL, isDir, i%3 == 0).src, "as a server shows it:\n"+a.String(), true)
		}
		// A security descriptor: carried as it is, or to a system the
		// option is not about.
		sd := w.randomSD(rng, isDir, false)
		text, _ := sd.SDDL()
		same(t, sdSource(t, &sd, isDir), text, true)
		// An NFSv4 ACL, to everything but Windows.
		n := randomNFS4(rng, isDir, false, i%3 == 0)
		same(t, nfs4Source(t, &n, isDir), n.String(), false)
	}
}

// TestServerNeverShows covers rule K3. A source that says it is from a server
// that keeps POSIX ACLs is read by that server's method, and the method has
// no reading for entries such a server never shows. They are refused as
// invalid, whatever the destination, and never read as something close.
func TestServerNeverShows(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	const shown = "A::OWNER@:rwatTcCy\nA::bob@example.com:rtcy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy"
	cases := []struct {
		name, acl string
		isDir     bool
		ok        bool
	}{
		{"what the server shows", shown, false, true},
		{"the same with what a directory hands down", shown + "\nA:fdi:OWNER@:rwaxDtTcCy\nA:fdi:GROUP@:rxtcy\nA:fdi:EVERYONE@:tcy", true, true},
		{"an audit entry", "U:S:bob@example.com:r\n" + shown, false, false},
		{"an alarm entry", "L:F:bob@example.com:r\n" + shown, false, false},
		{"a role", "A::AUTHENTICATED@:rtcy\n" + shown, false, false},
		{"an inheritance flag on a file", shown + "\nA:fdi:EVERYONE@:tcy", false, false},
	}
	// One id under two names, a name and the number. The server shows each
	// entry of its ACL once, so this is not what it shows either; but they
	// are two principals with one name (rule I9), and those are left out
	// and reported wherever they turn up.
	twice := []struct {
		name, acl string
		gone      []string // what the result must not name
	}{
		{"one user under two names", "A::1001:rtcy\n" + shown, []string{"1001", "bob@"}},
		{"one group under two names", shown + "\nA:g:eng@example.com:rtcy\nA:g:2001:rtcy", []string{"2001", "eng@"}},
	}
	for _, to := range []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB} {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.LinuxNFSServer, To: to, Resolver: w.table})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			mode := uint32(0o640)
			if c.isDir {
				mode = 0o750
			}
			res, err := tr.Translate(ctx, aclmap.Source{ACL: mustNFS4(t, c.acl), IsDir: c.isDir, Mode: mode, UID: ownerUID, GID: ownerGID})
			switch {
			case c.ok && err != nil:
				t.Errorf("%s, to %v: %v", c.name, to, err)
			case c.ok && res.Level < aclmap.Equivalent:
				// Rule K2: what the server shows is the POSIX ACL it
				// keeps, and that is carried without a loss.
				t.Errorf("%s, to %v: level %v\n%s", c.name, to, res.Level, res.Report)
			case !c.ok && oneSentinel(t, err) != aclmap.ErrInvalid:
				text, _ := resultText(&res)
				t.Errorf("%s, to %v: %v\n%s", c.name, to, err, text)
			}
		}
		for _, c := range twice {
			res, err := tr.Translate(ctx, aclmap.Source{ACL: mustNFS4(t, c.acl), Mode: 0o640, UID: ownerUID, GID: ownerGID})
			if err != nil {
				t.Errorf("%s, to %v: %v", c.name, to, err)
				continue
			}
			text, _ := resultText(&res)
			named := slices.ContainsFunc(c.gone, func(who string) bool { return strings.Contains(text, who) })
			if res.Level != aclmap.Conservative || !res.Report.Has(aclmap.PrincipalAmbiguous) || named {
				t.Errorf("%s, to %v: level %v\n%s\n%s", c.name, to, res.Level, text, res.Report)
			}
		}
	}
}

// TestMaskThatOnlyTheModeShows covers the last part of rule K4. A server
// that keeps POSIX ACLs keeps a mask also where its ACL names nobody: one set
// by hand, or left when the last named entry was removed. The entries it
// shows do not have it; the group bits of the mode do. It is put back where
// the mode can be believed, so that a POSIX destination shows the mode of the
// source, and it gives nobody anything. (An independent review found such a
// source carried as mode 0640 and called lossless, beside a source that
// showed 0660.)
func TestMaskThatOnlyTheModeShows(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	const file = "A::OWNER@:rwatTcCy\nA:g:GROUP@:rtcy\nA::EVERYONE@:tcy"
	const dir = "A::OWNER@:rwaDxtTcCy\nA:g:GROUP@:rxtcy\nA::EVERYONE@:tcy"
	const handsDown = "\nA:fdi:OWNER@:rwaDxtTcCy\nA:fdig:GROUP@:rxtcy\nA:fdi:EVERYONE@:tcy"
	const named = "A::OWNER@:rwatTcCy\nA::bob@example.com:rtcy\nA:g:GROUP@:rtcy\nA::EVERYONE@:tcy"
	cases := []struct {
		name, acl string
		isDir     bool
		mode      uint32
		want      string // the access ACL at a POSIX destination
		wantMode  uint32
		level     aclmap.Level
	}{
		{"the mode the entries make", file, false, 0o640, "user::rw-,group::r--,other::---", 0o640, aclmap.Lossless},
		{"a mask that lets the group write and limits nobody", file, false, 0o660, "user::rw-,group::r--,mask::rw-,other::---", 0o660, aclmap.Equivalent},
		{"a mask of everything", file, false, 0o670, "user::rw-,group::r--,mask::rwx,other::---", 0o670, aclmap.Equivalent},
		// Group bits that do not hold what the group is shown to have are
		// not a mask of this ACL, and neither is a mode whose other bits
		// say something else than the entries. Such a mode is not that
		// of the object, and it is not believed.
		{"group bits below the group entry", file, false, 0o600, "user::rw-,group::r--,other::---", 0o640, aclmap.Lossless},
		{"group bits beside the group entry", file, false, 0o620, "user::rw-,group::r--,other::---", 0o640, aclmap.Lossless},
		{"other bits that do not fit", file, false, 0o664, "user::rw-,group::r--,other::---", 0o640, aclmap.Lossless},
		{"owner bits that do not fit", file, false, 0o460, "user::rw-,group::r--,other::---", 0o640, aclmap.Lossless},
		{"no mode", file, false, 0, "user::rw-,group::r--,other::---", 0o640, aclmap.Lossless},
		{"a directory", dir, true, 0o770, "user::rwx,group::r-x,mask::rwx,other::---", 0o770, aclmap.Equivalent},
		// What a directory hands down has no mode to go by. Its own mask
		// is put back all the same.
		{"a directory that hands down", dir + handsDown, true, 0o770, "user::rwx,group::r-x,mask::rwx,other::---", 0o770, aclmap.Equivalent},
		// With a named entry there is a mask anyway. What the server
		// would make of the entries is r--; what it keeps, after a chmod
		// to 0660, is rw-.
		{"a named entry and the mask the entries make", named, false, 0o640, "user::rw-,user:1001:r--,group::r--,mask::r--,other::---", 0o640, aclmap.Equivalent},
		{"a named entry and a mask beyond the entries", named, false, 0o660, "user::rw-,user:1001:r--,group::r--,mask::rw-,other::---", 0o660, aclmap.Equivalent},
		{"a named entry and a mode that is not believed", named, false, 0o620, "user::rw-,user:1001:r--,group::r--,mask::r--,other::---", 0o640, aclmap.Equivalent},
	}
	for _, c := range cases {
		src := aclmap.Source{ACL: mustNFS4(t, c.acl), IsDir: c.isDir, Mode: c.mode, UID: ownerUID, GID: ownerGID}
		res, err := mustTr(t, aclmap.LinuxNFSServer, aclmap.POSIX, w.table, -1).Translate(ctx, src)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got := decodePOSIX(t, res.ACL)
		want, _, err := posixacl.Parse(c.want)
		if err != nil {
			t.Fatal(err)
		}
		_, isMode := want.EquivMode()
		if !slices.Equal(got.Entries, want.Entries) || res.Mode != c.wantMode || res.Level != c.level || res.Report.String() != "" || res.Trivial != (isMode && len(res.DefaultACL) == 0) {
			t.Errorf("%s: mode %04o, trivial %v, level %v, report %q\n%s", c.name, res.Mode, res.Trivial, res.Level, res.Report, posixacl.Format(&got, &posixacl.ACL{}))
		}
		// Nobody gets anything by the mask, and nobody loses anything:
		// every requester is answered as by the ACL the server would
		// make of the entries, which has no mask without a named entry
		// and otherwise one that is all the entries hold.
		var plain posixacl.ACL
		var union posixacl.Perm
		hasNamed := false
		for _, e := range got.Entries {
			switch e.Tag {
			case posixacl.Mask:
				continue
			case posixacl.User, posixacl.Group:
				hasNamed = true
				union |= e.Perm
			case posixacl.GroupObj:
				union |= e.Perm
			}
			plain.Entries = append(plain.Entries, e)
		}
		if hasNamed {
			plain.Entries = append(plain.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: union, ID: posixacl.UndefinedID})
			plain.Sort()
		}
		obj := aclmaptest.Object{OwnerUID: ownerUID, OwnerGID: ownerGID, IsDir: c.isDir}
		for _, r := range []aclmaptest.Requester{{UID: ownerUID, GIDs: []uint32{ownerGID}}, {UID: 1001, GIDs: []uint32{ownerGID}}, {UID: 1001, GIDs: []uint32{2001}}, {UID: 1002, GIDs: []uint32{ownerGID, 2001}}} {
			for want := posixacl.Perm(1); want <= posixacl.All; want++ {
				if with, without := aclmaptest.LinuxAllows(&got, obj, &r, want), aclmaptest.LinuxAllows(&plain, obj, &r, want); with != without {
					t.Errorf("%s: uid %d of groups %v and %v: %v with the mask, %v without", c.name, r.UID, r.GIDs, want, with, without)
				}
			}
		}

		// An entry list has no place for a mask that limits nobody. The
		// mode beside it is the one the entries make, so that a chmod to
		// it gives the group no more than it had, and the level is not
		// lossless where the source showed another mode.
		for _, to := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer} {
			res, err := mustTr(t, aclmap.LinuxNFSServer, to, w.table, -1).Translate(ctx, src)
			if err != nil {
				t.Errorf("%s, to %v: %v", c.name, to, err)
				continue
			}
			wantMode := c.wantMode&^0o070 | uint32(union)<<3
			if res.Mode != wantMode || res.Level != c.level {
				t.Errorf("%s, to %v: mode %04o, level %v, want %04o and %v", c.name, to, res.Mode, res.Level, wantMode, c.level)
			}
		}
	}
}
