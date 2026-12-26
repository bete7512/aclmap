package objmeta_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/aclmaptest"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/objmeta"
	"github.com/bete7512/aclmap/posixacl"
)

var dialects = []objmeta.Dialect{objmeta.S3, objmeta.GCS, objmeta.AzureBlob}

func posixRaw(t testing.TB, text string) (access, def []byte) {
	t.Helper()
	a, d, err := posixacl.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if access, err = posixacl.Append(nil, &a); err != nil {
		t.Fatal(err)
	}
	if len(d.Entries) > 0 {
		if def, err = posixacl.Append(nil, &d); err != nil {
			t.Fatal(err)
		}
	}
	return access, def
}

func nfs4Raw(t testing.TB, text string, flagged bool) []byte {
	t.Helper()
	a, err := nfs4acl.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	a.HasFlags = flagged
	raw, err := nfs4acl.Append(nil, &a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sdRaw(t testing.TB, sddl string) []byte {
	t.Helper()
	sd, err := ntsd.ParseSDDL(sddl)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ntsd.Append(nil, &sd)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const sddl = "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-513)"

// sources is one source of every kind the package carries.
func sources(t testing.TB) map[string]aclmap.Source {
	access, _ := posixRaw(t, "user::rw-\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	dirAccess, dirDefault := posixRaw(t, "user::rwx\ngroup::r-x\ngroup:2001:rwx\nmask::rwx\nother::---\ndefault:user::rwx\ndefault:group::r-x\ndefault:group:2001:rwx\ndefault:mask::rwx\ndefault:other::---")
	n4 := "A::OWNER@:rwatTcCy\nA:g:eng@example.com:rtcy\nA::EVERYONE@:tcy"
	// The same for a directory: its owner may search it and remove what is
	// in it, which is what x and w of a mode stand for there.
	n4dir := "A::OWNER@:rwaxDtTcCy\nA:g:eng@example.com:rxtcy\nA::EVERYONE@:tcy"
	return map[string]aclmap.Source{
		"mode only":          {System: aclmap.POSIX, Mode: 0o640, UID: 1000, GID: 100},
		"mode only, a dir":   {System: aclmap.POSIX, IsDir: true, Mode: 0o750, UID: 1000, GID: 100},
		"posix file":         {System: aclmap.POSIX, ACL: access, Mode: 0o640, UID: 1000, GID: 100},
		"posix dir":          {System: aclmap.POSIX, ACL: dirAccess, DefaultACL: dirDefault, IsDir: true, Mode: 0o770, UID: 1000, GID: 100},
		"posix default only": {System: aclmap.POSIX, DefaultACL: dirDefault, IsDir: true, Mode: 0o750, UID: 0, GID: 0},
		"nfs4":               {System: aclmap.NFSv4, ACL: nfs4Raw(t, n4, false), Mode: 0o640, UID: 1000, GID: 100},
		"nfs4 without ACL":   {System: aclmap.NFSv4, Mode: 0o600, UID: 1000, GID: 100},
		"nfs4.1":             {System: aclmap.NFSv41, ACL: nfs4Raw(t, n4dir, true), IsDir: true, Mode: 0o750, UID: 1000, GID: 100},
		"nfs4 from a server that keeps POSIX ACLs": {System: aclmap.LinuxNFSServer, ACL: nfs4Raw(t, n4, false), Mode: 0o640, UID: 1000, GID: 100},
		"security descriptor":                      {System: aclmap.SMB, ACL: sdRaw(t, sddl)},
	}
}

func sameSource(a, b aclmap.Source) bool {
	return a.System == b.System &&
		bytes.Equal(a.ACL, b.ACL) && bytes.Equal(a.DefaultACL, b.DefaultACL) &&
		a.IsDir == b.IsDir && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID
}

// size is what a store counts for a set of metadata, in the most cautious
// reading: every key with the prefix it travels under.
func size(md map[string]string, prefix string) int {
	n := 0
	for k, v := range md {
		n += len(prefix) + len(k) + len(v)
	}
	return n
}

// Rule O3: what went in comes out, for every kind of source and dialect.
func TestRoundTrip(t *testing.T) {
	for _, d := range dialects {
		for name, src := range sources(t) {
			o := &objmeta.Options{Dialect: d}
			md := map[string]string{"content-language": "en"}
			side, err := objmeta.Encode(md, &src, o)
			if err != nil {
				t.Errorf("%v, %s: %v", d, name, err)
				continue
			}
			if side != nil {
				t.Errorf("%v, %s: a small ACL went into a sidecar", d, name)
			}
			if md["content-language"] != "en" {
				t.Errorf("%v, %s: a key of the caller was touched", d, name)
			}
			rec, err := objmeta.Decode(md, o)
			if err != nil {
				t.Errorf("%v, %s: %v\n%v", d, name, err, md)
				continue
			}
			got, err := rec.Source(nil)
			if err != nil {
				t.Errorf("%v, %s: %v\n%v", d, name, err, md)
				continue
			}
			want := src
			if len(src.ACL) == 0 && len(src.DefaultACL) == 0 {
				// Without an ACL there is the mode, and a mode has no
				// model of its own.
				want.System.Model = aclmap.POSIXACL
			}
			if !sameSource(got, want) {
				t.Errorf("%v, %s:\n got %+v\nwant %+v", d, name, got, want)
			}
			if rec.Stale || rec.HasACL != (len(src.ACL)+len(src.DefaultACL) > 0) || rec.IsDir != src.IsDir {
				t.Errorf("%v, %s: record %+v", d, name, rec)
			}
			// What the keys show is safe to apply on its own: the mode
			// where the ACL says no more than that, and the bits of the
			// owner for a POSIX access ACL and for an NFSv4 ACL that
			// names somebody.
			shows := src.Mode
			if len(src.ACL) > 0 {
				shows &= 0o700
			}
			if src.System.Model != aclmap.SecurityDescriptor && (!rec.HasOwner || !rec.HasGroup || !rec.HasMode || rec.UID != src.UID || rec.GID != src.GID || rec.Mode != shows) {
				t.Errorf("%v, %s: record %+v, want mode %04o", d, name, rec, shows)
			}
			if only, err := rec.ModeOnly(); src.System.Model != aclmap.SecurityDescriptor && (err != nil || only.Mode != shows || only.UID != src.UID || len(only.ACL) != 0) {
				t.Errorf("%v, %s: by the keys alone: %+v, %v", d, name, only, err)
			}
		}
	}
}

// Rule O8: the mode in the keys of the store is one that is safe on its own.
func TestTheModeTheKeysShow(t *testing.T) {
	access, def := posixRaw(t, "user::rw-\nuser:1001:rw-\ngroup::---\nmask::rw-\nother::r--\ndefault:user::rwx\ndefault:group::r-x\ndefault:other::---")
	held, _ := posixRaw(t, "user::rwx\nuser:1001:---\ngroup::r-x\nmask::r-x\nother::r-x")
	ownerReads, _ := posixRaw(t, "user::r--\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	cases := []struct {
		name string
		src  aclmap.Source
		key  string
	}{
		// The mask is where the bits of the group are. The owning group
		// has nothing in this ACL.
		{"a POSIX ACL", aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o664, UID: 1000, GID: 100}, "0100600"},
		// Everyone else may read, and one user may not.
		{"a POSIX ACL that holds one user back", aclmap.Source{System: aclmap.POSIX, ACL: held, Mode: 0o755, UID: 1000, GID: 100}, "0100700"},
		{"a mode", aclmap.Source{System: aclmap.POSIX, Mode: 0o664, UID: 1000, GID: 100}, "0100664"},
		// A default ACL is about what is created in the directory, and
		// the mode of the directory is all there is to say about it.
		{"a default ACL alone", aclmap.Source{System: aclmap.POSIX, DefaultACL: def, IsDir: true, Mode: 0o2775, UID: 1000, GID: 100}, "0042775"},
		{"a sticky directory with an ACL", aclmap.Source{System: aclmap.POSIX, ACL: held, IsDir: true, Mode: 0o1755, UID: 1000, GID: 100}, "0041700"},
		// An NFSv4 ACL that only allows things to the three roles is
		// what a mode is.
		{"NFSv4, the roles only", aclmap.Source{System: aclmap.NFSv4, ACL: nfs4Raw(t, "A::OWNER@:rwatTcCy\nA:g:GROUP@:rtcy\nA::EVERYONE@:rtcy", false), Mode: 0o644, UID: 1000, GID: 100}, "0100644"},
		{"NFSv4.1, the roles only", aclmap.Source{System: aclmap.NFSv41, ACL: nfs4Raw(t, "A::OWNER@:rwaxDtTcCy\nA::GROUP@:rxtcy\nA::EVERYONE@:tcy", true), IsDir: true, Mode: 0o750, UID: 1000, GID: 100}, "0040750"},
		{"NFSv4, and what new objects inherit", aclmap.Source{System: aclmap.NFSv4, ACL: nfs4Raw(t, "A::OWNER@:rwaxDtTcCy\nA::EVERYONE@:rxtcy\nA:fdig:eng@example.com:rwaxDtcy\nU:fdi:EVERYONE@:r", false), IsDir: true, Mode: 0o755, UID: 1000, GID: 100}, "0040755"},
		{"NFSv4, a deny", aclmap.Source{System: aclmap.NFSv4, ACL: nfs4Raw(t, "A::OWNER@:rwatTcCy\nD:g:GROUP@:r\nA::EVERYONE@:rtcy", false), Mode: 0o604, UID: 1000, GID: 100}, "0100600"},
		{"NFSv4, a name", aclmap.Source{System: aclmap.NFSv4, ACL: nfs4Raw(t, "A::OWNER@:rwatTcCy\nA::bob@example.com:rwatcy\nA::EVERYONE@:rtcy", false), Mode: 0o644, UID: 1000, GID: 100}, "0100600"},
		{"NFSv4, another role", aclmap.Source{System: aclmap.NFSv4, ACL: nfs4Raw(t, "A::OWNER@:rwatTcCy\nA::AUTHENTICATED@:rtcy", false), Mode: 0o600, UID: 1000, GID: 100}, "0100600"},
		// Nothing can be read from it, so nothing says what the owner
		// has. (The owner's bits of the mode were shown.)
		{"NFSv4, not an ACL", aclmap.Source{System: aclmap.NFSv4, ACL: []byte{1, 2, 3}, Mode: 0o666, UID: 1000, GID: 100}, "0100000"},
		{"POSIX, not an ACL", aclmap.Source{System: aclmap.POSIX, ACL: []byte{1, 2, 3}, Mode: 0o666, UID: 1000, GID: 100}, "0100000"},
		// The owner's bits are those of the owner's entry, whatever the
		// mode beside it says.
		{"a POSIX ACL beside a mode that shows more", aclmap.Source{System: aclmap.POSIX, ACL: ownerReads, Mode: 0o740, UID: 1000, GID: 100}, "0100400"},
		{"the Linux NFS server, a name", aclmap.Source{System: aclmap.LinuxNFSServer, ACL: nfs4Raw(t, "A::OWNER@:rwatTcCy\nA::bob@example.com:rwatcy\nA:g:GROUP@:tcy\nA::EVERYONE@:rtcy", false), Mode: 0o664, UID: 1000, GID: 100}, "0100600"},
	}
	for _, c := range cases {
		md := map[string]string{}
		side, err := objmeta.Encode(md, &c.src, nil)
		if err != nil || side != nil {
			t.Fatalf("%s: %v, %v", c.name, err, side)
		}
		if md["file-permissions"] != c.key || md["file-owner"] != "1000" || md["file-group"] != "100" {
			t.Errorf("%s: the keys show %v, want the mode %s", c.name, md, c.key)
		}
		rec, err := objmeta.Decode(md, nil)
		if err != nil || rec.Stale {
			t.Fatalf("%s: %v, %+v", c.name, err, rec)
		}
		// The record has what the source had.
		if got, err := rec.Source(nil); err != nil || !sameSource(got, c.src) {
			t.Errorf("%s: %v\n got %+v\nwant %+v", c.name, err, got, c.src)
		}
		// And nobody gets more by the keys than by the ACL: translated
		// for a file system with POSIX ACLs, the mode the keys show gives
		// the group and everyone else no bit that the ACL does not give
		// every one of them.
		only, err := rec.ModeOnly()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.src.System.Model == aclmap.POSIXACL && len(c.src.ACL) > 0 {
			var a posixacl.ACL
			if err := posixacl.Decode(&a, c.src.ACL); err != nil {
				// Nothing to hold the keys against, and they must
				// show nothing then.
				if only.Mode&0o777 != 0 {
					t.Errorf("%s: by the keys alone the mode is %04o, and the ACL cannot be read", c.name, only.Mode)
				}
				continue
			}
			least := uint32(0o7)
			for _, e := range a.Entries {
				if e.Tag != posixacl.UserObj && e.Tag != posixacl.Mask {
					least &= uint32(e.Perm)
				}
			}
			if only.Mode&0o070>>3&^least != 0 || only.Mode&0o007&^least != 0 {
				t.Errorf("%s: by the keys alone the mode is %04o, and somebody in the ACL has only %o", c.name, only.Mode, least)
			}
		}
	}

	// Options.Baseline replaces what the keys show, for any source, and
	// the record keeps what the source had.
	src := cases[0].src
	md := map[string]string{}
	o := &objmeta.Options{Baseline: &objmeta.Baseline{UID: 500, GID: 600, Mode: 0o640}}
	if _, err := objmeta.Encode(md, &src, o); err != nil || md["file-permissions"] != "0100640" || md["file-owner"] != "500" || md["file-group"] != "600" {
		t.Fatalf("%v, %v", err, md)
	}
	rec, err := objmeta.Decode(md, nil)
	if err != nil || rec.Stale || rec.UID != 500 || rec.GID != 600 || rec.Mode != 0o640 {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || !sameSource(got, src) {
		t.Errorf("%v, %+v", err, got)
	}
	if only, err := rec.ModeOnly(); err != nil || only.Mode != 0o640 || only.UID != 500 || only.GID != 600 {
		t.Errorf("%v, %+v", err, only)
	}
	// The same for a source without an ACL: a stamp keeps the truth.
	plain := aclmap.Source{System: aclmap.POSIX, Mode: 0o664, UID: 1000, GID: 100}
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &plain, o); err != nil || md["file-permissions"] != "0100640" || md["aclmap-acl"] == "" {
		t.Fatalf("%v, %v", err, md)
	}
	if rec, err = objmeta.Decode(md, nil); err != nil || rec.Stale || rec.HasACL || rec.Mode != 0o640 {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || !sameSource(got, plain) {
		t.Errorf("%v, %+v", err, got)
	}
	md["file-owner"] = "7"
	if rec, err = objmeta.Decode(md, nil); err != nil || !rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
	if _, err := rec.Source(nil); !errors.Is(err, objmeta.ErrStale) {
		t.Errorf("got %v", err)
	}
	// A baseline that says what the source says anyway adds nothing.
	md = map[string]string{}
	same := &objmeta.Options{Baseline: &objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o664}}
	if _, err := objmeta.Encode(md, &plain, same); err != nil || len(md) != 3 {
		t.Errorf("%v, %v", err, md)
	}
	if _, err := objmeta.Encode(md, &plain, &objmeta.Options{Baseline: &objmeta.Baseline{Mode: 0o100644}}); !errors.Is(err, aclmap.ErrInvalid) {
		t.Errorf("a baseline with the bits of a file type: %v", err)
	}
}

// BaselineFor: what to show for a source that has no mode of its own.
func TestBaselineFor(t *testing.T) {
	ids, err := idmap.ParseTable(strings.NewReader("u1000 alice@example.com S-1-5-21-1-2-3-1000\ng100 staff@example.com S-1-5-21-1-2-3-513\ng2001 eng@example.com S-1-5-21-1-2-3-2001"))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.POSIX, Resolver: ids})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		sddl string
		want objmeta.Baseline
	}{
		// Owner, group and everyone: a mode says it all.
		{"O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-513)(A;;0x1200a9;;;WD)", objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o755}},
		// A third party: the mode of the result has the mask in its group
		// bits, and the keys get the bits of the owner.
		{"O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-513)(A;;0x1301bf;;;S-1-5-21-1-2-3-2001)", objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o700}},
	} {
		sd := aclmap.Source{ACL: sdRaw(t, c.sddl)}
		res, err := tr.Translate(context.Background(), sd)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := objmeta.BaselineFor(&res)
		if !ok || got != c.want {
			t.Errorf("%s: %+v, %v; the result has mode %04o, trivial %v", c.sddl, got, ok, res.Mode, res.Trivial)
		}
		// With it the keys are written, and the descriptor comes back.
		sd.System = aclmap.SMB
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &sd, &objmeta.Options{Baseline: &got}); err != nil || md["file-owner"] != "1000" {
			t.Fatalf("%v, %v", err, md)
		}
		rec, err := objmeta.Decode(md, nil)
		if err != nil || rec.Stale || rec.Mode != c.want.Mode {
			t.Fatalf("%v, %+v", err, rec)
		}
		if back, err := rec.Source(nil); err != nil || !sameSource(back, sd) {
			t.Errorf("%v, %+v", err, back)
		}
	}
	// A result that says nothing about an owner, or is not for POSIX ACLs.
	if _, ok := objmeta.BaselineFor(nil); ok {
		t.Error("nil")
	}
	if _, ok := objmeta.BaselineFor(&aclmap.Result{System: aclmap.POSIX, Mode: 0o644, Trivial: true}); ok {
		t.Error("no owner")
	}
	if _, ok := objmeta.BaselineFor(&aclmap.Result{System: aclmap.NFSv4, Mode: 0o644, HasOwner: true, HasGroup: true}); ok {
		t.Error("an NFSv4 result")
	}
}

// Rule O1: the three keys other tools read, in their spelling.
func TestBaselineKeys(t *testing.T) {
	file := aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 1000, GID: 100}
	dir := aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o2750, UID: 0, GID: 4000000000}
	cases := []struct {
		d       objmeta.Dialect
		src     *aclmap.Source
		special bool
		want    map[string]string
	}{
		{objmeta.S3, &file, false, map[string]string{"file-owner": "1000", "file-group": "100", "file-permissions": "0100640"}},
		// The set-group-id bit of a directory goes along whatever the
		// options say (rule G1).
		{objmeta.S3, &dir, false, map[string]string{"file-owner": "0", "file-group": "4000000000", "file-permissions": "0042750"}},
		{objmeta.S3, &dir, true, map[string]string{"file-owner": "0", "file-group": "4000000000", "file-permissions": "0042750"}},
		{objmeta.GCS, &file, false, map[string]string{"goog-reserved-posix-uid": "1000", "goog-reserved-posix-gid": "100", "goog-reserved-posix-mode": "640"}},
		{objmeta.AzureBlob, &file, false, map[string]string{"posix_owner": "1000", "posix_group": "100", "permissions": "33184"}},
		{objmeta.AzureBlob, &dir, true, map[string]string{"posix_owner": "0", "posix_group": "4000000000", "permissions": "17896"}},
	}
	for _, c := range cases {
		md := map[string]string{}
		if _, err := objmeta.Encode(md, c.src, &objmeta.Options{Dialect: c.d, SpecialBits: c.special}); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(md, c.want) {
			t.Errorf("%v: got %v, want %v", c.d, md, c.want)
		}
	}
	// Three digits say neither "directory" nor "set-group-id", so on GCS a
	// directory gets a stamp that does, and so does a file with special
	// bits when they are asked for.
	for _, special := range []bool{false, true} {
		o := &objmeta.Options{Dialect: objmeta.GCS, SpecialBits: special}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &dir, o); err != nil || len(md) != 4 || md["goog-reserved-posix-mode"] != "750" || md["goog-reserved-posix-gid"] != "4000000000" || md["aclmap-acl"] == "" {
			t.Fatalf("%v, %v", err, md)
		}
		want := uint32(0o2750)
		rec, err := objmeta.Decode(md, o)
		if err != nil || !rec.IsDir || rec.HasACL || rec.Stale || rec.Mode != want {
			t.Fatalf("special %v: %v, %+v", special, err, rec)
		}
		if got, err := rec.Source(nil); err != nil || !got.IsDir || got.Mode != want || got.GID != 4000000000 || len(got.ACL) != 0 {
			t.Errorf("special %v: %v, %+v", special, err, got)
		}
		// A chmod by another tool since: the keys count for what they
		// can say. It is still a directory, and it still gives its group
		// to what is created in it: three digits say nothing of either.
		md["goog-reserved-posix-mode"] = "700"
		if rec, err = objmeta.Decode(md, o); err != nil || !rec.IsDir || rec.Mode != 0o2700 || rec.Stale {
			t.Errorf("special %v, after a chmod: %v, %+v", special, err, rec)
		}
	}
	setuid := aclmap.Source{System: aclmap.POSIX, Mode: 0o4755, UID: 0, GID: 0}
	md := map[string]string{}
	if _, err := objmeta.Encode(md, &setuid, &objmeta.Options{Dialect: objmeta.GCS}); err != nil || len(md) != 3 {
		t.Errorf("%v, %v", err, md)
	}
	if _, err := objmeta.Encode(md, &setuid, &objmeta.Options{Dialect: objmeta.GCS, SpecialBits: true}); err != nil || len(md) != 4 {
		t.Errorf("%v, %v", err, md)
	}
	if rec, err := objmeta.Decode(md, &objmeta.Options{Dialect: objmeta.GCS}); err != nil || rec.Mode != 0o755 || rec.IsDir {
		t.Errorf("%v, %+v", err, rec)
	}
	if rec, err := objmeta.Decode(md, &objmeta.Options{Dialect: objmeta.GCS, SpecialBits: true}); err != nil || rec.Mode != 0o4755 {
		t.Errorf("%v, %+v", err, rec)
	}

	// A mode of no permissions at all is still three digits.
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &aclmap.Source{System: aclmap.POSIX, UID: 1, GID: 1}, &objmeta.Options{Dialect: objmeta.GCS}); err != nil || md["goog-reserved-posix-mode"] != "000" {
		t.Errorf("%v, %v", err, md)
	}
	// nil options are the S3 dialect.
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &file, nil); err != nil || md["file-permissions"] != "0100640" {
		t.Errorf("%v, %v", err, md)
	}

	// A security descriptor has no owner id and no mode. The keys are
	// written only when the caller supplies them.
	sd := aclmap.Source{System: aclmap.SMB, ACL: sdRaw(t, sddl)}
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &sd, nil); err != nil || len(md) != 1 || md["aclmap-acl"] == "" {
		t.Errorf("%v, %v", err, md)
	}
	md = map[string]string{}
	base := &objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o4640}
	if _, err := objmeta.Encode(md, &sd, &objmeta.Options{Baseline: base}); err != nil || md["file-owner"] != "1000" || md["file-group"] != "100" || md["file-permissions"] != "0100640" {
		t.Errorf("%v, %v", err, md)
	}
	rec, err := objmeta.Decode(md, nil)
	if err != nil || rec.Stale || !rec.HasACL || rec.UID != 1000 || rec.Mode != 0o640 {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || !sameSource(got, sd) {
		t.Errorf("%v, %+v", err, got)
	}
	// The same with a descriptor too large for the metadata.
	var large ntsd.SD
	if large, err = ntsd.ParseSDDL(sddl); err != nil {
		t.Fatal(err)
	}
	for len(large.DACL.ACEs) < 80 {
		large.DACL.ACEs = append(large.DACL.ACEs, large.DACL.ACEs[0])
	}
	largeRaw, err := ntsd.Append(nil, &large)
	if err != nil {
		t.Fatal(err)
	}
	bigSD := aclmap.Source{System: aclmap.SMB, ACL: largeRaw, IsDir: true}
	mdBig := map[string]string{}
	side, err := objmeta.Encode(mdBig, &bigSD, &objmeta.Options{Baseline: base})
	if err != nil || side == nil || mdBig["file-permissions"] != "0040640" {
		t.Fatalf("%v, %v, %v", err, side, mdBig)
	}
	if rec, err = objmeta.Decode(mdBig, nil); err != nil || rec.Stale || rec.SidecarKey != side.Key || !rec.IsDir {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(side.Body); err != nil || !sameSource(got, bigSD) {
		t.Errorf("%v, %+v", err, got)
	}

	// Changing the keys later is a change like any other (rule O5): what
	// the object shows no longer goes with the descriptor, and Source does
	// not choose between them.
	for name, change := range map[string][2]string{
		"a chmod": {"file-permissions", "0100600"},
		"a chown": {"file-owner", "7"},
		"a chgrp": {"file-group", "7"},
	} {
		changed := maps.Clone(md)
		changed[change[0]] = change[1]
		if rec, err = objmeta.Decode(changed, nil); err != nil || !rec.Stale {
			t.Fatalf("%s: %v, %+v", name, err, rec)
		}
		if _, err := rec.Source(nil); !errors.Is(err, objmeta.ErrStale) {
			t.Errorf("%s: %v", name, err)
		}
		rec.Stale = false
		if got, err := rec.Source(nil); err != nil || !sameSource(got, sd) {
			t.Errorf("%s: %v, %+v", name, err, got)
		}
	}
	mdBig["file-permissions"] = "0040700"
	if rec, err = objmeta.Decode(mdBig, nil); err != nil || !rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
	if _, err := rec.Source(side.Body); !errors.Is(err, objmeta.ErrStale) {
		t.Errorf("got %v", err)
	}
	// So are keys on an object whose descriptor was recorded without any.
	bare := map[string]string{}
	if _, err := objmeta.Encode(bare, &sd, nil); err != nil {
		t.Fatal(err)
	}
	if rec, err = objmeta.Decode(bare, nil); err != nil || rec.Stale || rec.HasMode || rec.HasOwner {
		t.Fatalf("%v, %+v", err, rec)
	}
	if _, err := rec.ModeOnly(); !errors.Is(err, objmeta.ErrNoRecord) {
		t.Errorf("a descriptor alone, by the keys: %v", err)
	}
	bare["file-permissions"] = "0100666"
	if rec, err = objmeta.Decode(bare, nil); err != nil || !rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
	// A baseline of root, root and no permission at all is one too.
	zero := map[string]string{}
	if _, err := objmeta.Encode(zero, &sd, &objmeta.Options{Baseline: &objmeta.Baseline{}}); err != nil || zero["file-permissions"] != "0100000" || zero["file-owner"] != "0" {
		t.Fatalf("%v, %v", err, zero)
	}
	if rec, err = objmeta.Decode(zero, nil); err != nil || rec.Stale || !rec.HasMode || rec.Mode != 0 {
		t.Fatalf("%v, %+v", err, rec)
	}
	zero["file-owner"] = "1"
	if rec, err = objmeta.Decode(zero, nil); err != nil || !rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
}

// Rule O2: inline while it fits, a sidecar named by the digest when not, and
// never more than the limit.
func TestLimitAndSidecar(t *testing.T) {
	prefixes := map[string]string{"s3": "x-amz-meta-", "gcs": "x-goog-meta-", "azure-blob": "x-ms-meta-"}
	limits := map[string]int{"s3": 2000, "gcs": 8192, "azure-blob": 8000}
	for _, d := range dialects {
		o := &objmeta.Options{Dialect: d}
		wentOut := false
		for n := 1; n <= 7000; n += 13 {
			src := aclmap.Source{System: aclmap.NFSv4, ACL: bytes.Repeat([]byte{byte(n)}, n), Mode: 0o640, UID: 1000, GID: 100}
			md := map[string]string{"mtime": "1766500000"}
			side, err := objmeta.Encode(md, &src, o)
			if err != nil {
				t.Fatalf("%v, %d bytes: %v", d, n, err)
			}
			if got := size(md, prefixes[d.String()]); got > limits[d.String()] {
				t.Fatalf("%v, %d bytes: the metadata takes %d bytes, the limit is %d", d, n, got, limits[d.String()])
			}
			if side == nil && wentOut {
				t.Fatalf("%v: %d bytes are inline, and a smaller ACL was not", d, n)
			}
			rec, err := objmeta.Decode(md, o)
			if err != nil {
				t.Fatalf("%v, %d bytes: %v", d, n, err)
			}
			var body []byte
			if side != nil {
				wentOut = true
				sum := sha256.Sum256(side.Body)
				if side.Key != ".aclmap/"+hex.EncodeToString(sum[:]) || rec.SidecarKey != side.Key {
					t.Fatalf("%v, %d bytes: sidecar %q, record names %q", d, n, side.Key, rec.SidecarKey)
				}
				body = side.Body
			} else if rec.SidecarKey != "" {
				t.Fatalf("%v, %d bytes: no sidecar was made, and the record names one", d, n)
			}
			got, err := rec.Source(body)
			if err != nil || !sameSource(got, src) {
				t.Fatalf("%v, %d bytes: %v", d, n, err)
			}
		}
		if !wentOut && d.String() == "s3" {
			t.Errorf("%v: no ACL was large enough for a sidecar", d)
		}
	}

	// The same ACL on two objects is one sidecar, whoever owns them.
	raw := bytes.Repeat([]byte("acl "), 600)
	a := aclmap.Source{System: aclmap.NFSv4, ACL: raw, Mode: 0o640, UID: 1000, GID: 100}
	b := aclmap.Source{System: aclmap.NFSv4, ACL: raw, Mode: 0o600, UID: 1001, GID: 2001, IsDir: true}
	mdA, mdB := map[string]string{}, map[string]string{}
	sideA, errA := objmeta.Encode(mdA, &a, &objmeta.Options{SidecarPrefix: "meta/acl-"})
	sideB, errB := objmeta.Encode(mdB, &b, &objmeta.Options{SidecarPrefix: "meta/acl-"})
	if errA != nil || errB != nil || sideA == nil || sideB == nil {
		t.Fatal(errA, errB, sideA, sideB)
	}
	if sideA.Key != sideB.Key || !bytes.Equal(sideA.Body, sideB.Body) || !strings.HasPrefix(sideA.Key, "meta/acl-") {
		t.Errorf("sidecars %q and %q", sideA.Key, sideB.Key)
	}
	if mdA["aclmap-ref"] == mdB["aclmap-ref"] || mdA["aclmap-acl"] != "" {
		t.Errorf("the references: %v, %v", mdA, mdB)
	}
	recB, err := objmeta.Decode(mdB, &objmeta.Options{SidecarPrefix: "meta/acl-"})
	if err != nil || recB.SidecarKey != sideB.Key || !recB.IsDir {
		t.Fatalf("%v, %+v", err, recB)
	}
	if got, err := recB.Source(sideA.Body); err != nil || !sameSource(got, b) {
		t.Errorf("%v, %+v", err, got)
	}

	// Rule O4: a sidecar must be the one that was recorded.
	if _, err := recB.Source(nil); !errors.Is(err, objmeta.ErrInvalid) {
		t.Errorf("without the sidecar: %v", err)
	}
	if _, err := recB.Source([]byte{}); !errors.Is(err, objmeta.ErrInvalid) {
		t.Errorf("with an empty sidecar: %v", err)
	}
	other := bytes.Clone(sideA.Body)
	other[len(other)-1] ^= 1
	if _, err := recB.Source(other); !errors.Is(err, objmeta.ErrInvalid) {
		t.Errorf("with another sidecar: %v", err)
	}

	// The caller's own keys count. When nothing fits, nothing is written.
	full := map[string]string{"notes": strings.Repeat("n", 1900)}
	before := maps.Clone(full)
	if _, err := objmeta.Encode(full, &a, nil); !errors.Is(err, objmeta.ErrNoRoom) || !maps.Equal(full, before) {
		t.Errorf("%v, %d keys", err, len(full))
	}
	if _, err := objmeta.Encode(full, &aclmap.Source{System: aclmap.POSIX, Mode: 0o600, UID: 1, GID: 1}, &objmeta.Options{Limit: 1900}); !errors.Is(err, objmeta.ErrNoRoom) || !maps.Equal(full, before) {
		t.Errorf("%v, %d keys", err, len(full))
	}
	// A larger limit, for a store that has one.
	big := map[string]string{}
	if side, err := objmeta.Encode(big, &a, &objmeta.Options{Limit: 1 << 16}); err != nil || side != nil || big["aclmap-acl"] == "" {
		t.Errorf("%v, %v", err, side)
	}
}

// Writing again replaces the record of before and nothing else.
func TestEncodeReplaces(t *testing.T) {
	access, _ := posixRaw(t, "user::rw-\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	withACL := aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o640, UID: 1000, GID: 100}
	plain := aclmap.Source{System: aclmap.POSIX, Mode: 0o600, UID: 1001, GID: 100}
	md := map[string]string{"X-Amz-Meta-Thing": "kept", "File-Owner": "55", "ACLMAP-REF": "old", "aclmap-acl": "older"}
	if _, err := objmeta.Encode(md, &withACL, nil); err != nil {
		t.Fatal(err)
	}
	if len(md) != 5 || md["X-Amz-Meta-Thing"] != "kept" || md["file-owner"] != "1000" || md["aclmap-acl"] == "older" {
		t.Errorf("after the first: %v", md)
	}
	if _, err := objmeta.Encode(md, &plain, nil); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"X-Amz-Meta-Thing": "kept", "file-owner": "1001", "file-group": "100", "file-permissions": "0100600"}
	if !maps.Equal(md, want) {
		t.Errorf("after the second: %v", md)
	}
}

// Stores and their clients hand the names back in the case they like.
func TestKeyCase(t *testing.T) {
	access, _ := posixRaw(t, "user::rw-\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	src := aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o640, UID: 1000, GID: 100}
	md := map[string]string{}
	if _, err := objmeta.Encode(md, &src, nil); err != nil {
		t.Fatal(err)
	}
	shouted := map[string]string{}
	for k, v := range md {
		shouted[strings.ToUpper(k[:1])+k[1:5]+strings.ToUpper(k[5:6])+k[6:]] = v
	}
	rec, err := objmeta.Decode(shouted, nil)
	if err != nil {
		t.Fatalf("%v\n%v", err, shouted)
	}
	if got, err := rec.Source(nil); err != nil || !sameSource(got, src) {
		t.Errorf("%v, %+v", err, got)
	}
	shouted["FILE-OWNER"] = "0"
	if _, err := objmeta.Decode(shouted, nil); !errors.Is(err, objmeta.ErrInvalid) {
		t.Errorf("the same key twice: %v", err)
	}
}

// Rule O4: the special bits are a decision of the reader.
func TestSpecialBits(t *testing.T) {
	access, _ := posixRaw(t, "user::rwx\nuser:1001:r-x\ngroup::r-x\nmask::r-x\nother::---")
	src := aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o6750, UID: 0, GID: 0}
	keep := &objmeta.Options{SpecialBits: true}

	// Not written unless asked. The key shows the bits of the owner,
	// since the source has an ACL, and the record the mode it had.
	md := map[string]string{}
	if _, err := objmeta.Encode(md, &src, nil); err != nil || md["file-permissions"] != "0100700" {
		t.Fatalf("%v, %v", err, md)
	}
	for _, o := range []*objmeta.Options{nil, keep} {
		rec, err := objmeta.Decode(md, o)
		if err != nil || rec.Mode != 0o700 {
			t.Fatalf("%v, %+v", err, rec)
		}
		if got, err := rec.Source(nil); err != nil || got.Mode != 0o750 {
			t.Errorf("%v, mode %o", err, got.Mode)
		}
	}

	// Written when asked, and handed out only when asked again. The key
	// shows no bit for the group, and so not the set-group-id bit either:
	// without the execute bit of the group it would say something else
	// than "runs with its group". The record has it.
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &src, keep); err != nil || md["file-permissions"] != "0104700" {
		t.Fatalf("%v, %v", err, md)
	}
	rec, err := objmeta.Decode(md, nil)
	if err != nil || rec.Mode != 0o700 || rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || got.Mode != 0o750 {
		t.Errorf("%v, mode %o", err, got.Mode)
	}
	if rec, err = objmeta.Decode(md, keep); err != nil || rec.Mode != 0o4700 || rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || got.Mode != 0o6750 {
		t.Errorf("%v, mode %o", err, got.Mode)
	}
	// A set-group-id file whose group may not run it is shown as it is:
	// nothing was taken from the mode, so nothing changes what the bit
	// says.
	locks := aclmap.Source{System: aclmap.POSIX, Mode: 0o2640, UID: 0, GID: 0}
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &locks, keep); err != nil || md["file-permissions"] != "0102640" {
		t.Fatalf("%v, %v", err, md)
	}
	// Somebody else's set-user-id bit on an object without a record: no
	// Encode ever asked for it, and whoever can write the object can write
	// the key. It is not handed out, whatever the reader asks for.
	for _, foreign := range []map[string]string{
		{"file-owner": "0", "file-group": "0", "file-permissions": "0104755"},
		{"file-owner": "0", "file-group": "0", "file-permissions": "0106755"},
		{"file-owner": "0", "file-group": "0", "file-permissions": "0107755"},
	} {
		for _, o := range []*objmeta.Options{nil, keep} {
			rec, err = objmeta.Decode(foreign, o)
			if err != nil || rec.Mode != 0o755 {
				t.Errorf("%v: %v, %+v", foreign, err, rec)
			}
			if got, err := rec.Source(nil); err != nil || got.Mode != 0o755 || got.UID != 0 {
				t.Errorf("%v: %v, %+v", foreign, err, got)
			}
		}
	}
	// A file without an ACL keeps them through a record of its own, which
	// Encode writes when it is asked to keep them.
	plain := aclmap.Source{System: aclmap.POSIX, Mode: 0o4755, UID: 0, GID: 0}
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &plain, nil); err != nil || len(md) != 3 || md["file-permissions"] != "0100755" {
		t.Fatalf("%v, %v", err, md)
	}
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &plain, keep); err != nil || len(md) != 4 || md["file-permissions"] != "0104755" {
		t.Fatalf("%v, %v", err, md)
	}
	if rec, err = objmeta.Decode(md, keep); err != nil || rec.Mode != 0o4755 || rec.Stale || rec.HasACL {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || got.Mode != 0o4755 {
		t.Errorf("%v, mode %o", err, got.Mode)
	}
	if rec, err = objmeta.Decode(md, nil); err != nil || rec.Mode != 0o755 {
		t.Fatalf("%v, %+v", err, rec)
	}
	// With the key changed since, the record vouches for nothing.
	md["file-permissions"] = "0106755"
	if rec, err = objmeta.Decode(md, keep); err != nil || rec.Mode != 0o755 || rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || got.Mode != 0o755 {
		t.Errorf("%v, mode %o", err, got.Mode)
	}
}

// The sticky bit of a directory only limits who may remove what, and its
// set-group-id bit says whose group new objects get. Both are kept in every
// dialect whatever the options say, so that a directory restored from a
// bucket is the one its ACL was written for (rules S8 and G1). The same bits
// of a file need the option.
func TestStickyDirectory(t *testing.T) {
	keep := &objmeta.Options{SpecialBits: true}
	access, _ := posixRaw(t, "user::rwx\ngroup::rwx\ngroup:2001:rwx\nmask::rwx\nother::rwx")
	for _, d := range []objmeta.Dialect{objmeta.S3, objmeta.GCS, objmeta.AzureBlob} {
		for _, raw := range [][]byte{nil, access} {
			name := fmt.Sprintf("%v, %d bytes of ACL", d, len(raw))
			dir := aclmap.Source{System: aclmap.POSIX, ACL: raw, IsDir: true, Mode: 0o3777, UID: 1000, GID: 100}
			file := dir
			file.IsDir = false
			for _, c := range []struct {
				src       aclmap.Source
				write     *objmeta.Options
				read      *objmeta.Options
				mode      uint32 // what Source returns
				recordHas uint32 // what the record holds
			}{
				{dir, nil, nil, 0o3777, 0o3777},
				{dir, nil, keep, 0o3777, 0o3777},
				{dir, keep, nil, 0o3777, 0o3777},
				{dir, keep, keep, 0o3777, 0o3777},
				{file, nil, nil, 0o777, 0o777},
				{file, keep, nil, 0o777, 0o3777},
				{file, keep, keep, 0o3777, 0o3777},
			} {
				write, read := objmeta.Options{Dialect: d}, objmeta.Options{Dialect: d}
				if c.write != nil {
					write.SpecialBits = true
				}
				if c.read != nil {
					read.SpecialBits = true
				}
				// With an ACL the keys show the bits of the owner, and
				// the special bits with them, but for the set-group-id
				// bit of a file whose group no longer has its x.
				shows := func(mode uint32) uint32 {
					switch {
					case raw != nil && !c.src.IsDir:
						return mode & 0o5700
					case raw != nil:
						return mode & 0o7700
					case c.src.IsDir && d == objmeta.GCS:
						// Three digits cannot say "sticky", and so
						// they show nobody but the owner a w (O8).
						return mode &^ 0o022
					}
					return mode
				}
				md := map[string]string{}
				side, err := objmeta.Encode(md, &c.src, &write)
				if err != nil || side != nil {
					t.Fatalf("%s: %v, sidecar %v", name, err, side)
				}
				// Three digits cannot say that a directory is sticky,
				// and so they give nobody but its owner a w (O8).
				if v, ok := md["goog-reserved-posix-mode"]; ok && c.src.IsDir && v != map[bool]string{false: "755", true: "700"}[raw != nil] {
					t.Errorf("%s: the three digits of a sticky directory are %s", name, v)
				}
				rec, err := objmeta.Decode(md, &read)
				if err != nil || rec.Stale || rec.Mode != shows(c.mode) || rec.IsDir != c.src.IsDir {
					t.Fatalf("%s, dir %v, written with %+v, read with %+v: %v, %+v\n%v", name, c.src.IsDir, write, read, err, rec, md)
				}
				got, err := rec.Source(nil)
				if err != nil || got.Mode != c.mode || got.IsDir != c.src.IsDir {
					t.Errorf("%s, dir %v: %v, mode %04o", name, c.src.IsDir, err, got.Mode)
				}
				// Read with everything allowed, to see what was written.
				all := objmeta.Options{Dialect: d, SpecialBits: true}
				if rec, err = objmeta.Decode(md, &all); err != nil || rec.Mode != shows(c.recordHas) {
					t.Errorf("%s, dir %v, written with %+v: the record holds %04o, want %04o (%v)", name, c.src.IsDir, write, rec.Mode, shows(c.recordHas), err)
				}
				if got, err = rec.Source(nil); err != nil || got.Mode != c.recordHas {
					t.Errorf("%s, dir %v, written with %+v: the record holds %04o, want %04o (%v)", name, c.src.IsDir, write, got.Mode, c.recordHas, err)
				}
			}
		}
	}

	// The keys alone, as another tool wrote them.
	for md, want := range map[*map[string]string]uint32{
		{"file-owner": "0", "file-group": "0", "file-permissions": "0041777"}: 0o1777,
		{"file-owner": "0", "file-group": "0", "file-permissions": "0043777"}: 0o3777,
		{"file-owner": "0", "file-group": "0", "file-permissions": "0047777"}: 0o3777,
		{"file-owner": "0", "file-group": "0", "file-permissions": "0101777"}: 0o777,
	} {
		for _, o := range []*objmeta.Options{nil, keep} {
			rec, err := objmeta.Decode(*md, o)
			if err != nil || rec.Mode != want {
				t.Errorf("%v: %v, mode %04o, want %04o", *md, err, rec.Mode, want)
			}
		}
	}
}

// A key changed behind the record's back.
func TestStale(t *testing.T) {
	access, _ := posixRaw(t, "user::rw-\nuser:1001:rw-\ngroup::r--\nmask::rw-\nother::---")
	src := aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o660, UID: 1000, GID: 100}
	changes := map[string][2]string{
		"a chmod":                        {"file-permissions", "0100640"},
		"a chown":                        {"file-owner", "1001"},
		"a chgrp":                        {"file-group", "2001"},
		"a file turned into a directory": {"file-permissions", "0040600"},
		"a file turned into a link":      {"file-permissions", "0120600"},
		"a file turned into a device":    {"file-permissions", "0060600"},
	}
	for name, change := range changes {
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &src, nil); err != nil {
			t.Fatal(err)
		}
		md[change[0]] = change[1]
		rec, err := objmeta.Decode(md, nil)
		if err != nil || !rec.Stale || !rec.HasACL {
			t.Fatalf("%s: %v, %+v", name, err, rec)
		}
		if _, err := rec.Source(nil); !errors.Is(err, objmeta.ErrStale) {
			t.Errorf("%s: %v", name, err)
		}
		// By the keys alone.
		only, err := rec.ModeOnly()
		switch name {
		case "a file turned into a link", "a file turned into a device":
			// The mode of such a thing is not one to give a file.
			if !errors.Is(err, objmeta.ErrNoRecord) {
				t.Errorf("%s: %+v, %v", name, only, err)
			}
		case "a chmod":
			// The new mode is somebody's word, and it is taken.
			if err != nil || only.Mode != 0o640 || only.UID != 1000 || only.GID != 100 || len(only.ACL) != 0 {
				t.Errorf("%s: %+v, %v", name, only, err)
			}
		default:
			// The mode key is as Encode wrote it: the bits of the owner.
			// The ACL gave the owning group r and the mask is rw; by the
			// keys alone the group gets neither.
			if err != nil || only.Mode != 0o600 || len(only.ACL) != 0 || only.System.Model != aclmap.POSIXACL {
				t.Errorf("%s: %+v, %v", name, only, err)
			}
		}
		// Or by the ACL as it was recorded.
		rec.Stale = false
		if got, err := rec.Source(nil); err != nil || !sameSource(got, src) {
			t.Errorf("%s: %v, %+v", name, err, got)
		}
	}

	// The same with the ACL in a sidecar.
	big := aclmap.Source{System: aclmap.NFSv4, ACL: bytes.Repeat([]byte{7}, 4000), Mode: 0o660, UID: 1000, GID: 100}
	md := map[string]string{}
	side, err := objmeta.Encode(md, &big, nil)
	if err != nil || side == nil {
		t.Fatal(err, side)
	}
	md["file-permissions"] = "0100777"
	rec, err := objmeta.Decode(md, nil)
	if err != nil || !rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
	if _, err := rec.Source(side.Body); !errors.Is(err, objmeta.ErrStale) {
		t.Errorf("%v", err)
	}

	// A key that is missing contradicts nothing, and a tool that writes
	// the mode in a shorter form has not changed it.
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &src, nil); err != nil {
		t.Fatal(err)
	}
	delete(md, "file-owner")
	md["file-permissions"] = "0600"
	if rec, err = objmeta.Decode(md, nil); err != nil || rec.Stale {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || !sameSource(got, src) {
		t.Errorf("%v, %+v", err, got)
	}
	// With no key of the dialect left, the record speaks for itself.
	delete(md, "file-group")
	delete(md, "file-permissions")
	if rec, err = objmeta.Decode(md, nil); err != nil || rec.Stale || !rec.HasOwner || rec.UID != 1000 || rec.GID != 100 || rec.Mode != 0o600 {
		t.Fatalf("%v, %+v", err, rec)
	}
	if got, err := rec.Source(nil); err != nil || !sameSource(got, src) {
		t.Errorf("%v, %+v", err, got)
	}
	if only, err := rec.ModeOnly(); err != nil || only.Mode != 0o600 {
		t.Errorf("%v, %+v", err, only)
	}

	// A record goes with the keys of the dialect it was written in. Read
	// in another one it would be a record whose keys nobody looks at.
	md = map[string]string{}
	if _, err := objmeta.Encode(md, &src, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := objmeta.Decode(md, &objmeta.Options{Dialect: objmeta.GCS}); !errors.Is(err, objmeta.ErrInvalid) {
		t.Errorf("an S3 record read as GCS: %v", err)
	}
	gcs := map[string]string{}
	if _, err := objmeta.Encode(gcs, &src, &objmeta.Options{Dialect: objmeta.GCS}); err != nil || gcs["goog-reserved-posix-mode"] != "600" {
		t.Fatalf("%v, %v", err, gcs)
	}
	if _, err := objmeta.Decode(gcs, nil); !errors.Is(err, objmeta.ErrInvalid) {
		t.Errorf("a GCS record read as S3: %v", err)
	}
	// Three digits are all the mode key of GCS has. A fourth one is a
	// change, and its bits are nobody's to hand out.
	gcs["goog-reserved-posix-mode"] = "4600"
	if rec, err = objmeta.Decode(gcs, &objmeta.Options{Dialect: objmeta.GCS, SpecialBits: true}); err != nil || !rec.Stale || rec.Mode != 0o600 {
		t.Errorf("%v, %+v", err, rec)
	}
}

// What other tools leave on an object.
func TestForeignMetadata(t *testing.T) {
	cases := []struct {
		d      objmeta.Dialect
		md     map[string]string
		mode   uint32
		typ    uint32
		isDir  bool
		uid    uint32
		usable bool
	}{
		// S3 Files and FSx for Lustre.
		{objmeta.S3, map[string]string{"file-owner": "1000", "file-group": "100", "file-permissions": "0100644"}, 0o644, 0o100000, false, 1000, true},
		{objmeta.S3, map[string]string{"file-owner": "0", "file-group": "0", "file-permissions": "0040755"}, 0o755, 0o040000, true, 0, true},
		// A symbolic link, whose target is the body of the object. Its
		// mode is not one to give a file.
		{objmeta.S3, map[string]string{"file-owner": "1000", "file-group": "100", "file-permissions": "0120777"}, 0o777, 0o120000, false, 1000, false},
		// File Gateway: four digits, no type.
		{objmeta.S3, map[string]string{"file-owner": "65534", "file-group": "65534", "file-permissions": "0664", "user-agent": "aws-storage-gateway"}, 0o664, 0, false, 65534, true},
		// gsutil -P.
		{objmeta.GCS, map[string]string{"goog-reserved-posix-uid": "1000", "goog-reserved-posix-gid": "100", "goog-reserved-posix-mode": "640", "goog-reserved-file-mtime": "1766500000"}, 0o640, 0, false, 1000, true},
		// AzCopy, standard style and the other one.
		{objmeta.AzureBlob, map[string]string{"posix_owner": "1000", "posix_group": "100", "permissions": "33188", "modtime": "1766500000000000000"}, 0o644, 0o100000, false, 1000, true},
		{objmeta.AzureBlob, map[string]string{"posix_owner": "1000", "posix_group": "100", "permissions": "16877", "hdi_isfolder": "true"}, 0o755, 0o040000, true, 1000, true},
		{objmeta.AzureBlob, map[string]string{"posix_owner": "1000", "posix_group": "100", "permissions": "0644"}, 0o644, 0, false, 1000, true},
		// A mode and nobody to own it.
		{objmeta.S3, map[string]string{"file-permissions": "0100644"}, 0o644, 0o100000, false, 0, false},
		// The keys of another dialect are not this one's.
		{objmeta.GCS, map[string]string{"file-owner": "1000", "file-group": "100", "file-permissions": "0100644"}, 0, 0, false, 0, false},
		// Nothing.
		{objmeta.S3, map[string]string{"content-type": "text/plain"}, 0, 0, false, 0, false},
		{objmeta.S3, nil, 0, 0, false, 0, false},
	}
	for i, c := range cases {
		rec, err := objmeta.Decode(c.md, &objmeta.Options{Dialect: c.d})
		if err != nil {
			t.Errorf("case %d: %v", i, err)
			continue
		}
		if rec.Mode != c.mode || rec.Type != c.typ || rec.IsDir != c.isDir || rec.UID != c.uid || rec.HasACL || rec.Stale || rec.SidecarKey != "" {
			t.Errorf("case %d: %+v", i, rec)
		}
		src, err := rec.Source(nil)
		if !c.usable {
			if !errors.Is(err, objmeta.ErrNoRecord) {
				t.Errorf("case %d: %v", i, err)
			}
			continue
		}
		if err != nil || src.System.Model != aclmap.POSIXACL || src.Mode != c.mode || src.UID != c.uid || src.IsDir != c.isDir || len(src.ACL) != 0 {
			t.Errorf("case %d: %v, %+v", i, err, src)
		}
	}
}

func record(t testing.TB, stamp, body []byte) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString(append(bytes.Clone(stamp), body...))
}

// Rule O4: values that are not what they should be.
func TestHostileMetadata(t *testing.T) {
	// S3, the keys written; a file, 0640, 1000, 100.
	stamp := []byte{1, 0x14, 0xa0, 1, 0, 0, 0xe8, 3, 0, 0, 100, 0, 0, 0}
	body := func(model, bits byte, rawLen, defLen uint32, payload int) []byte {
		b := []byte{1, model, bits, 0, byte(rawLen), byte(rawLen >> 8), byte(rawLen >> 16), byte(rawLen >> 24), byte(defLen), byte(defLen >> 8), byte(defLen >> 16), byte(defLen >> 24)}
		return append(b, make([]byte, payload)...)
	}
	good := record(t, stamp, body(1, 0, 28, 0, 28))
	if rec, err := objmeta.Decode(map[string]string{"aclmap-acl": good}, nil); err != nil || !rec.HasACL || rec.UID != 1000 || rec.Mode != 0o640 {
		t.Fatalf("the well-formed record: %v, %+v", err, rec)
	}
	dirStamp := bytes.Clone(stamp)
	dirStamp[1] |= 1
	if _, err := objmeta.Decode(map[string]string{"aclmap-acl": record(t, dirStamp, body(1, 0, 28, 28, 56))}, nil); err != nil {
		t.Fatalf("a directory with a default ACL: %v", err)
	}

	// A stamp alone is a record without an ACL.
	if rec, err := objmeta.Decode(map[string]string{"aclmap-acl": record(t, dirStamp, nil)}, nil); err != nil || rec.HasACL || !rec.IsDir || rec.UID != 1000 || rec.GID != 100 || rec.Mode != 0o640 {
		t.Fatalf("a stamp alone: %v, %+v", err, rec)
	}

	// A security descriptor has no owner, group or mode of its own.
	sdStamp := []byte{1, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	shown := []byte{0x80, 1, 0, 0, 0xf4, 1, 0, 0, 0x58, 2, 0, 0} // 0600, 500, 600
	with := func(st []byte, bits byte, more []byte) []byte {
		b := bytes.Clone(st)
		b[1] = bits
		return append(b, more...)
	}
	if rec, err := objmeta.Decode(map[string]string{"aclmap-acl": record(t, with(stamp, 0x1c, shown), body(1, 0, 28, 0, 28))}, nil); err != nil || rec.Mode != 0o600 || rec.UID != 500 || rec.GID != 600 {
		t.Fatalf("a record with the values of its keys: %v, %+v", err, rec)
	}
	if rec, err := objmeta.Decode(map[string]string{"aclmap-acl": record(t, with(sdStamp, 0x1e, shown), body(3, 0, 28, 0, 28))}, nil); err != nil || rec.Mode != 0o600 || rec.UID != 500 {
		t.Fatalf("a descriptor with the values of its keys: %v, %+v", err, rec)
	}
	if _, err := objmeta.Decode(map[string]string{"aclmap-acl": record(t, sdStamp, body(3, 0, 28, 0, 28))}, nil); err != nil {
		t.Fatalf("a security descriptor: %v", err)
	}

	mutate := func(at int, v byte) []byte { s := bytes.Clone(stamp); s[at] = v; return s }
	bad := map[string]map[string]string{
		"uid: negative":               {"file-owner": "-1"},
		"uid: the no-id value":        {"file-owner": "4294967295"},
		"uid: too large":              {"file-owner": "4294967296"},
		"uid: a sign":                 {"file-owner": "+5"},
		"uid: a space":                {"file-owner": " 5"},
		"uid: an exponent":            {"file-owner": "1e3"},
		"uid: hex":                    {"file-owner": "0x10"},
		"uid: empty":                  {"file-owner": ""},
		"uid: a name":                 {"file-owner": "root"},
		"uid: very long":              {"file-owner": strings.Repeat("0", 4000) + "1"},
		"gid: negative":               {"file-group": "-1"},
		"mode: not octal":             {"file-permissions": "0100689"},
		"mode: a prefix":              {"file-permissions": "0o644"},
		"mode: symbolic":              {"file-permissions": "rw-r--r--"},
		"mode: too large":             {"file-permissions": "0777777"},
		"mode: far too large":         {"file-permissions": "77777777777"},
		"mode: empty":                 {"file-permissions": ""},
		"mode: negative":              {"file-permissions": "-644"},
		"acl: not base64":             {"aclmap-acl": "!!!"},
		"acl: padded base64":          {"aclmap-acl": good + "="},
		"acl: empty":                  {"aclmap-acl": ""},
		"acl: cut in the stamp":       {"aclmap-acl": record(t, stamp[:9], nil)},
		"acl: cut in the body":        {"aclmap-acl": record(t, stamp, body(1, 0, 28, 0, 27))},
		"acl: trailing bytes":         {"aclmap-acl": record(t, stamp, body(1, 0, 28, 0, 29))},
		"acl: stamp version":          {"aclmap-acl": record(t, mutate(0, 2), body(1, 0, 28, 0, 28))},
		"acl: stamp bits":             {"aclmap-acl": record(t, mutate(1, 0x94), body(1, 0, 28, 0, 28))},
		"acl: no dialect":             {"aclmap-acl": record(t, mutate(1, 0x04), body(1, 0, 28, 0, 28))},
		"acl: another dialect":        {"aclmap-acl": record(t, mutate(1, 0x24), body(1, 0, 28, 0, 28))},
		"acl: a dialect there is not": {"aclmap-acl": record(t, mutate(1, 0x34), body(1, 0, 28, 0, 28))},
		"acl: values for keys that were not written": {"aclmap-acl": record(t, with(stamp, 0x18, shown), body(1, 0, 28, 0, 28))},
		"acl: the values of the source, twice":       {"aclmap-acl": record(t, with(stamp, 0x1c, stamp[2:]), body(1, 0, 28, 0, 28))},
		"acl: values of keys, cut short":             {"aclmap-acl": record(t, with(stamp, 0x1c, shown[:11]), nil)},
		"acl: values of keys with a mode too large":  {"aclmap-acl": record(t, with(stamp, 0x1c, []byte{0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0}), body(1, 0, 28, 0, 28))},
		"acl: values of keys with no owner":          {"aclmap-acl": record(t, with(stamp, 0x1c, []byte{0x80, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0}), body(1, 0, 28, 0, 28))},
		"acl: a descriptor with keys and no values":  {"aclmap-acl": record(t, with(sdStamp, 0x16, nil), body(3, 0, 28, 0, 28))},
		"acl: a descriptor with an owner":            {"aclmap-acl": record(t, with(stamp, 0x12, nil), body(3, 0, 28, 0, 28))},
		"acl: mode bits":                             {"aclmap-acl": record(t, mutate(4, 1), body(1, 0, 28, 0, 28))},
		"acl: body version":                          {"aclmap-acl": record(t, stamp, append([]byte{9}, body(1, 0, 28, 0, 28)[1:]...))},
		"acl: no model":                              {"aclmap-acl": record(t, stamp, body(0, 0, 28, 0, 28))},
		"acl: unknown model":                         {"aclmap-acl": record(t, stamp, body(4, 0, 28, 0, 28))},
		"acl: unknown bits":                          {"aclmap-acl": record(t, stamp, body(2, 0x40, 28, 0, 28))},
		"acl: posix variant":                         {"aclmap-acl": record(t, stamp, body(1, 1, 28, 0, 28))},
		"acl: default on a file":                     {"aclmap-acl": record(t, stamp, body(1, 0, 28, 28, 56))},
		"acl: nfs4 default":                          {"aclmap-acl": record(t, dirStamp, body(2, 0, 28, 28, 56))},
		"acl: descriptor bits":                       {"aclmap-acl": record(t, sdStamp, body(3, 2, 28, 0, 28))},
		"acl: empty descriptor":                      {"aclmap-acl": record(t, sdStamp, body(3, 0, 0, 0, 0))},
		"acl: no ACL in it":                          {"aclmap-acl": record(t, stamp, body(1, 0, 0, 0, 0))},
		"acl: a descriptor not announced":            {"aclmap-acl": record(t, stamp, body(3, 0, 28, 0, 28))},
		"acl: a descriptor announced, an ACL there":  {"aclmap-acl": record(t, sdStamp, body(2, 0, 28, 0, 28))},
		"acl: a descriptor announced, nothing there": {"aclmap-acl": record(t, sdStamp, nil)},
		"acl: a length that lies":                    {"aclmap-acl": record(t, stamp, body(2, 0, 0xfffffff0, 0x20, 16))},
		"acl: lengths that wrap":                     {"aclmap-acl": record(t, stamp, body(2, 0, 0xffffffff, 29, 28))},
		"acl: longer than any":                       {"aclmap-acl": strings.Repeat("A", 400000)},
		"ref: too short":                             {"aclmap-ref": record(t, stamp, make([]byte, 31))},
		"ref: too long":                              {"aclmap-ref": record(t, stamp, make([]byte, 33))},
		"ref: an inline record":                      {"aclmap-ref": good},
		"both":                                       {"aclmap-acl": good, "aclmap-ref": record(t, stamp, make([]byte, 32))},
	}
	for name, md := range bad {
		if _, err := objmeta.Decode(md, nil); !errors.Is(err, objmeta.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A sidecar is checked like an inline body, after its digest.
	bodies := map[string][]byte{
		"a descriptor":    body(3, 0, 28, 0, 28),
		"too large":       make([]byte, 200000),
		"cut short":       body(2, 0, 28, 0, 28)[:11],
		"a lying length":  body(2, 0, 29, 0, 28),
		"unknown model":   body(7, 0, 28, 0, 28),
		"default on file": body(1, 0, 28, 28, 56),
	}
	for name, b := range bodies {
		sum := sha256.Sum256(b)
		rec, err := objmeta.Decode(map[string]string{"aclmap-ref": record(t, stamp, sum[:])}, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := rec.Source(b); !errors.Is(err, objmeta.ErrInvalid) {
			t.Errorf("sidecar %s: %v", name, err)
		}
	}

	// What is inside the ACL is the translator's to judge, and it does.
	rec, err := objmeta.Decode(map[string]string{"aclmap-acl": good}, nil)
	if err != nil {
		t.Fatal(err)
	}
	src, err := rec.Source(nil)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Translate(context.Background(), src); !errors.Is(err, aclmap.ErrInvalid) {
		t.Errorf("an ACL of zeros: %v", err)
	}
}

func TestEncodeRefuses(t *testing.T) {
	access, def := posixRaw(t, "user::rwx\ngroup::r-x\nother::---\ndefault:user::rwx\ndefault:group::r-x\ndefault:other::---")
	bad := map[string]struct {
		src  *aclmap.Source
		want error
	}{
		"no source":                 {nil, aclmap.ErrInvalid},
		"no system":                 {&aclmap.Source{Mode: 0o644}, aclmap.ErrInvalid},
		"an unknown model":          {&aclmap.Source{System: aclmap.System{Model: 9}}, aclmap.ErrUnsupported},
		"a default ACL on a file":   {&aclmap.Source{System: aclmap.POSIX, ACL: access, DefaultACL: def}, aclmap.ErrInvalid},
		"a POSIX variant":           {&aclmap.Source{System: aclmap.System{Model: aclmap.POSIXACL, ACLFlags: true}}, aclmap.ErrUnsupported},
		"a POSIX ACL from a server": {&aclmap.Source{System: aclmap.System{Model: aclmap.POSIXACL, POSIXBacked: true}}, aclmap.ErrUnsupported},
		"any system":                {&aclmap.Source{System: aclmap.AnySystem, Mode: 0o640, UID: 1000, GID: 100}, aclmap.ErrUnsupported},
		"a descriptor with flags":   {&aclmap.Source{System: aclmap.System{Model: aclmap.SecurityDescriptor, ACLFlags: true}, ACL: []byte{1}}, aclmap.ErrUnsupported},
		"an NFSv4 default ACL":      {&aclmap.Source{System: aclmap.NFSv4, ACL: access, DefaultACL: def, IsDir: true}, aclmap.ErrInvalid},
		"no descriptor":             {&aclmap.Source{System: aclmap.SMB}, aclmap.ErrInvalid},
		"an ACL too large":          {&aclmap.Source{System: aclmap.NFSv4, ACL: make([]byte, 64<<10+1)}, aclmap.ErrInvalid},
		"the owner that is none":    {&aclmap.Source{System: aclmap.POSIX, UID: 0xffffffff}, aclmap.ErrInvalid},
		"the group that is none":    {&aclmap.Source{System: aclmap.NFSv4, GID: 0xffffffff}, aclmap.ErrInvalid},
	}
	for name, c := range bad {
		md := map[string]string{"k": "v"}
		if _, err := objmeta.Encode(md, c.src, nil); !errors.Is(err, c.want) || len(md) != 1 {
			t.Errorf("%s: %v, %v", name, err, md)
		}
	}
	if _, err := objmeta.Encode(nil, &aclmap.Source{System: aclmap.POSIX}, nil); err == nil {
		t.Error("a nil map was accepted")
	}
	sd := aclmap.Source{System: aclmap.SMB, ACL: sdRaw(t, sddl)}
	if _, err := objmeta.Encode(map[string]string{}, &sd, &objmeta.Options{Baseline: &objmeta.Baseline{UID: 0xffffffff}}); !errors.Is(err, aclmap.ErrInvalid) {
		t.Errorf("a baseline with no owner: %v", err)
	}
	// The largest ACL there can be goes into a sidecar.
	largest := aclmap.Source{System: aclmap.NFSv4, ACL: make([]byte, 64<<10), UID: 1, GID: 1}
	md := map[string]string{}
	side, err := objmeta.Encode(md, &largest, nil)
	if err != nil || side == nil {
		t.Fatal(err, side)
	}
	rec, err := objmeta.Decode(md, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rec.Source(side.Body); err != nil || !sameSource(got, largest) {
		t.Errorf("%v", err)
	}
}

// The way through a bucket changes nothing about a translation: file system
// to object, object to another kind of file system.
func TestThroughABucket(t *testing.T) {
	ids, err := idmap.ParseTable(strings.NewReader("u1000 alice@example.com -\nu1001 bob@example.com -\ng100 staff@example.com -\ng2001 eng@example.com -"))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: ids})
	if err != nil {
		t.Fatal(err)
	}
	for name, src := range sources(t) {
		if src.System.Model == aclmap.SecurityDescriptor {
			continue // its SIDs are not in the table
		}
		direct, errDirect := tr.Translate(context.Background(), src)

		md := map[string]string{}
		side, err := objmeta.Encode(md, &src, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		rec, err := objmeta.Decode(maps.Clone(md), nil)
		if err != nil {
			t.Fatal(name, err)
		}
		var body []byte
		if side != nil {
			body = side.Body
		}
		back, err := rec.Source(body)
		if err != nil {
			t.Fatal(name, err)
		}
		via, errVia := tr.Translate(context.Background(), back)
		if (errDirect == nil) != (errVia == nil) {
			t.Errorf("%s: %v directly, %v through the bucket", name, errDirect, errVia)
			continue
		}
		if errDirect == nil && (!bytes.Equal(direct.ACL, via.ACL) || direct.Mode != via.Mode || direct.Level != via.Level) {
			t.Errorf("%s: the translation differs after the bucket", name)
		}
	}
}

// FuzzDecode feeds arbitrary metadata to Decode and Source. Nothing may
// panic, and whatever comes out as a source goes in again and comes out the
// same.
func FuzzDecode(f *testing.F) {
	access, _ := posixRaw(f, "user::rw-\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	for _, src := range []aclmap.Source{
		{System: aclmap.POSIX, ACL: access, Mode: 0o640, UID: 1000, GID: 100},
		{System: aclmap.NFSv41, ACL: bytes.Repeat([]byte{1}, 3000), IsDir: true, Mode: 0o750, UID: 1, GID: 2},
		{System: aclmap.SMB, ACL: sdRaw(f, sddl)},
		{System: aclmap.POSIX, Mode: 0o4755},
	} {
		for i, d := range dialects {
			md := map[string]string{}
			side, err := objmeta.Encode(md, &src, &objmeta.Options{Dialect: d, SpecialBits: true})
			if err != nil {
				f.Fatal(err)
			}
			var body []byte
			if side != nil {
				body = side.Body
			}
			names := [][5]string{
				{"file-owner", "file-group", "file-permissions", "aclmap-acl", "aclmap-ref"},
				{"goog-reserved-posix-uid", "goog-reserved-posix-gid", "goog-reserved-posix-mode", "aclmap-acl", "aclmap-ref"},
				{"posix_owner", "posix_group", "permissions", "aclmap_acl", "aclmap_ref"},
			}[i]
			f.Add(md[names[0]], md[names[1]], md[names[2]], md[names[3]], md[names[4]], body, uint8(i), true)
		}
	}
	f.Add("1000", "100", "0664", "", "", []byte(nil), uint8(0), false)
	f.Fuzz(func(t *testing.T, owner, group, mode, acl, ref string, sidecar []byte, which uint8, special bool) {
		d := dialects[int(which)%len(dialects)]
		names := [][5]string{
			{"file-owner", "file-group", "file-permissions", "aclmap-acl", "aclmap-ref"},
			{"goog-reserved-posix-uid", "goog-reserved-posix-gid", "goog-reserved-posix-mode", "aclmap-acl", "aclmap-ref"},
			{"posix_owner", "posix_group", "permissions", "aclmap_acl", "aclmap_ref"},
		}[int(which)%len(dialects)]
		md := map[string]string{}
		for i, v := range []string{owner, group, mode, acl, ref} {
			if v != "" {
				md[names[i]] = v
			}
		}
		o := &objmeta.Options{Dialect: d, SpecialBits: special, Limit: 1 << 20}
		rec, err := objmeta.Decode(md, o)
		if err != nil {
			if !errors.Is(err, objmeta.ErrInvalid) {
				t.Fatalf("Decode: an error of another kind: %v", err)
			}
			return
		}
		rec.Stale = false
		src, err := rec.Source(sidecar)
		if err != nil {
			if !errors.Is(err, objmeta.ErrInvalid) && !errors.Is(err, objmeta.ErrNoRecord) {
				t.Fatalf("Source: an error of another kind: %v", err)
			}
			return
		}
		// Without the option no set-user-id bit comes back, and the
		// set-group-id and sticky bits only for a directory, where they
		// say whose group new objects get and who may remove what (rules
		// O4, S8 and G1).
		if src.Mode&^0o7777 != 0 || (!special && (src.Mode&0o4000 != 0 || (src.Mode&0o3000 != 0 && !src.IsDir))) {
			t.Fatalf("mode %o, directory %v, special bits asked for: %v", src.Mode, src.IsDir, special)
		}
		again := map[string]string{}
		side, err := objmeta.Encode(again, &src, o)
		if err != nil {
			t.Fatalf("what was read cannot be written: %v\n%+v", err, src)
		}
		rec2, err := objmeta.Decode(again, o)
		if err != nil {
			t.Fatalf("what was written cannot be read: %v\n%v", err, again)
		}
		var body []byte
		if side != nil {
			body = side.Body
		}
		back, err := rec2.Source(body)
		if err != nil || !sameSource(back, src) {
			t.Fatalf("%v\n got %+v\nwant %+v", err, back, src)
		}
	})
}

// TestStaleSpecialBits: a change of the set-user-id, set-group-id or sticky
// bit in the mode key is a change like any other. The record must not hand
// out the bits it remembers when the object no longer shows them, nor leave
// out a sticky bit the object has gained. (It did both: only the nine
// permission bits were compared.)
func TestStaleSpecialBits(t *testing.T) {
	access, _ := posixRaw(t, "user::rwx\nuser:1001:rwx\ngroup::rwx\nmask::rwx\nother::rwx")
	cases := []struct {
		name    string
		src     aclmap.Source
		special bool
		key     string // what the mode key is changed to
		now     uint32 // the mode that goes with it
	}{
		{"set-user-id taken away", aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o4777, UID: 1000, GID: 100}, true, "0100777", 0o777},
		// Added by somebody: not a bit that is handed out.
		{"set-group-id added", aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o777, UID: 1000, GID: 100}, true, "0102777", 0o777},
		{"set-group-id added to a directory", aclmap.Source{System: aclmap.POSIX, ACL: access, IsDir: true, Mode: 0o777, UID: 1000, GID: 100}, false, "0042700", 0o2700},
		{"set-user-id added, nothing else", aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o777, UID: 1000, GID: 100}, true, "0104700", 0o700},
		{"a directory made sticky", aclmap.Source{System: aclmap.POSIX, ACL: access, IsDir: true, Mode: 0o777, UID: 1000, GID: 100}, false, "0041777", 0o1777},
		{"a directory no longer sticky", aclmap.Source{System: aclmap.POSIX, ACL: access, IsDir: true, Mode: 0o1777, UID: 1000, GID: 100}, false, "0040777", 0o777},
		{"the same for an NFSv4 ACL", aclmap.Source{System: aclmap.NFSv4, ACL: nfs4Raw(t, "A::OWNER@:rwaxtTcCy\nA::EVERYONE@:rwaxtcy", false), IsDir: true, Mode: 0o1777, UID: 1000, GID: 100}, false, "0040777", 0o777},
	}
	for _, c := range cases {
		o := &objmeta.Options{SpecialBits: c.special}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &c.src, o); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		// Untouched, the record is good.
		rec, err := objmeta.Decode(md, o)
		if err != nil || rec.Stale {
			t.Fatalf("%s: untouched: %v, stale %v", c.name, err, rec.Stale)
		}
		if src, err := rec.Source(nil); err != nil || src.Mode != c.src.Mode {
			t.Fatalf("%s: untouched: %v, mode %04o", c.name, err, src.Mode)
		}
		md["file-permissions"] = c.key
		rec, err = objmeta.Decode(md, o)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !rec.Stale {
			t.Errorf("%s: the record is not stale", c.name)
		}
		if src, err := rec.Source(nil); !errors.Is(err, objmeta.ErrStale) {
			t.Errorf("%s: Source gives mode %04o and %v", c.name, src.Mode, err)
		}
		// What the object shows now is what ModeOnly gives.
		only, err := rec.ModeOnly()
		if err != nil || only.Mode != c.now {
			t.Errorf("%s: ModeOnly gives %04o, %v", c.name, only.Mode, err)
		}
	}

	// A mode key of three digits cannot say the special bits, so their
	// absence there is no change.
	gcs := &objmeta.Options{Dialect: objmeta.GCS}
	md := map[string]string{}
	src := aclmap.Source{System: aclmap.POSIX, ACL: access, IsDir: true, Mode: 0o1777, UID: 1000, GID: 100}
	if _, err := objmeta.Encode(md, &src, gcs); err != nil {
		t.Fatal(err)
	}
	rec, err := objmeta.Decode(md, gcs)
	if err != nil || rec.Stale {
		t.Fatalf("%v, stale %v", err, rec.Stale)
	}
	if back, err := rec.Source(nil); err != nil || back.Mode != 0o1777 {
		t.Errorf("mode %04o, %v", back.Mode, err)
	}
}

// TestStampWithoutID: the id that means "leave as it is" to chown is no owner
// and no group, in the record as in the keys. (The record took it.)
func TestStampWithoutID(t *testing.T) {
	access, _ := posixRaw(t, "user::rw-\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	src := aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o640, UID: 1000, GID: 100}
	for name, patch := range map[string][2]int{"the owner": {6, 10}, "the group": {10, 14}} {
		for _, alone := range []bool{true, false} {
			md := map[string]string{}
			if _, err := objmeta.Encode(md, &src, nil); err != nil {
				t.Fatal(err)
			}
			raw, err := base64.RawURLEncoding.DecodeString(md["aclmap-acl"])
			if err != nil {
				t.Fatal(err)
			}
			for i := patch[0]; i < patch[1]; i++ {
				raw[i] = 0xff
			}
			md["aclmap-acl"] = base64.RawURLEncoding.EncodeToString(raw)
			if alone {
				// Without the keys of the dialect, the record is all
				// there is.
				delete(md, "file-owner")
				delete(md, "file-group")
				delete(md, "file-permissions")
			}
			rec, err := objmeta.Decode(md, nil)
			if !errors.Is(err, objmeta.ErrInvalid) {
				t.Errorf("%s, record alone %v: %+v, %v", name, alone, rec, err)
			}
		}
	}
	// A security descriptor names its owner itself, and the two fields of
	// its record say nothing.
	sd := aclmap.Source{System: aclmap.SMB, ACL: sdRaw(t, "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-1000)")}
	md := map[string]string{}
	if _, err := objmeta.Encode(md, &sd, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := objmeta.Decode(md, nil); err != nil {
		t.Errorf("a descriptor: %v", err)
	}
}

// keyNames are the names of the three keys in a dialect, and the base its
// mode is written in.
func keyNames(d objmeta.Dialect) (owner, group, mode string, base int) {
	switch d {
	case objmeta.GCS:
		return "goog-reserved-posix-uid", "goog-reserved-posix-gid", "goog-reserved-posix-mode", 8
	case objmeta.AzureBlob:
		return "posix_owner", "posix_group", "permissions", 10
	}
	return "file-owner", "file-group", "file-permissions", 8
}

// asOtherToolsRead reads the three keys the way a tool does that knows the
// spelling of the store and nothing of this package: the digits as they
// stand, and no record. It returns the twelve bits of the mode.
func asOtherToolsRead(t testing.TB, d objmeta.Dialect, md map[string]string) (mode, uid, gid uint32) {
	t.Helper()
	owner, group, name, base := keyNames(d)
	var n [3]uint64
	for i, k := range []string{owner, group, name} {
		v, ok := md[k]
		if !ok {
			t.Fatalf("%v: no key %s in %v", d, k, md)
		}
		b := 10
		if i == 2 {
			b = base
		}
		var err error
		if n[i], err = strconv.ParseUint(v, b, 32); err != nil {
			t.Fatalf("%v: %s=%s: %v", d, k, v, err)
		}
	}
	return uint32(n[2]) & 0o7777, uint32(n[0]), uint32(n[1])
}

// What a mode lets somebody do, and what the comparison of rule O8 is made
// with. In a directory, writing is adding files and subdirectories, and
// removing what others own is a thing of its own: a mode gives it with w,
// unless the directory is sticky and the requester does not own it.
type ability uint8

const (
	mayRead ability = 1 << iota
	mayWrite
	mayRemoveAny
	mayExecute
)

func (a ability) String() string {
	s := ""
	for i, name := range []string{"read", "write", "remove-any-child", "execute"} {
		if a&(1<<i) != 0 {
			if s != "" {
				s += "+"
			}
			s += name
		}
	}
	if s == "" {
		return "nothing"
	}
	return s
}

func abilities(r, w, x, removeAny bool) ability {
	var a ability
	if r {
		a |= mayRead
	}
	if w {
		a |= mayWrite
	}
	if removeAny {
		a |= mayRemoveAny
	}
	if x {
		a |= mayExecute
	}
	return a
}

// byModeAlone is what the twelve bits of a mode give who, with no ACL.
func byModeAlone(mode uint32, obj aclmaptest.Object, who *aclmaptest.Requester) ability {
	p := mode
	switch {
	case who.UID == obj.OwnerUID:
		p >>= 6
	case slices.Contains(who.GIDs, obj.OwnerGID):
		p >>= 3
	}
	sticky := obj.IsDir && mode&0o1000 != 0
	return abilities(p&4 != 0, p&2 != 0, p&1 != 0, obj.IsDir && p&2 != 0 && (!sticky || who.UID == obj.OwnerUID))
}

// byPOSIXACL is what a POSIX ACL gives who, on Linux, in a directory that is
// sticky or not.
func byPOSIXACL(a *posixacl.ACL, sticky bool, obj aclmaptest.Object, who *aclmaptest.Requester) ability {
	w := aclmaptest.LinuxAllows(a, obj, who, posixacl.Write)
	return abilities(aclmaptest.LinuxAllows(a, obj, who, posixacl.Read), w, aclmaptest.LinuxAllows(a, obj, who, posixacl.Execute),
		obj.IsDir && w && (!sticky || who.UID == obj.OwnerUID))
}

// byNFS4ACL is what an NFSv4 ACL gives who.
func byNFS4ACL(a *nfs4acl.ACL, obj aclmaptest.Object, who *aclmaptest.Requester) ability {
	g := aclmaptest.NFS4Granted(a, obj, who)
	const write = nfs4acl.WriteData | nfs4acl.AppendData
	return abilities(g&nfs4acl.ReadData != 0, g&write == write, g&nfs4acl.Execute != 0, obj.IsDir && g&nfs4acl.DeleteChild != 0)
}

// Those a mode tells apart, those the ACLs below name, and the owner in
// every position an entry can catch: in the owning group, in another group
// with an entry, and as one of those who logged in.
var everybody = []struct {
	name string
	who  aclmaptest.Requester
}{
	{"the owner", aclmaptest.Requester{UID: 1000, GIDs: []uint32{500}, User: "alice@example.com"}},
	{"the owner, who is in the owning group", aclmaptest.Requester{UID: 1000, GIDs: []uint32{100}, User: "alice@example.com", Groups: []string{"staff@example.com"}}},
	{"the owner, who is in eng", aclmaptest.Requester{UID: 1000, GIDs: []uint32{500, 2001}, User: "alice@example.com", Groups: []string{"eng@example.com"}}},
	{"the owner, who logged in", aclmaptest.Requester{UID: 1000, GIDs: []uint32{500}, User: "alice@example.com", Special: []string{nfs4acl.Authenticated}}},
	{"a member of the owning group", aclmaptest.Requester{UID: 1500, GIDs: []uint32{100}, User: "carol@example.com", Groups: []string{"staff@example.com"}}},
	{"a member of the owning group and of eng", aclmaptest.Requester{UID: 1500, GIDs: []uint32{100, 2001}, User: "carol@example.com", Groups: []string{"staff@example.com", "eng@example.com"}}},
	{"bob", aclmaptest.Requester{UID: 1001, GIDs: []uint32{501}, User: "bob@example.com"}},
	{"bob, who is in the owning group", aclmaptest.Requester{UID: 1001, GIDs: []uint32{100}, User: "bob@example.com", Groups: []string{"staff@example.com"}}},
	{"a member of eng", aclmaptest.Requester{UID: 1600, GIDs: []uint32{2001}, User: "dave@example.com", Groups: []string{"eng@example.com"}}},
	{"somebody else", aclmaptest.Requester{UID: 1999, GIDs: []uint32{502}, User: "mallory@example.com"}},
	{"somebody else, who logged in", aclmaptest.Requester{UID: 1999, GIDs: []uint32{502}, User: "mallory@example.com", Special: []string{nfs4acl.Authenticated}}},
}

// gainByKeys records src in every spelling and reads the keys back in two
// ways: as another tool reads them, and through ModeOnly. It returns who gets
// more by either than ref gives, or "". Nobody is excused, the owner neither.
func gainByKeys(t testing.TB, src *aclmap.Source, o objmeta.Options, ref func(who *aclmaptest.Requester) ability) string {
	t.Helper()
	obj := aclmaptest.Object{OwnerUID: src.UID, OwnerGID: src.GID, IsDir: src.IsDir}
	for _, d := range dialects {
		o.Dialect = d
		md := map[string]string{}
		if _, err := objmeta.Encode(md, src, &o); err != nil {
			t.Fatalf("%v: %v", d, err)
		}
		plain, uid, gid := asOtherToolsRead(t, d, md)
		if uid != src.UID || gid != src.GID {
			return fmt.Sprintf("the %v keys name owner %d and group %d", d, uid, gid)
		}
		rec, err := objmeta.Decode(md, &o)
		if err != nil {
			t.Fatalf("%v: %v", d, err)
		}
		only, err := rec.ModeOnly()
		if err != nil || only.IsDir != src.IsDir || only.UID != src.UID || only.GID != src.GID {
			t.Fatalf("%v: ModeOnly: %+v, %v", d, only, err)
		}
		_, _, name, _ := keyNames(d)
		for _, r := range []struct {
			how  string
			mode uint32
		}{
			{fmt.Sprintf("the %v key %s=%s as another tool reads it", d, name, md[name]), plain},
			{fmt.Sprintf("ModeOnly of the %v record, mode %04o", d, only.Mode), only.Mode},
		} {
			for i := range everybody {
				who := &everybody[i].who
				if extra := byModeAlone(r.mode, obj, who) &^ ref(who); extra != 0 {
					return fmt.Sprintf("by %s, %s may %v, and the source does not allow it", r.how, everybody[i].name, extra)
				}
			}
		}
	}
	return ""
}

// randomNFS4 makes an ACL of the kind people write by hand: allows and
// denies for the roles, for names and numbers, for groups, in any order.
func randomNFS4(rng *rand.Rand, isDir bool) nfs4acl.ACL {
	whos := []struct {
		who   string
		group bool
	}{
		{nfs4acl.Owner, false}, {nfs4acl.Owner, false}, {nfs4acl.Group, false}, {nfs4acl.Everyone, false}, {nfs4acl.Everyone, false},
		{"bob@example.com", false}, {"1001", false}, {"alice@example.com", false}, {"1000", false},
		{"eng@example.com", true}, {"2001", true}, {"staff@example.com", true}, {"100", true}, {nfs4acl.Authenticated, false},
	}
	data := []uint32{nfs4acl.ReadData, nfs4acl.WriteData, nfs4acl.AppendData, nfs4acl.Execute, nfs4acl.DeleteChild}
	var a nfs4acl.ACL
	for range 1 + rng.IntN(6) {
		w := whos[rng.IntN(len(whos))]
		e := nfs4acl.ACE{Type: nfs4acl.Allow, Who: w.who}
		switch rng.IntN(20) {
		case 0, 1, 2, 3, 4, 5:
			e.Type = nfs4acl.Deny
		case 6:
			e.Type, e.Flags = nfs4acl.Audit, nfs4acl.SuccessfulAccess
		}
		if w.group {
			e.Flags |= nfs4acl.IdentifierGroup
		}
		switch rng.IntN(4) {
		case 0: // all of it
			for _, b := range data {
				e.Mask |= b
			}
		case 1: // what a server writes for r, w or x
			e.Mask = aclmaptest.DataBits(posixacl.Perm(1+rng.IntN(7)), isDir)
		default:
			for _, b := range data {
				if rng.IntN(2) == 0 {
					e.Mask |= b
				}
			}
		}
		if e.Type == nfs4acl.Allow {
			e.Mask |= nfs4acl.ReadAttributes | nfs4acl.ReadACL | nfs4acl.Synchronize
		}
		if isDir {
			switch rng.IntN(6) {
			case 0:
				e.Flags |= nfs4acl.FileInherit | nfs4acl.DirectoryInherit
			case 1:
				e.Flags |= nfs4acl.FileInherit | nfs4acl.DirectoryInherit | nfs4acl.InheritOnly
			}
		}
		a.ACEs = append(a.ACEs, e)
	}
	return a
}

// TestKeysNeverWider is rule O8 without an excuse for anybody: over
// generated sources of every kind, in every spelling, the three keys as
// another tool reads them and what ModeOnly makes of them give nobody a thing
// the source does not give: not the owner, in any group, and in a directory
// not the removing of what others own.
//
// (The owner's bits were those of the mode of the source, whatever the ACL
// gave the owner. And the three digits of GCS showed w for a sticky
// directory, with no place to say that it is sticky.)
func TestKeysNeverWider(t *testing.T) {
	ids := mustIDs(t)
	rng := rand.New(rand.NewPCG(31, 7))
	perm := func() posixacl.Perm { return posixacl.Perm(rng.IntN(8)) }
	rounds := 3000
	if testing.Short() {
		rounds = 300
	}
	var groupBits, ownerBits, stickyDirs int
	for i := range rounds {
		isDir := rng.IntN(3) == 0
		special := uint32(0)
		if isDir {
			special = []uint32{0, 0, 0o1000, 0o2000, 0o3000}[rng.IntN(5)]
		}
		sticky := special&0o1000 != 0
		o := objmeta.Options{SpecialBits: rng.IntN(2) == 0}

		a := posixacl.ACL{Entries: []posixacl.Entry{
			{Tag: posixacl.UserObj, Perm: perm()}, {Tag: posixacl.GroupObj, Perm: perm()}, {Tag: posixacl.Other, Perm: perm()},
		}}
		named := rng.IntN(4)
		if named&1 != 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.User, ID: 1001, Perm: perm()})
		}
		if named&2 != 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Group, ID: 2001, Perm: perm()})
		}
		if named != 0 || rng.IntN(2) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: perm()})
		}
		a.Sort()
		raw, err := posixacl.Append(nil, &a)
		if err != nil {
			t.Fatal(err)
		}
		byPOSIX := func(who *aclmaptest.Requester) ability {
			return byPOSIXACL(&a, sticky, aclmaptest.Object{OwnerUID: 1000, OwnerGID: 100, IsDir: isDir}, who)
		}
		// The mode a file system shows for the ACL, or any other: a
		// caller may fill in what it likes.
		modes := []uint32{a.Mode() | special, uint32(rng.IntN(0o1000)) | special}

		for _, mode := range modes {
			// No ACL at all: the mode is the source.
			src := aclmap.Source{System: aclmap.POSIX, IsDir: isDir, Mode: mode, UID: 1000, GID: 100}
			m := posixacl.FromMode(mode & 0o777)
			if g := gainByKeys(t, &src, o, func(who *aclmaptest.Requester) ability {
				return byPOSIXACL(&m, sticky, aclmaptest.Object{OwnerUID: 1000, OwnerGID: 100, IsDir: isDir}, who)
			}); g != "" {
				t.Fatalf("round %d, a mode %04o and no ACL (directory: %v): %s", i, mode, isDir, g)
			}
			if sticky && mode&0o022 != 0 {
				stickyDirs++
			}

			// As a POSIX file system holds it.
			src = aclmap.Source{System: aclmap.POSIX, ACL: raw, IsDir: isDir, Mode: mode, UID: 1000, GID: 100}
			if g := gainByKeys(t, &src, o, byPOSIX); g != "" {
				t.Fatalf("round %d, a POSIX ACL beside mode %04o (directory: %v):\n%s\n%s", i, mode, isDir, a.String(), g)
			}

			// As a Linux NFS server shows it.
			src = shownByServer(t, ids, &a, isDir)
			src.Mode = mode
			if g := gainByKeys(t, &src, o, byPOSIX); g != "" {
				var shown nfs4acl.ACL
				_ = nfs4acl.Decode(&shown, src.ACL)
				t.Fatalf("round %d, shown by a Linux NFS server beside mode %04o (directory: %v):\n%s\nshown as\n%s\n%s", i, mode, isDir, a.String(), shown.String(), g)
			}

			// The same entries, and entries made up, on servers that
			// keep NFSv4 ACLs.
			var shown nfs4acl.ACL
			if err := nfs4acl.Decode(&shown, src.ACL); err != nil {
				t.Fatal(err)
			}
			for _, acl := range []nfs4acl.ACL{shown, randomNFS4(rng, isDir)} {
				for _, sys := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41} {
					acl.HasFlags = sys.ACLFlags
					enc, err := nfs4acl.Append(nil, &acl)
					if err != nil {
						t.Fatal(err)
					}
					src = aclmap.Source{System: sys, ACL: enc, IsDir: isDir, Mode: mode, UID: 1000, GID: 100}
					if g := gainByKeys(t, &src, o, func(who *aclmaptest.Requester) ability {
						return byNFS4ACL(&acl, aclmaptest.Object{OwnerUID: 1000, OwnerGID: 100, IsDir: isDir}, who)
					}); g != "" {
						t.Fatalf("round %d, from %v beside mode %04o (directory: %v):\n%s\n%s", i, sys, mode, isDir, acl.String(), g)
					}
					md := map[string]string{}
					if _, err := objmeta.Encode(md, &src, nil); err != nil {
						t.Fatal(err)
					}
					key, _, _ := asOtherToolsRead(t, objmeta.S3, md)
					if key&0o077 != 0 {
						groupBits++
					}
					if key&0o700 != 0 {
						ownerBits++
					}
				}
			}
		}
	}
	// The test says little if the keys never show anything.
	if groupBits < rounds/10 || ownerBits < rounds || stickyDirs < rounds/50 {
		t.Errorf("in %d rounds the keys of an NFSv4 ACL showed bits for the group or for everyone %d times and bits for the owner %d times, and %d sticky directories had a w to lose", rounds, groupBits, ownerBits, stickyDirs)
	}
	t.Logf("%d rounds; the keys of an NFSv4 ACL showed bits for the group or everyone %d times, for the owner %d times; %d sticky directories with w for others", rounds, groupBits, ownerBits, stickyDirs)
}

// TestKeysOfRolesAgreeWithTheTranslation holds the mode key of an NFSv4 ACL
// that allows things to the three roles against the translation of the same
// source for a POSIX file system: the bits are those the translation comes
// to, as far as the mode of the source has them. The package works them out
// itself, so that nothing is translated on the way in, and this is what
// keeps the two readings one.
func TestKeysOfRolesAgreeWithTheTranslation(t *testing.T) {
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	data := []uint32{nfs4acl.ReadData, nfs4acl.WriteData, nfs4acl.AppendData, nfs4acl.Execute, nfs4acl.DeleteChild}
	mask := func(n int) uint32 {
		m := uint32(nfs4acl.ReadAttributes | nfs4acl.ReadACL | nfs4acl.Synchronize)
		for i, b := range data {
			if n&(1<<i) != 0 {
				m |= b
			}
		}
		return m
	}
	step := 7
	if testing.Short() {
		step = 97
	}
	compared, refused := 0, 0
	for n := 0; n < 1<<15; n += step {
		acl := nfs4acl.ACL{ACEs: []nfs4acl.ACE{
			{Type: nfs4acl.Allow, Who: nfs4acl.Owner, Mask: mask(n) | nfs4acl.WriteACL | nfs4acl.WriteAttributes},
			{Type: nfs4acl.Allow, Who: nfs4acl.Group, Mask: mask(n >> 5)},
			{Type: nfs4acl.Allow, Who: nfs4acl.Everyone, Mask: mask(n >> 10)},
		}}
		for _, c := range []struct {
			isDir bool
			mode  uint32
		}{{false, 0o777}, {true, 0o777}, {true, 0o1777}, {true, 0o3777}, {false, 0o640}, {true, 0o2750}} {
			if !c.isDir && n&(1<<4|1<<9|1<<14) != 0 {
				continue // DELETE_CHILD on a file says nothing new
			}
			for _, sys := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer} {
				acl.HasFlags = sys.ACLFlags
				enc, err := nfs4acl.Append(nil, &acl)
				if err != nil {
					t.Fatal(err)
				}
				src := aclmap.Source{System: sys, ACL: enc, IsDir: c.isDir, Mode: c.mode, UID: 1000, GID: 100}
				md := map[string]string{}
				if _, err := objmeta.Encode(md, &src, nil); err != nil {
					t.Fatal(err)
				}
				key, _, _ := asOtherToolsRead(t, objmeta.S3, md)
				res, err := tr.Translate(context.Background(), src)
				if err != nil {
					refused++
					continue
				}
				base, ok := objmeta.BaselineFor(&res)
				if !ok {
					t.Fatalf("%v, directory %v, mode %04o:\n%s\nno baseline for the translation", sys, c.isDir, c.mode, acl.String())
				}
				compared++
				if want := c.mode&0o7000 | c.mode&base.Mode&0o777; key != want {
					t.Fatalf("%v, directory %v, mode %04o:\n%s\nthe key shows %04o, and the translation comes to %04o (level %v)\n%v", sys, c.isDir, c.mode, acl.String(), key, want, res.Level, res.Report)
				}
			}
		}
	}
	if compared < 1000 {
		t.Errorf("%d sources compared", compared)
	}
	t.Logf("%d sources compared, %d that the translation refuses", compared, refused)
}

// TestOwnerBitsOfTheKeys: rule O8 for the owner. The owner's bits of the
// keys are what the ACL gives the owner, whoever that is and whatever groups
// they are in, and never the owner's bits of the mode on faith. (They were
// those of the mode.)
func TestOwnerBitsOfTheKeys(t *testing.T) {
	ownerReads, _ := posixRaw(t, "user::r--\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	for _, c := range []struct {
		name string
		src  aclmap.Source
		key  string
	}{
		// The owner may be in the group.
		{"NFSv4: a deny for a group in front", aclmap.Source{System: aclmap.NFSv4, Mode: 0o644,
			ACL: nfs4Raw(t, "D:g:2001:wa\nA::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:rtcy", false)}, "0100400"},
		{"NFSv4: a deny for the owning group in front", aclmap.Source{System: aclmap.NFSv4, Mode: 0o604,
			ACL: nfs4Raw(t, "D::GROUP@:r\nA::OWNER@:rwatTcCy\nA::EVERYONE@:rtcy", false)}, "0100200"},
		// The owner may be bob, or one of those who logged in.
		{"NFSv4: a deny for a name in front", aclmap.Source{System: aclmap.NFSv4, Mode: 0o755,
			ACL: nfs4Raw(t, "D::bob@example.com:x\nA::OWNER@:rwaxtTcCy\nA::EVERYONE@:rxtcy", false)}, "0100600"},
		{"NFSv4: a deny for a role in front", aclmap.Source{System: aclmap.NFSv4, Mode: 0o644,
			ACL: nfs4Raw(t, "D::AUTHENTICATED@:wa\nA::OWNER@:rwatTcCy\nA::EVERYONE@:rtcy", false)}, "0100400"},
		// A deny behind the allow takes nothing.
		{"NFSv4: the same deny behind the owner's entry", aclmap.Source{System: aclmap.NFSv4, Mode: 0o644,
			ACL: nfs4Raw(t, "A::OWNER@:rwatTcCy\nD:g:2001:wa\nA::GROUP@:rtcy\nA::EVERYONE@:rtcy", false)}, "0100600"},
		// What EVERYONE@ is allowed the owner has too; what a group or
		// a name is allowed says nothing about the owner.
		{"NFSv4: the owner has it through everyone", aclmap.Source{System: aclmap.NFSv4, Mode: 0o755,
			ACL: nfs4Raw(t, "A::bob@example.com:rwatcy\nA::EVERYONE@:rxtcy", false)}, "0100500"},
		{"NFSv4: only a group has it", aclmap.Source{System: aclmap.NFSv4, Mode: 0o770,
			ACL: nfs4Raw(t, "A:g:eng@example.com:rwaxtcy\nA::bob@example.com:rtcy", false)}, "0100000"},
		// In a directory, w lets the owner remove what is in it.
		{"NFSv4.1: the owner of a directory may add and not remove", aclmap.Source{System: aclmap.NFSv41, IsDir: true, Mode: 0o755,
			ACL: nfs4Raw(t, "A::OWNER@:rwaxtTcCy\nA::bob@example.com:rxtcy\nA::GROUP@:rxtcy\nA::EVERYONE@:rxtcy", true)}, "0040500"},
		{"NFSv4.1: the same in a sticky directory", aclmap.Source{System: aclmap.NFSv41, IsDir: true, Mode: 0o1755,
			ACL: nfs4Raw(t, "A::OWNER@:rwaxtTcCy\nA::bob@example.com:rxtcy\nA::GROUP@:rxtcy\nA::EVERYONE@:rxtcy", true)}, "0041500"},
		// A mode beside the ACL that shows more than its entries give.
		{"a Linux NFS server: a mode that shows more", aclmap.Source{System: aclmap.LinuxNFSServer, Mode: 0o740,
			ACL: nfs4Raw(t, "A::OWNER@:rtTcCy\nA::1001:rtcy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy", false)}, "0100400"},
		{"POSIX: a mode that shows more", aclmap.Source{System: aclmap.POSIX, Mode: 0o740, ACL: ownerReads}, "0100400"},
		// No entry for the owner, and one among what the directory
		// hands down that has nothing to do with the directory itself.
		{"NFSv4: nothing for the owner but what everyone has", aclmap.Source{System: aclmap.NFSv4, IsDir: true, Mode: 0o755,
			ACL: nfs4Raw(t, "A::GROUP@:rxtcy\nA::EVERYONE@:rxtcy\nD:fdi:bob@example.com:w", false)}, "0040555"},
	} {
		c.src.UID, c.src.GID = 1000, 100
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &c.src, nil); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if md["file-permissions"] != c.key {
			t.Errorf("%s: the mode key is %s, want %s", c.name, md["file-permissions"], c.key)
		}
		// The record has what the source had.
		rec, err := objmeta.Decode(md, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got, err := rec.Source(nil); err != nil || !sameSource(got, c.src) {
			t.Errorf("%s: %v\n got %+v\nwant %+v", c.name, err, got, c.src)
		}
	}
}

// TestWhatADirectoryHandsDownAndTheKeys: rule O8, "what a directory hands to
// new objects is not part of the mode key". An entry for new objects alone,
// whatever it says and for whomever, leaves the key as it is. (A deny for a
// name there turned 0040755 into 0040700.)
func TestWhatADirectoryHandsDownAndTheKeys(t *testing.T) {
	roles := "A::OWNER@:rwaxDtTcCy\nA::GROUP@:rxtcy\nA::EVERYONE@:rxtcy"
	for _, more := range []string{
		"",
		"\nA:fdi:1001:rwaxDtcy",
		"\nA:fdi:bob@example.com:rwaxDtcy",
		"\nD:fdi:1001:w",
		"\nD:fdi:bob@example.com:w",
		"\nD:fdig:2002:rwaxDtTcCy",
		"\nD:fdi:AUTHENTICATED@:rwaxD",
		"\nU:fdi:EVERYONE@:w",
	} {
		for _, sys := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41} {
			src := aclmap.Source{System: sys, ACL: nfs4Raw(t, roles+more, sys.ACLFlags), IsDir: true, Mode: 0o755, UID: 1000, GID: 100}
			md := map[string]string{}
			if _, err := objmeta.Encode(md, &src, nil); err != nil {
				t.Fatal(err)
			}
			if md["file-permissions"] != "0040755" {
				t.Errorf("%v, with %q for new objects: the mode key is %s, want 0040755", sys, more, md["file-permissions"])
			}
		}
	}
	// An audit or an alarm entry on the object itself says nothing about
	// who may do what either.
	for _, typ := range []uint32{nfs4acl.Audit, nfs4acl.Alarm} {
		a, err := nfs4acl.Parse("A::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:rtcy")
		if err != nil {
			t.Fatal(err)
		}
		a.ACEs = append([]nfs4acl.ACE{{Type: typ, Flags: nfs4acl.SuccessfulAccess, Who: nfs4acl.Everyone, Mask: nfs4acl.WriteData}}, a.ACEs...)
		raw, err := nfs4acl.Append(nil, &a)
		if err != nil {
			t.Fatal(err)
		}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &aclmap.Source{System: aclmap.NFSv4, ACL: raw, Mode: 0o644, UID: 1000, GID: 100}, nil); err != nil {
			t.Fatal(err)
		}
		if md["file-permissions"] != "0100644" {
			t.Errorf("an entry of type %d in front of the three allows: the mode key is %s, want 0100644", typ, md["file-permissions"])
		}
	}
}

// TestThreeDigitsAndAStickyDirectory: rule O8 in the spelling that has three
// digits for the mode. They cannot say that a directory is sticky, and a
// tool that applies them makes one in which whoever may write removes what
// others own. So in that spelling the keys show the group and everyone else
// no w. What the source had is in the record, which then says more than its
// keys and is stale once a key changes (O5). (The digits were 777 for /tmp.)
func TestThreeDigitsAndAStickyDirectory(t *testing.T) {
	gcs := &objmeta.Options{Dialect: objmeta.GCS}
	roles := nfs4Raw(t, "A::OWNER@:rwaxDtTcCy\nA::GROUP@:rwaxtcy\nA::EVERYONE@:rxtcy", false)
	for _, c := range []struct {
		name   string
		src    aclmap.Source
		o      objmeta.Options
		digits string // the three digits
		shown  uint32 // Record.Mode: the digits, and the two bits of a directory from the record
		more   bool   // the record says more than its keys
		other  string // the S3 key of the same source
	}{
		{"a mode 1777 (/tmp)", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o1777}, objmeta.Options{}, "755", 0o1755, true, "0041777"},
		{"a mode 3775", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o3775}, objmeta.Options{}, "755", 0o3755, true, "0043775"},
		{"a mode 1755, which has no w to lose", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o1755}, objmeta.Options{}, "755", 0o1755, false, "0041755"},
		{"a mode 2775, which is not sticky", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o2775}, objmeta.Options{}, "775", 0o2775, false, "0042775"},
		{"a file 1777, which is no directory", aclmap.Source{System: aclmap.POSIX, Mode: 0o1777}, objmeta.Options{}, "777", 0o777, false, "0100777"},
		// The group may add files and not remove those of others: in a
		// sticky directory that is what w is.
		{"NFSv4 roles in a sticky directory", aclmap.Source{System: aclmap.NFSv4, ACL: roles, IsDir: true, Mode: 0o1775}, objmeta.Options{}, "755", 0o1755, true, "0041775"},
		{"the same, not sticky", aclmap.Source{System: aclmap.NFSv4, ACL: roles, IsDir: true, Mode: 0o775}, objmeta.Options{}, "755", 0o755, true, "0040755"},
		{"a baseline 1777 for a descriptor", aclmap.Source{System: aclmap.SMB, ACL: sdRaw(t, sddl), IsDir: true},
			objmeta.Options{Baseline: &objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o1777}}, "755", 0o1755, true, "0041777"},
	} {
		if c.src.System.Model != aclmap.SecurityDescriptor {
			c.src.UID, c.src.GID = 1000, 100
		}
		o := c.o
		o.Dialect = objmeta.GCS
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &c.src, &o); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if md["goog-reserved-posix-mode"] != c.digits {
			t.Errorf("%s: the three digits are %s, want %s", c.name, md["goog-reserved-posix-mode"], c.digits)
		}
		s3 := map[string]string{}
		if _, err := objmeta.Encode(s3, &c.src, &c.o); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if s3["file-permissions"] != c.other {
			t.Errorf("%s: the S3 key is %s, want %s", c.name, s3["file-permissions"], c.other)
		}

		// In step with its keys: the record shows what they show, and
		// gives back what the source had.
		was := c.src
		if !was.IsDir {
			was.Mode &= 0o777 // the special bits of a file need the option
		}
		rec, err := objmeta.Decode(md, gcs)
		if err != nil || rec.Stale || rec.Mode != c.shown || rec.IsDir != c.src.IsDir {
			t.Errorf("%s: %v, stale %v, directory %v, mode %04o, want %04o", c.name, err, rec.Stale, rec.IsDir, rec.Mode, c.shown)
		}
		if got, err := rec.Source(nil); err != nil || !sameSource(got, was) {
			t.Errorf("%s: %v\n got %+v\nwant %+v", c.name, err, got, was)
		}
		if only, err := rec.ModeOnly(); err != nil || only.Mode != c.shown || only.IsDir != c.src.IsDir {
			t.Errorf("%s: by the keys alone %+v, %v, want mode %04o", c.name, only, err, c.shown)
		}
		if !c.src.IsDir {
			continue
		}

		for change, key := range map[string][2]string{
			"a chown":                               {"goog-reserved-posix-uid", "1001"},
			"a chmod to 770":                        {"goog-reserved-posix-mode", "770"},
			"the sticky bit said in a fourth digit": {"goog-reserved-posix-mode", fmt.Sprintf("%04o", c.shown)},
		} {
			changed := map[string]string{}
			for k, v := range md {
				changed[k] = v
			}
			changed[key[0]] = key[1]
			wantMode, wantUID, isChange := c.shown, uint32(1000), true
			switch change {
			case "a chown":
				wantUID = 1001
			case "a chmod to 770":
				// Three new digits are the newer word on the nine
				// bits, and the two bits of a directory stay (S8).
				wantMode = c.shown&0o3000 | 0o770
			default:
				// It says what the key and the record said together.
				isChange = false
			}
			rec, err := objmeta.Decode(changed, gcs)
			if err != nil || rec.Stale != (isChange && c.more) || rec.Mode != wantMode || rec.UID != wantUID || !rec.IsDir {
				t.Errorf("%s, %s: %v, stale %v, mode %04o, uid %d; want stale %v, mode %04o, uid %d", c.name, change, err, rec.Stale, rec.Mode, rec.UID, isChange && c.more, wantMode, wantUID)
				continue
			}
			if only, err := rec.ModeOnly(); err != nil || only.Mode != wantMode || only.UID != wantUID || !only.IsDir {
				t.Errorf("%s, %s, by the keys alone: %+v, %v", c.name, change, only, err)
			}
			if !rec.Stale {
				continue
			}
			if _, err := rec.Source(nil); !errors.Is(err, objmeta.ErrStale) {
				t.Errorf("%s, %s: Source: %v", c.name, change, err)
			}
			rec.Stale = false
			if got, err := rec.Source(nil); err != nil || !sameSource(got, was) {
				t.Errorf("%s, %s, the record chosen: %v\n got %+v\nwant %+v", c.name, change, err, got, was)
			}
		}
	}
}

// TestKeysThatAppearOnARecordWithoutKeys: rules O4 and O5. A security
// descriptor recorded without a Baseline has no keys. Keys that are there
// later were added since: the record is stale, each key counts as a change,
// and by the keys alone the object is what the record says it is, a
// directory with the two bits of a directory. (A mode key without a file
// type was cut as the mode of a file, and the directory lost them.)
func TestKeysThatAppearOnARecordWithoutKeys(t *testing.T) {
	src := aclmap.Source{System: aclmap.SMB, ACL: sdRaw(t, sddl), IsDir: true}
	for _, c := range []struct {
		d     objmeta.Dialect
		value string
		want  uint32
	}{
		{objmeta.GCS, "1777", 0o1777},
		{objmeta.GCS, "3777", 0o3777},
		{objmeta.GCS, "777", 0o777},
		{objmeta.S3, "1777", 0o1777},
		{objmeta.S3, "0001777", 0o1777},
		{objmeta.S3, "0041777", 0o1777},
		{objmeta.S3, "0047777", 0o3777}, // and no set-user-id bit
		{objmeta.AzureBlob, "01777", 0o1777},
		{objmeta.AzureBlob, "17407", 0o1777},
	} {
		o := &objmeta.Options{Dialect: c.d}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &src, o); err != nil {
			t.Fatal(err)
		}
		owner, group, mode, _ := keyNames(c.d)
		if _, ok := md[mode]; ok || len(md) != 1 {
			t.Fatalf("%v: a descriptor without a baseline was recorded with %v", c.d, md)
		}
		md[owner], md[group], md[mode] = "1000", "100", c.value
		rec, err := objmeta.Decode(md, o)
		if err != nil || !rec.Stale {
			t.Fatalf("%v, %s=%s: %v, stale %v", c.d, mode, c.value, err, rec.Stale)
		}
		only, err := rec.ModeOnly()
		if err != nil || !only.IsDir || only.Mode != c.want {
			t.Errorf("%v, %s=%s on a record of a directory: by the keys alone mode %04o, directory %v, %v; want %04o", c.d, mode, c.value, only.Mode, only.IsDir, err, c.want)
		}
	}
	// One key is enough to be a change.
	for _, d := range dialects {
		owner, group, _, _ := keyNames(d)
		for _, key := range []string{owner, group} {
			o := &objmeta.Options{Dialect: d}
			md := map[string]string{}
			if _, err := objmeta.Encode(md, &src, o); err != nil {
				t.Fatal(err)
			}
			md[key] = "1000"
			rec, err := objmeta.Decode(md, o)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := rec.Source(nil); !rec.Stale || !errors.Is(err, objmeta.ErrStale) {
				t.Errorf("%v: the key %s appeared on a record written without keys: stale %v, Source: %v", d, key, rec.Stale, err)
			}
		}
	}
}

// TestAKeyThatCallsTheObjectAnotherKind: rules O4 and O5. A mode key with a
// file type says what kind of object this is now. By the keys alone a file
// gets no special bit, also when the record is one of a sticky directory;
// and a record that the caller chooses over its keys comes back as it was
// written, the kind of object included.
func TestAKeyThatCallsTheObjectAnotherKind(t *testing.T) {
	access, _ := posixRaw(t, "user::rwx\ngroup::rwx\ngroup:2001:rwx\nmask::rwx\nother::rwx")
	dir := aclmap.Source{System: aclmap.POSIX, ACL: access, IsDir: true, Mode: 0o1777, UID: 1000, GID: 100}
	for _, o := range []objmeta.Options{{}, {SpecialBits: true}, {Dialect: objmeta.AzureBlob, SpecialBits: true}} {
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &dir, &o); err != nil {
			t.Fatal(err)
		}
		k, v := modeKey(o.Dialect, 0o1777, false) // a file with the sticky bit
		if o.Dialect == (objmeta.Dialect{}) {
			k, v = modeKey(objmeta.S3, 0o1777, false)
		}
		md[k] = v
		rec, err := objmeta.Decode(md, &o)
		if err != nil {
			t.Fatal(err)
		}
		if only, err := rec.ModeOnly(); err != nil || only.IsDir || only.Mode != 0o777 {
			t.Errorf("%v: %s=%s over a record of a directory: by the keys alone mode %04o, directory %v, %v; a file gets no special bit by the keys", o.Dialect, k, v, only.Mode, only.IsDir, err)
		}
	}
	// The other way round: a file, and a key that says set-group-id sticky
	// directory. The two bits of a directory are kept.
	file := aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o777, UID: 1000, GID: 100}
	md := map[string]string{}
	if _, err := objmeta.Encode(md, &file, nil); err != nil {
		t.Fatal(err)
	}
	md["file-permissions"] = "0043777"
	rec, err := objmeta.Decode(md, nil)
	if err != nil {
		t.Fatal(err)
	}
	if only, err := rec.ModeOnly(); err != nil || !only.IsDir || only.Mode != 0o3777 {
		t.Errorf("0043777 over a record of a file: by the keys alone mode %04o, directory %v, %v", only.Mode, only.IsDir, err)
	}

	// A record without an ACL that says more than its keys, chosen over
	// them: it was written for a file with 0640, and that is what comes
	// back, whatever the key calls the object now.
	plain := aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 1000, GID: 100}
	for _, d := range []objmeta.Dialect{objmeta.S3, objmeta.AzureBlob} {
		o := &objmeta.Options{Dialect: d, Baseline: &objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o600}}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &plain, o); err != nil {
			t.Fatal(err)
		}
		k, v := modeKey(d, 0o600, true)
		md[k] = v
		rec, err := objmeta.Decode(md, o)
		if err != nil || !rec.Stale {
			t.Fatalf("%v: %v, stale %v", d, err, rec.Stale)
		}
		rec.Stale = false
		if got, err := rec.Source(nil); err != nil || got.IsDir || got.Mode != 0o640 {
			t.Errorf("%v: the record chosen over its keys: directory %v, mode %04o, %v; it was written for a file with 0640", d, got.IsDir, got.Mode, err)
		}
	}
}

// TestModeKeyGone: the mode key was dropped and the other two are in step.
// Record.HasMode is false then, and Record.Mode says nothing.
func TestModeKeyGone(t *testing.T) {
	src := aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o1777, UID: 1000, GID: 100}
	for _, d := range dialects {
		o := &objmeta.Options{Dialect: d, Baseline: &objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o700}}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &src, o); err != nil {
			t.Fatal(err)
		}
		_, _, mode, _ := keyNames(d)
		delete(md, mode)
		rec, err := objmeta.Decode(md, o)
		if err != nil {
			t.Fatal(err)
		}
		if rec.HasMode || rec.Mode != 0 {
			t.Errorf("%v: the mode key is gone, and the record has mode %04o (HasMode %v)", d, rec.Mode, rec.HasMode)
		}
		if _, err := rec.ModeOnly(); !errors.Is(err, objmeta.ErrNoRecord) {
			t.Errorf("%v: by the keys alone, without a mode: %v", d, err)
		}
	}
}

// TestBaselineForAGroupAboveItsMask: BaselineFor, for an ACL that names
// nobody and whose mask is below the entry of the owning group. The group
// bits are what the mask leaves the owning group.
func TestBaselineForAGroupAboveItsMask(t *testing.T) {
	tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	access, _ := posixRaw(t, "user::rw-\ngroup::rwx\nmask::r--\nother::---")
	res, err := tr.Translate(context.Background(), aclmap.Source{ACL: access, Mode: 0o640, UID: 1000, GID: 100})
	if err != nil {
		t.Fatal(err)
	}
	if base, ok := objmeta.BaselineFor(&res); !ok || base.Mode != 0o640 {
		t.Errorf("user::rw-,group::rwx,mask::r--,other::---: the baseline is %+v (%v), want mode 0640: the owning group gets r--", base, ok)
	}
}

// TestEncodeAndWhatIsNeitherFileNorDirectory: rule O4. A record says "a
// file" or "a directory", and its mode key is written with the type of one
// of the two. The st_mode of anything else is refused: that of a symbolic
// link, as lstat returns it, would become the mode 0777 of a file. (It was
// written so.)
func TestEncodeAndWhatIsNeitherFileNorDirectory(t *testing.T) {
	for name, mode := range map[string]uint32{
		"a symbolic link":    0o120777,
		"a character device": 0o020666,
		"a block device":     0o060660,
		"a pipe":             0o010644,
		"a socket":           0o140755,
	} {
		for _, d := range dialects {
			md := map[string]string{"other": "x"}
			_, err := objmeta.Encode(md, &aclmap.Source{System: aclmap.POSIX, Mode: mode, UID: 1000, GID: 100}, &objmeta.Options{Dialect: d})
			if !errors.Is(err, aclmap.ErrInvalid) || len(md) != 1 {
				t.Errorf("%v, the mode of %s (%#o): %v, %v", d, name, mode, err, md)
			}
		}
	}
	// With the type left out the caller says "a file", and with that of a
	// file or of a directory the mode says the same as IsDir.
	for _, src := range []aclmap.Source{
		{System: aclmap.POSIX, Mode: 0o666, UID: 1000, GID: 100},
		{System: aclmap.POSIX, Mode: 0o100666, UID: 1000, GID: 100},
		{System: aclmap.POSIX, IsDir: true, Mode: 0o040755, UID: 1000, GID: 100},
	} {
		if _, err := objmeta.Encode(map[string]string{}, &src, nil); err != nil {
			t.Errorf("mode %#o: %v", src.Mode, err)
		}
	}
}

// TestSetGroupIDOfAFileThroughABaseline: rule O8. The set-group-id bit of a
// file that runs with its group is not shown where the keys show no x for
// the group, and that holds for the keys a Baseline gives as it does for the
// keys Encode works out. BaselineFor is how a mover gets the keys of an
// NFSv4 source, so it is the usual road to such keys. (Through it a file
// 2750 whose ACL names somebody got the key 0102700; an independent reviewer
// found that.)
func TestSetGroupIDOfAFileThroughABaseline(t *testing.T) {
	access, _ := posixRaw(t, "user::rwx,user:1001:r-x,group::r-x,mask::r-x,other::---")
	for _, c := range []struct {
		name string
		src  aclmap.Source
	}{
		{"a POSIX file 2750 with an ACL that names a user", aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o2750, UID: 1000, GID: 100}},
		{"an NFSv4 file 2750 with an ACL that names a user", aclmap.Source{System: aclmap.NFSv4, ACL: nfs4Raw(t, "A::OWNER@:rwaxtTcCy\nA::1001:rxtcy\nA::GROUP@:rxtcy\nA::EVERYONE@:tcy", false), Mode: 0o2750, UID: 1000, GID: 100}},
	} {
		tr, err := aclmap.New(aclmap.Config{From: c.src.System, To: aclmap.POSIX, Resolver: mustIDs(t), Policy: aclmap.Policy{SpecialBits: true}})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), c.src)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		base, ok := objmeta.BaselineFor(&res)
		if !ok || res.Mode != 0o2750 {
			t.Fatalf("%s: the result has mode %04o, a baseline: %v", c.name, res.Mode, ok)
		}
		if base.Mode != 0o700 {
			t.Errorf("%s: BaselineFor gives mode %04o, want 0700", c.name, base.Mode)
		}
		// A baseline that a caller wrote by hand is held to the same.
		for _, b := range []objmeta.Baseline{base, {UID: 1000, GID: 100, Mode: 0o2700}, {UID: 1000, GID: 100, Mode: 0o2740}} {
			for _, d := range dialects {
				o := &objmeta.Options{Dialect: d, SpecialBits: true, Baseline: &b}
				md := map[string]string{}
				if _, err := objmeta.Encode(md, &c.src, o); err != nil {
					t.Fatal(err)
				}
				mode, _, _ := asOtherToolsRead(t, d, md)
				if mode&0o7000 != 0 || mode&0o777 != b.Mode&0o777 {
					t.Errorf("%s, baseline %04o, %v: the keys show mode %04o", c.name, b.Mode, d, mode)
				}
				rec, err := objmeta.Decode(md, &objmeta.Options{Dialect: d, SpecialBits: true})
				if err != nil {
					t.Fatal(err)
				}
				if only, err := rec.ModeOnly(); err != nil || only.Mode != b.Mode&0o777 {
					t.Errorf("%s, baseline %04o, %v: by the keys alone mode %04o, %v", c.name, b.Mode, d, only.Mode, err)
				}
				// The record itself gives back what the source had.
				if got, err := rec.Source(nil); err != nil || got.Mode != 0o2750 {
					t.Errorf("%s, baseline %04o, %v: the record gives mode %04o, %v", c.name, b.Mode, d, got.Mode, err)
				}
			}
		}
	}
	// A baseline that keeps the x of the group keeps the bit, and so does
	// one for a file that never ran with its group.
	plain := aclmap.Source{System: aclmap.POSIX, Mode: 0o2750, UID: 1000, GID: 100}
	other := aclmap.Source{System: aclmap.POSIX, Mode: 0o2640, UID: 1000, GID: 100}
	for _, c := range []struct {
		src  *aclmap.Source
		base uint32
		want uint32
	}{
		{&plain, 0o2710, 0o2710},
		{&plain, 0o2750, 0o2750},
		{&other, 0o2600, 0o2600},
		{&plain, 0o2700, 0o700},
	} {
		md := map[string]string{}
		if _, err := objmeta.Encode(md, c.src, &objmeta.Options{SpecialBits: true, Baseline: &objmeta.Baseline{UID: 1000, GID: 100, Mode: c.base}}); err != nil {
			t.Fatal(err)
		}
		if mode, _, _ := asOtherToolsRead(t, objmeta.S3, md); mode != c.want {
			t.Errorf("a file %04o with a baseline %04o: the keys show %04o, want %04o", c.src.Mode, c.base, mode, c.want)
		}
	}
	// A directory hands its group down with that bit, whatever x says.
	res := aclmap.Result{System: aclmap.POSIX, IsDir: true, Mode: 0o2750, ACL: access, HasOwner: true, HasGroup: true, UID: 1000, GID: 100}
	if base, ok := objmeta.BaselineFor(&res); !ok || base.Mode != 0o2700 {
		t.Errorf("a directory 2750 with an ACL that names a user: baseline %04o, %v", base.Mode, ok)
	}
}

// TestKeysThatAppearOnTheRecordOfAFile: rules O4 and O5. Keys that somebody
// adds to an object whose record was written without keys are keys alone:
// they are a change, they are read for the kind of object the record names,
// and they never give a file a special bit, whatever the reader asks for.
// (The test for such keys had a directory only, and three ways of breaking
// this for files went unnoticed; one handed a file the set-user-id bit.)
func TestKeysThatAppearOnTheRecordOfAFile(t *testing.T) {
	keyless := func(d objmeta.Dialect, isDir bool) map[string]string {
		t.Helper()
		src := aclmap.Source{System: aclmap.SMB, ACL: sdRaw(t, sddl), IsDir: isDir}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &src, &objmeta.Options{Dialect: d}); err != nil {
			t.Fatal(err)
		}
		if len(md) != 1 {
			t.Fatalf("%v: a descriptor without a baseline was recorded with %v", d, md)
		}
		return md
	}
	// spell writes a mode as somebody would who adds the key by hand.
	spell := func(d objmeta.Dialect, mode uint32, typ uint32) string {
		switch {
		case d == objmeta.AzureBlob && typ != 0:
			return strconv.FormatUint(uint64(typ|mode), 10)
		case d == objmeta.AzureBlob:
			return "0" + strconv.FormatUint(uint64(mode), 8)
		case typ != 0:
			return fmt.Sprintf("%07o", typ|mode)
		}
		return strconv.FormatUint(uint64(mode), 8)
	}
	const file, directory = 0o100000, 0o040000
	for _, d := range dialects {
		owner, group, mode, _ := keyNames(d)
		for _, c := range []struct {
			recordIsDir bool
			key         uint32
			typ         uint32 // the kind the key names, or 0
			wantDir     bool
			want        uint32
		}{
			// A file: no bit, with or without a kind in the key.
			{false, 0o4755, 0, false, 0o755},
			{false, 0o6755, 0, false, 0o755},
			{false, 0o7777, 0, false, 0o777},
			{false, 0o3777, 0, false, 0o777},
			{false, 0o4755, file, false, 0o755},
			{false, 0o6755, file, false, 0o755},
			// A key that calls the object a file, on the record of a
			// directory, is read as that of a file.
			{true, 0o3777, file, false, 0o777},
			// The record of a directory, and a key that names no kind or
			// the same: the two bits of a directory, and no set-user-id.
			{true, 0o3777, 0, true, 0o3777},
			{true, 0o7777, directory, true, 0o3777},
		} {
			if d == objmeta.GCS && c.typ != 0 {
				continue // that dialect has no kind in its key
			}
			for _, special := range []bool{false, true} {
				md := keyless(d, c.recordIsDir)
				md[owner], md[group], md[mode] = "0", "0", spell(d, c.key, c.typ)
				label := fmt.Sprintf("%v, %s=%s on the record of a directory %v, SpecialBits %v", d, mode, md[mode], c.recordIsDir, special)
				rec, err := objmeta.Decode(md, &objmeta.Options{Dialect: d, SpecialBits: special})
				if err != nil {
					t.Errorf("%s: %v", label, err)
					continue
				}
				only, err := rec.ModeOnly()
				if err != nil || !rec.Stale || only.IsDir != c.wantDir || only.Mode != c.want || rec.Mode != c.want {
					t.Errorf("%s: stale %v, Record.Mode %04o; by the keys alone a directory %v with mode %04o, %v; want a directory %v with mode %04o", label, rec.Stale, rec.Mode, only.IsDir, only.Mode, err, c.wantDir, c.want)
				}
			}
		}
	}
}

// TestTheRecordChosenComesBackWhole: rule O5. A caller that looks at a stale
// record and decides for it clears Stale, and Source then returns the record
// as it was written, the special bits of a file included: the choice for the
// record is a choice for all of it. (Nothing held that sentence: Source could
// drop the bits of a chosen record, with or without an ACL, unnoticed.)
func TestTheRecordChosenComesBackWhole(t *testing.T) {
	access, _ := posixRaw(t, "user::rwx,user:1001:r-x,group::r-x,mask::r-x,other::---")
	for _, d := range dialects {
		o := &objmeta.Options{Dialect: d, SpecialBits: true}
		// With an ACL, and the owner key changed.
		src := aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o4750, UID: 1000, GID: 100}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &src, o); err != nil {
			t.Fatal(err)
		}
		md[ownerKey(d)] = "4242"
		rec, err := objmeta.Decode(md, o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Source(nil); !rec.Stale || !errors.Is(err, objmeta.ErrStale) {
			t.Fatalf("%v: stale %v, Source: %v", d, rec.Stale, err)
		}
		rec.Stale = false
		if got, err := rec.Source(nil); err != nil || got.Mode != 0o4750 || got.UID != 1000 || got.GID != 100 || !slices.Equal(got.ACL, access) {
			t.Errorf("%v, with an ACL: the record chosen gives mode %04o, uid %d, gid %d, %v; want 4750, 1000, 100 as written", d, got.Mode, got.UID, got.GID, err)
		}

		// Without an ACL: a record that says more than its keys, by a
		// baseline, and the mode key changed.
		plain := aclmap.Source{System: aclmap.POSIX, Mode: 0o4755, UID: 1000, GID: 100}
		md = map[string]string{}
		if _, err := objmeta.Encode(md, &plain, &objmeta.Options{Dialect: d, SpecialBits: true, Baseline: &objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o700}}); err != nil {
			t.Fatal(err)
		}
		key, value := modeKey(d, 0o750, false)
		md[key] = value
		if rec, err = objmeta.Decode(md, o); err != nil {
			t.Fatal(err)
		}
		if _, err := rec.Source(nil); !rec.Stale || !errors.Is(err, objmeta.ErrStale) {
			t.Fatalf("%v, no ACL: stale %v, Source: %v", d, rec.Stale, err)
		}
		rec.Stale = false
		if got, err := rec.Source(nil); err != nil || got.Mode != 0o4755 || got.UID != 1000 {
			t.Errorf("%v, without an ACL: the record chosen gives mode %04o, uid %d, %v; want 4755 as written", d, got.Mode, got.UID, err)
		}
		// A reader that did not ask for special bits does not get them
		// by choosing the record either.
		if rec, err = objmeta.Decode(md, &objmeta.Options{Dialect: d}); err != nil {
			t.Fatal(err)
		}
		rec.Stale = false
		if got, err := rec.Source(nil); err != nil || got.Mode != 0o755 {
			t.Errorf("%v, without an ACL and without SpecialBits: mode %04o, %v; want 0755", d, got.Mode, err)
		}
	}
}

// TestStaleSaysWhatItIs: a record without an ACL can be stale too, where it
// says more than its keys, and the error does not speak of an ACL then.
func TestStaleSaysWhatItIs(t *testing.T) {
	src := aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o1777, UID: 1000, GID: 100}
	md := map[string]string{}
	if _, err := objmeta.Encode(md, &src, &objmeta.Options{Dialect: objmeta.GCS}); err != nil {
		t.Fatal(err)
	}
	md["goog-reserved-posix-mode"] = "700"
	rec, err := objmeta.Decode(md, &objmeta.Options{Dialect: objmeta.GCS})
	if err != nil || !rec.Stale || rec.HasACL {
		t.Fatalf("stale %v, an ACL %v, %v", rec.Stale, rec.HasACL, err)
	}
	if _, err := rec.Source(nil); !errors.Is(err, objmeta.ErrStale) || strings.Contains(err.Error(), "ACL") {
		t.Errorf("Source: %v", err)
	}
}

// TestAzureKeyWithoutAFileType: rule O4. In the Azure spelling the mode key
// is the st_mode in decimal, which always has a file type, or octal digits
// with a zero in front. A number with neither was not written by the tool
// the spelling is named after, and the two ways of reading it differ in who
// gets what: 700 read as decimal is a mode that gives the group everything.
// Such a key is refused. (It was read as decimal: of the 512 keys of three
// octal digits, 350 came back with bits for the group or for others that
// the digits do not have. An independent reviewer counted them.)
func TestAzureKeyWithoutAFileType(t *testing.T) {
	keys := func(mode string) map[string]string {
		return map[string]string{"posix_owner": "1000", "posix_group": "100", "permissions": mode}
	}
	o := &objmeta.Options{Dialect: objmeta.AzureBlob}
	refused := 0
	for m := range uint32(0o1000) {
		digits := fmt.Sprintf("%03o", m)
		rec, err := objmeta.Decode(keys(digits), o)
		if digits[0] == '0' {
			// A zero in front: octal, as the other style of the tool
			// writes it.
			only, oerr := rec.ModeOnly()
			if err != nil || oerr != nil || only.Mode != m {
				t.Errorf("permissions=%s: mode %04o, %v, %v; want %04o", digits, only.Mode, err, oerr, m)
			}
			continue
		}
		if !errors.Is(err, objmeta.ErrInvalid) {
			only, _ := rec.ModeOnly()
			t.Errorf("permissions=%s: read as mode %04o, %v; want it refused", digits, only.Mode, err)
			continue
		}
		refused++
	}
	if refused != 0o700 {
		t.Errorf("%d keys refused, want %d", refused, 0o700)
	}
	for _, c := range []struct {
		value string
		mode  uint32
		isDir bool
		err   error
	}{
		{"0", 0, false, objmeta.ErrInvalid},
		{"7", 0, false, objmeta.ErrInvalid},
		{"4095", 0, false, objmeta.ErrInvalid},
		{"0700", 0o700, false, nil},
		{"00", 0, false, nil},
		{"33216", 0o700, false, nil},   // 0100700
		{"16877", 0o755, true, nil},    // 0040755
		{"0100700", 0o700, false, nil}, // octal with its type
	} {
		rec, err := objmeta.Decode(keys(c.value), o)
		if c.err != nil {
			if !errors.Is(err, c.err) {
				t.Errorf("permissions=%s: %v, want %v", c.value, err, c.err)
			}
			continue
		}
		only, oerr := rec.ModeOnly()
		if err != nil || oerr != nil || only.Mode != c.mode || only.IsDir != c.isDir {
			t.Errorf("permissions=%s: mode %04o, directory %v, %v, %v; want %04o, %v", c.value, only.Mode, only.IsDir, err, oerr, c.mode, c.isDir)
		}
	}
	// What the package writes in this spelling always has its type, with a
	// baseline and without one, so it never writes what it refuses.
	for _, isDir := range []bool{false, true} {
		for mode := range uint32(0o10000) {
			src := aclmap.Source{System: aclmap.POSIX, IsDir: isDir, Mode: mode, UID: 1000, GID: 100}
			for _, base := range []*objmeta.Baseline{nil, {UID: 1000, GID: 100, Mode: mode & 0o700}} {
				md := map[string]string{}
				if _, err := objmeta.Encode(md, &src, &objmeta.Options{Dialect: objmeta.AzureBlob, SpecialBits: true, Baseline: base}); err != nil {
					t.Fatal(err)
				}
				n, err := strconv.ParseUint(md["permissions"], 10, 32)
				if err != nil || n < 0o10000 {
					t.Fatalf("mode %04o, directory %v: permissions=%q", mode, isDir, md["permissions"])
				}
				if _, err := objmeta.Decode(md, &objmeta.Options{Dialect: objmeta.AzureBlob, SpecialBits: true}); err != nil {
					t.Fatalf("mode %04o, directory %v: what Encode wrote is refused: %v", mode, isDir, err)
				}
			}
		}
	}
}

const people = `
	u1000 alice@example.com S-1-5-21-1-2-3-1000
	u1001 bob@example.com   S-1-5-21-1-2-3-1001
	g100  staff@example.com S-1-5-21-1-2-3-513
	g2001 eng@example.com   S-1-5-21-1-2-3-2001
`

func mustIDs(t testing.TB) *idmap.Table {
	t.Helper()
	ids, err := idmap.ParseTable(strings.NewReader(people))
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// shownByServer returns what a Linux NFS server shows for a file with the
// POSIX ACL a: the entries, by the library's writer for such a server, and
// the mode, whose group bits are the mask.
func shownByServer(t testing.TB, ids aclmap.Resolver, a *posixacl.ACL, isDir bool) aclmap.Source {
	t.Helper()
	raw, err := posixacl.Append(nil, a)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.LinuxNFSServer, Resolver: ids, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	mode := a.Mode()
	res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw, IsDir: isDir, Mode: mode, UID: 1000, GID: 100})
	if err != nil {
		t.Fatal(err)
	}
	return aclmap.Source{System: aclmap.LinuxNFSServer, ACL: res.ACL, IsDir: isDir, Mode: mode, UID: 1000, GID: 100}
}

// The people a mode alone tells apart, and one of each the ACLs here name.
var askers = []struct {
	name string
	who  aclmaptest.Requester
}{
	{"the owner", aclmaptest.Requester{UID: 1000, GIDs: []uint32{500}, User: "alice@example.com"}},
	{"the owner, who is in the owning group", aclmaptest.Requester{UID: 1000, GIDs: []uint32{100}, User: "alice@example.com", Groups: []string{"staff@example.com"}}},
	{"a member of the owning group", aclmaptest.Requester{UID: 1500, GIDs: []uint32{100}, User: "carol@example.com", Groups: []string{"staff@example.com"}}},
	{"bob", aclmaptest.Requester{UID: 1001, GIDs: []uint32{501}, User: "bob@example.com"}},
	{"bob, who is in the owning group", aclmaptest.Requester{UID: 1001, GIDs: []uint32{100}, User: "bob@example.com", Groups: []string{"staff@example.com"}}},
	{"a member of eng", aclmaptest.Requester{UID: 1600, GIDs: []uint32{2001}, User: "dave@example.com", Groups: []string{"eng@example.com"}}},
	{"somebody else", aclmaptest.Requester{UID: 1999, GIDs: []uint32{502}, User: "mallory@example.com"}},
}

// widerByKeys says who gets more by the keys alone than the source gave, or
// "". allows is the access check of the source, and shown the mode the
// source showed.
//
// The owner is measured by that mode: the owner's bits in the keys are those
// the source showed, or fewer. They give nobody else anything, and the owner
// of an object may change its permissions in any case. For a POSIX ACL, and
// for what a Linux NFS server shows, the owner's bits of the mode are the
// owner's entry of the ACL, so that nothing is let through there.
func widerByKeys(only *aclmap.Source, shown uint32, allows func(who *aclmaptest.Requester, want posixacl.Perm) bool) string {
	byMode := posixacl.FromMode(only.Mode & 0o777)
	obj := aclmaptest.Object{OwnerUID: only.UID, OwnerGID: only.GID, IsDir: only.IsDir}
	for i := range askers {
		who := &askers[i].who
		for _, want := range []posixacl.Perm{posixacl.Read, posixacl.Write, posixacl.Execute} {
			if !aclmaptest.LinuxAllows(&byMode, obj, who, want) || allows(who, want) {
				continue
			}
			if who.UID == only.UID && posixacl.Perm(shown>>6)&want == want {
				continue
			}
			return fmt.Sprintf("%s gets %v by the mode %04o", askers[i].name, want, only.Mode)
		}
	}
	return ""
}

// keysOf encodes src in the S3 spelling and returns the mode key with what
// the keys alone come to.
func keysOf(t testing.TB, src *aclmap.Source) (string, aclmap.Source) {
	t.Helper()
	md := map[string]string{}
	if _, err := objmeta.Encode(md, src, nil); err != nil {
		t.Fatal(err)
	}
	rec, err := objmeta.Decode(md, nil)
	if err != nil {
		t.Fatal(err)
	}
	only, err := rec.ModeOnly()
	if err != nil {
		t.Fatal(err)
	}
	return md["file-permissions"], only
}

// TestModeKeyAndTheMask: rule O8. A POSIX ACL with a mask and no named
// entry, as it is left when the last named entry is taken away: its mode is
// 0660, the group bits being the mask, and the owning group has r--. A Linux
// NFS server shows three entries for the three roles, which looks like a
// mode and nothing more. (The whole mode went into the keys, and by the keys
// alone the owning group could write.)
func TestModeKeyAndTheMask(t *testing.T) {
	ids := mustIDs(t)
	for _, c := range []struct {
		acl   string
		isDir bool
		key   string
	}{
		{"user::rw-\ngroup::r--\nmask::rw-\nother::---", false, "0100640"},
		{"user::rw-\ngroup::---\nmask::rw-\nother::---", false, "0100600"},
		{"user::rwx\ngroup::r-x\nmask::rwx\nother::r-x", true, "0040755"},
		// Nothing odd: the mode and the entries agree.
		{"user::rw-\ngroup::r--\nother::r--", false, "0100644"},
		{"user::rwx\ngroup::rwx\nother::---", true, "0040770"},
		// A named entry: the ACL says more than a mode, and the keys
		// show the owner's bits.
		{"user::rw-\nuser:1001:rw-\ngroup::r--\nmask::rw-\nother::---", false, "0100600"},
	} {
		access, _, err := posixacl.Parse(c.acl)
		if err != nil {
			t.Fatal(err)
		}
		src := shownByServer(t, ids, &access, c.isDir)
		key, only := keysOf(t, &src)
		if key != c.key {
			t.Errorf("%q, shown with mode %04o: the mode key is %s, want %s", c.acl, src.Mode, key, c.key)
		}
		obj := aclmaptest.Object{OwnerUID: 1000, OwnerGID: 100, IsDir: c.isDir}
		// The mode of a POSIX ACL has the owner's entry in its owner
		// bits, so 0 for the mode lets nothing through for the owner.
		if w := widerByKeys(&only, 0, func(who *aclmaptest.Requester, want posixacl.Perm) bool {
			return aclmaptest.LinuxAllows(&access, obj, who, want)
		}); w != "" {
			t.Errorf("%q: %s, and the ACL refuses it", c.acl, w)
		}
	}
}

// TestModeKeyOfNFS4Roles: rule O8 for a server that keeps NFSv4 ACLs. The
// entries are allows for the three roles; the mode the keys show is what
// they come to, and the mode the server showed counts only as a limit.
func TestModeKeyOfNFS4Roles(t *testing.T) {
	for _, c := range []struct {
		name  string
		acl   string
		isDir bool
		mode  uint32
		key   string
	}{
		{"the entries a server makes of 0640", "A::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy", false, 0o640, "0100640"},
		// Writing without appending is not what w stands for.
		{"the group may write and not append", "A::OWNER@:rwatTcCy\nA::GROUP@:rwtcy\nA::EVERYONE@:tcy", false, 0o660, "0100640"},
		{"a mode that shows more than the entries give", "A::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy", false, 0o666, "0100640"},
		{"entries that give more than the mode shows", "A::OWNER@:rwatTcCy\nA::EVERYONE@:rwatcy", false, 0o600, "0100600"},
		{"everyone, and so the group too", "A::OWNER@:rwatTcCy\nA::EVERYONE@:rtcy", false, 0o644, "0100644"},
		{"a directory the group may list and not change", "A::OWNER@:rwaxDtTcCy\nA::GROUP@:rwxtcy\nA::EVERYONE@:tcy", true, 0o770, "0040750"},
		// What new objects inherit is no part of what the directory
		// itself gives.
		{"a directory, and what new objects inherit", "A:fd:OWNER@:rwaxDtTcCy\nA:fd:GROUP@:rxtcy\nA:fd:EVERYONE@:tcy", true, 0o2750, "0042750"},
		{"the set-user-id bit is not shown", "A::OWNER@:rwaxtTcCy\nA::GROUP@:rxtcy\nA::EVERYONE@:rxtcy", false, 0o4755, "0100755"},
	} {
		for _, sys := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41} {
			src := aclmap.Source{System: sys, ACL: nfs4Raw(t, c.acl, sys.ACLFlags), IsDir: c.isDir, Mode: c.mode, UID: 1000, GID: 100}
			key, only := keysOf(t, &src)
			if key != c.key {
				t.Errorf("%s, from %v: the mode key is %s, want %s", c.name, sys, key, c.key)
			}
			acl, err := nfs4acl.Parse(c.acl)
			if err != nil {
				t.Fatal(err)
			}
			obj := aclmaptest.Object{OwnerUID: 1000, OwnerGID: 100, IsDir: c.isDir}
			// With entries for the three roles alone the owner's bits
			// are worked out too, so the owner is measured like
			// everybody else.
			if w := widerByKeys(&only, 0, func(who *aclmaptest.Requester, want posixacl.Perm) bool {
				return aclmaptest.PermOf(aclmaptest.NFS4Granted(&acl, obj, who), c.isDir)&want == want
			}); w != "" {
				t.Errorf("%s, from %v: %s, and the ACL does not give it", c.name, sys, w)
			}
		}
	}
}

// TestModeKeyNeverWider: rule O8 over generated sources of every kind. Each
// is recorded, and the keys alone are compared with the access check of the
// source for everybody a mode tells apart and for those the ACL names.
func TestModeKeyNeverWider(t *testing.T) {
	ids := mustIDs(t)
	rng := rand.New(rand.NewPCG(8, 15))
	perm := func() posixacl.Perm { return posixacl.Perm(rng.IntN(8)) }
	const rounds = 4000
	whole := 0
	for i := range rounds {
		isDir := rng.IntN(3) == 0
		a := posixacl.ACL{Entries: []posixacl.Entry{
			{Tag: posixacl.UserObj, Perm: perm()}, {Tag: posixacl.GroupObj, Perm: perm()}, {Tag: posixacl.Other, Perm: perm()},
		}}
		named := rng.IntN(3)
		if named&1 != 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.User, ID: 1001, Perm: perm()})
		}
		if named&2 != 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Group, ID: 2001, Perm: perm()})
		}
		if named != 0 || rng.IntN(2) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: perm()})
		}
		a.Sort()
		obj := aclmaptest.Object{OwnerUID: 1000, OwnerGID: 100, IsDir: isDir}
		byPOSIX := func(who *aclmaptest.Requester, want posixacl.Perm) bool {
			return aclmaptest.LinuxAllows(&a, obj, who, want)
		}

		// As a POSIX file system holds it.
		raw, err := posixacl.Append(nil, &a)
		if err != nil {
			t.Fatal(err)
		}
		src := aclmap.Source{System: aclmap.POSIX, ACL: raw, IsDir: isDir, Mode: a.Mode(), UID: 1000, GID: 100}
		if _, only := keysOf(t, &src); widerByKeys(&only, 0, byPOSIX) != "" {
			t.Fatalf("round %d, POSIX:\n%s\n%s", i, a.String(), widerByKeys(&only, 0, byPOSIX))
		}

		// As a Linux NFS server shows it.
		src = shownByServer(t, ids, &a, isDir)
		_, only := keysOf(t, &src)
		if w := widerByKeys(&only, 0, byPOSIX); w != "" {
			t.Fatalf("round %d, shown by a Linux NFS server with mode %04o:\n%s\n%s", i, src.Mode, a.String(), w)
		}
		if only.Mode&0o077 != 0 {
			whole++
		}

		// The same entries on a server that keeps NFSv4 ACLs, with the
		// mode a server shows for them or any other.
		var acl nfs4acl.ACL
		if err := nfs4acl.Decode(&acl, src.ACL); err != nil {
			t.Fatal(err)
		}
		src.System = aclmap.NFSv4
		if rng.IntN(2) == 0 {
			src.Mode = uint32(rng.IntN(0o1000))
		}
		_, only = keysOf(t, &src)
		if w := widerByKeys(&only, src.Mode, func(who *aclmaptest.Requester, want posixacl.Perm) bool {
			return aclmaptest.PermOf(aclmaptest.NFS4Granted(&acl, obj, who), isDir)&want == want
		}); w != "" {
			t.Fatalf("round %d, an NFSv4 ACL with mode %04o:\n%s\n%s", i, src.Mode, acl.String(), w)
		}
		if only.Mode&^src.Mode&0o777 != 0 {
			t.Fatalf("round %d: the keys show %04o for a source with mode %04o", i, only.Mode, src.Mode)
		}
	}
	// The test says little if the keys never show more than the owner. A
	// Linux NFS server shows an ACL without a deny only where the owner has
	// what the group has and the group what everyone has, which is a few
	// in a hundred of what is made up here.
	if whole < rounds/50 {
		t.Errorf("the keys showed bits for the group or for everyone in %d of %d rounds", whole, rounds)
	}
}

// TestKeyChangeAndTheBitsOfADirectory: rules S8 and O4, "the two bits of a
// directory are kept always". In the spelling with three digits the mode key
// has no place for them, and that the object is a directory is in the record
// alone. (After any change of a key the bits were gone, and the record was
// not called stale.)
//
// The digits of a sticky directory show nobody but its owner a w (O8), so
// the record of one that others may write to says more than its keys: a
// changed key makes it stale, like any record that does. A directory that
// only gives its group to new objects has all it says in its digits and its
// two bits, and there the key is the newer word.
func TestKeyChangeAndTheBitsOfADirectory(t *testing.T) {
	o := &objmeta.Options{Dialect: objmeta.GCS}
	for _, bit := range []uint32{0o1000, 0o2000, 0o3000} {
		src := aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: bit | 0o777, UID: 1000, GID: 100}
		sticky := bit&0o1000 != 0
		digits, shown := "777", bit|0o777
		if sticky {
			digits, shown = "755", bit|0o755
		}
		for _, c := range []struct {
			name, key, value string
			mode, uid        uint32
			changed          bool
		}{
			{"nothing", "goog-reserved-posix-mode", digits, shown, 1000, false},
			{"a chmod", "goog-reserved-posix-mode", "775", bit | 0o775, 1000, true},
			{"a chown", "goog-reserved-posix-uid", "1001", shown, 1001, true},
			// A fourth digit says something about the bits, a zero too.
			{"a chmod that names the sticky bit", "goog-reserved-posix-mode", "1770", 0o1770, 1000, true},
			{"a chmod that names no bit", "goog-reserved-posix-mode", "0770", 0o770, 1000, true},
		} {
			md := map[string]string{}
			if _, err := objmeta.Encode(md, &src, o); err != nil {
				t.Fatal(err)
			}
			if md["goog-reserved-posix-mode"] != digits {
				t.Fatalf("%04o: the three digits are %s, want %s", src.Mode, md["goog-reserved-posix-mode"], digits)
			}
			md[c.key] = c.value
			rec, err := objmeta.Decode(md, o)
			stale := c.changed && sticky
			if err != nil || rec.Stale != stale || !rec.IsDir || rec.Mode != c.mode {
				t.Errorf("%04o, %s: %v, stale %v, directory %v, mode %04o, want %04o and stale %v", src.Mode, c.name, err, rec.Stale, rec.IsDir, rec.Mode, c.mode, stale)
				continue
			}
			if only, err := rec.ModeOnly(); err != nil || !only.IsDir || only.Mode != c.mode || only.UID != c.uid || only.GID != 100 {
				t.Errorf("%04o, %s, by the keys alone: %+v, %v", src.Mode, c.name, only, err)
			}
			got, err := rec.Source(nil)
			switch {
			case stale:
				// The caller has to choose, and the record gives
				// back what was recorded.
				if !errors.Is(err, objmeta.ErrStale) {
					t.Errorf("%04o, %s: Source: %v", src.Mode, c.name, err)
				}
				rec.Stale = false
				if got, err = rec.Source(nil); err != nil || !sameSource(got, src) {
					t.Errorf("%04o, %s, the record chosen: %+v, %v", src.Mode, c.name, got, err)
				}
			case !c.changed:
				// In step with its keys: what the source had.
				if err != nil || !sameSource(got, src) {
					t.Errorf("%04o, %s: Source: %+v, %v", src.Mode, c.name, got, err)
				}
			default:
				// The key is the newer word.
				if err != nil || !got.IsDir || got.Mode != c.mode || got.UID != c.uid || got.GID != 100 {
					t.Errorf("%04o, %s: Source: %+v, %v", src.Mode, c.name, got, err)
				}
			}
		}
	}
	// A directory that had no such bit gets one from a key that names it:
	// the two bits give nobody anything.
	md := map[string]string{}
	if _, err := objmeta.Encode(md, &aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o755, UID: 1000, GID: 100}, o); err != nil {
		t.Fatal(err)
	}
	md["goog-reserved-posix-mode"] = "3777"
	if rec, err := objmeta.Decode(md, o); err != nil || rec.Stale || !rec.IsDir || rec.Mode != 0o3777 {
		t.Errorf("%v, %+v", err, rec)
	}
	// And the set-user-id bit comes from no key.
	md["goog-reserved-posix-mode"] = "7777"
	if rec, err := objmeta.Decode(md, &objmeta.Options{Dialect: objmeta.GCS, SpecialBits: true}); err != nil || rec.Mode != 0o3777 {
		t.Errorf("%v, %+v", err, rec)
	}

	// With the file type and four digits in the key, the key says all of
	// it, and a bit it no longer has is gone.
	for _, d := range []objmeta.Dialect{objmeta.S3, objmeta.AzureBlob} {
		o := &objmeta.Options{Dialect: d}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o1777, UID: 1000, GID: 100}, o); err != nil {
			t.Fatal(err)
		}
		key, value := "file-permissions", "0040775"
		if d == objmeta.AzureBlob {
			key, value = "permissions", "16893"
		}
		md[key] = value
		if rec, err := objmeta.Decode(md, o); err != nil || rec.Stale || !rec.IsDir || rec.Mode != 0o775 {
			t.Errorf("%v: %v, %+v", d, err, rec)
		}
	}
}

// modeKey spells a mode as the dialect does.
func modeKey(d objmeta.Dialect, mode uint32, isDir bool) (key, value string) {
	typ := uint32(0o100000)
	if isDir {
		typ = 0o040000
	}
	switch d {
	case objmeta.GCS:
		return "goog-reserved-posix-mode", fmt.Sprintf("%03o", mode)
	case objmeta.AzureBlob:
		return "permissions", fmt.Sprint(typ | mode)
	}
	return "file-permissions", fmt.Sprintf("%07o", typ|mode)
}

func ownerKey(d objmeta.Dialect) string {
	switch d {
	case objmeta.GCS:
		return "goog-reserved-posix-uid"
	case objmeta.AzureBlob:
		return "posix_owner"
	}
	return "file-owner"
}

// TestWhichRecordsAreStale: rule O5. A record that says more than the keys
// do is stale when a key changes: one with an ACL, in the metadata or in a
// sidecar, one of a security descriptor, and one that keeps what the source
// had while the keys show a Baseline. A record that holds only what the keys
// have no place for is not: the key is the newer word there.
func TestWhichRecordsAreStale(t *testing.T) {
	access, _ := posixRaw(t, "user::rw-\nuser:1001:rw-\ngroup::r--\nmask::rw-\nother::---")
	base := &objmeta.Baseline{UID: 1000, GID: 100, Mode: 0o600}
	for _, d := range dialects {
		for _, c := range []struct {
			name    string
			src     aclmap.Source
			o       objmeta.Options
			stale   bool
			stamped bool // the record is there at all
		}{
			{"an ACL", aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o660, UID: 1000, GID: 100}, objmeta.Options{}, true, true},
			{"an ACL in a sidecar", aclmap.Source{System: aclmap.POSIX, ACL: access, Mode: 0o660, UID: 1000, GID: 100}, objmeta.Options{Limit: -1}, true, true},
			{"a security descriptor with a baseline", aclmap.Source{System: aclmap.SMB, ACL: sdRaw(t, sddl)}, objmeta.Options{Baseline: base}, true, true},
			{"a mode with a baseline", aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 1000, GID: 100}, objmeta.Options{Baseline: base}, true, true},
			{"a mode", aclmap.Source{System: aclmap.POSIX, Mode: 0o640, UID: 1000, GID: 100}, objmeta.Options{}, false, false},
			{"a file with special bits", aclmap.Source{System: aclmap.POSIX, Mode: 0o4750, UID: 1000, GID: 100}, objmeta.Options{SpecialBits: true}, false, true},
			{"a directory", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o2770, UID: 1000, GID: 100}, objmeta.Options{}, false, d == objmeta.GCS},
			{"a sticky directory only its owner may write to", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o1750, UID: 1000, GID: 100}, objmeta.Options{}, false, d == objmeta.GCS},
			// Three digits show nobody but the owner a w there (O8), so
			// in that spelling the keys show other values than the
			// source had.
			{"a sticky directory its group may write to", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o1770, UID: 1000, GID: 100}, objmeta.Options{}, d == objmeta.GCS, d == objmeta.GCS},
		} {
			o := c.o
			o.Dialect = d
			md := map[string]string{}
			var side *objmeta.Sidecar
			var err error
			if c.o.Limit < 0 {
				// The smallest limit that leaves room for anything is
				// one for a reference to a sidecar.
				for o.Limit = 100; o.Limit < 400; o.Limit += 4 {
					if side, err = objmeta.Encode(md, &c.src, &o); err == nil {
						break
					}
				}
			} else {
				side, err = objmeta.Encode(md, &c.src, &o)
			}
			if err != nil || (side != nil) != (c.o.Limit < 0) {
				t.Fatalf("%v, %s: %v, sidecar %v", d, c.name, err, side != nil)
			}
			o.Limit = 0
			var body []byte
			if side != nil {
				body = side.Body
			}
			_, hasRecord := md["aclmap-acl"]
			if _, ok := md["aclmap_acl"]; ok {
				hasRecord = true
			}
			if hasRecord != (c.stamped && side == nil) {
				t.Errorf("%v, %s: a record in the metadata: %v", d, c.name, hasRecord)
			}
			rec, err := objmeta.Decode(md, &o)
			if err != nil || rec.Stale {
				t.Fatalf("%v, %s, unchanged: %v, stale %v", d, c.name, err, rec.Stale)
			}
			was, err := rec.Source(body)
			if err != nil {
				t.Fatalf("%v, %s, unchanged: %v", d, c.name, err)
			}
			shown := rec.Mode

			for _, change := range []string{"a chown", "a chmod"} {
				changed := map[string]string{}
				for k, v := range md {
					changed[k] = v
				}
				// A record that is no longer in step with its keys
				// vouches for no special bit of a file. The two bits of a
				// directory stay.
				wantUID, wantMode := rec.UID, shown&0o777
				if c.src.IsDir {
					wantMode = shown & 0o3777
				}
				if change == "a chown" {
					changed[ownerKey(d)], wantUID = "0", 0
				} else {
					wantMode = 0o444
					if c.src.IsDir && d == objmeta.GCS {
						// What the three digits of GCS do not say stays;
						// the other spellings say that it is gone.
						wantMode |= shown & 0o3000
					}
					k, v := modeKey(d, 0o444, c.src.IsDir)
					changed[k] = v
				}
				got, err := objmeta.Decode(changed, &o)
				if err != nil || got.Stale != c.stale {
					t.Errorf("%v, %s, %s: %v, stale %v, want %v", d, c.name, change, err, got.Stale, c.stale)
					continue
				}
				// By the keys alone: what they say now, and never the
				// special bits of a file.
				only, err := got.ModeOnly()
				if err != nil || only.UID != wantUID || only.Mode != wantMode || only.IsDir != c.src.IsDir || len(only.ACL) != 0 {
					t.Errorf("%v, %s, %s: by the keys alone %+v, %v; want uid %d and mode %04o", d, c.name, change, only, err, wantUID, wantMode)
				}
				src, err := got.Source(body)
				if !c.stale {
					// The keys are the newer word.
					if err != nil || !sameSource(src, only) {
						t.Errorf("%v, %s, %s: %+v, %v; want what the keys say, %+v", d, c.name, change, src, err, only)
					}
					continue
				}
				if !errors.Is(err, objmeta.ErrStale) {
					t.Errorf("%v, %s, %s: %v", d, c.name, change, err)
				}
				// The caller chooses the record: it gets what was
				// recorded, and nothing of what the keys say now.
				got.Stale = false
				if src, err = got.Source(body); err != nil || !sameSource(src, was) {
					t.Errorf("%v, %s, %s, the record chosen: %+v, %v; want %+v", d, c.name, change, src, err, was)
				}
			}
		}
	}
}

// TestDroppedKeysAndSpecialBits: rule O4. Something dropped the three keys
// and kept the record of a set-user-id file. The bits come back to a reader
// that asks for them, and to no other.
func TestDroppedKeysAndSpecialBits(t *testing.T) {
	for _, d := range dialects {
		src := aclmap.Source{System: aclmap.POSIX, Mode: 0o4755, UID: 1000, GID: 100}
		md := map[string]string{}
		if _, err := objmeta.Encode(md, &src, &objmeta.Options{Dialect: d, SpecialBits: true}); err != nil {
			t.Fatal(err)
		}
		for k := range md {
			if !strings.HasPrefix(k, "aclmap") {
				delete(md, k)
			}
		}
		if len(md) != 1 {
			t.Fatalf("%v: %v", d, md)
		}
		for _, special := range []bool{false, true} {
			want := uint32(0o755)
			if special {
				want = 0o4755
			}
			rec, err := objmeta.Decode(md, &objmeta.Options{Dialect: d, SpecialBits: special})
			if err != nil || rec.Stale || rec.Mode != want {
				t.Errorf("%v, special bits asked for %v: %v, %+v", d, special, err, rec)
				continue
			}
			for name, get := range map[string]func() (aclmap.Source, error){"Source": func() (aclmap.Source, error) { return rec.Source(nil) }, "ModeOnly": rec.ModeOnly} {
				if got, err := get(); err != nil || got.Mode != want || got.UID != 1000 {
					t.Errorf("%v, special bits asked for %v, %s: %+v, %v", d, special, name, got, err)
				}
			}
		}
	}
}

// TestEncodeAndTheKindOfObject: Encode refuses what Translate would refuse
// for its form (E8): a mode that calls the object something else than the
// source does would be recorded and could not be translated when read back.
func TestEncodeAndTheKindOfObject(t *testing.T) {
	for _, c := range []struct {
		name string
		src  aclmap.Source
		ok   bool
	}{
		{"a file", aclmap.Source{System: aclmap.POSIX, Mode: 0o100644, UID: 1000, GID: 100}, true},
		{"a directory", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o040755, UID: 1000, GID: 100}, true},
		{"the mode of a directory on a file", aclmap.Source{System: aclmap.POSIX, Mode: 0o040755, UID: 1000, GID: 100}, false},
		{"the mode of a file on a directory", aclmap.Source{System: aclmap.NFSv4, IsDir: true, Mode: 0o100644, UID: 1000, GID: 100}, false},
		{"an os.FileMode of a directory", aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 1<<31 | 0o755, UID: 1000, GID: 100}, false},
		{"a descriptor with the mode of a directory on a file", aclmap.Source{System: aclmap.SMB, ACL: sdRaw(t, sddl), Mode: 0o040755}, false},
	} {
		md := map[string]string{"other": "kept"}
		_, err := objmeta.Encode(md, &c.src, nil)
		if (err == nil) != c.ok || (err != nil && (!errors.Is(err, aclmap.ErrInvalid) || len(md) != 1)) {
			t.Errorf("%s: %v, %v", c.name, err, md)
		}
		// Encode and Translate agree.
		tr, terr := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.SMB, Resolver: mustIDs(t)})
		if terr != nil {
			t.Fatal(terr)
		}
		if _, terr = tr.Translate(context.Background(), c.src); errors.Is(terr, aclmap.ErrInvalid) == c.ok {
			t.Errorf("%s: Encode says %v and Translate says %v", c.name, err, terr)
		}
	}
}

// TestBaselineAndAMaskOverNobody: a POSIX result can have a mask and name
// nobody, as the copy of a file from a Linux NFS server has when the mode of
// the file shows more for the group than its entries do. The group bits of
// such a result are the mask. The mode to show in the keys is what the
// owning group gets, or a tool that applies the keys would hand the group
// the mask.
func TestBaselineAndAMaskOverNobody(t *testing.T) {
	a, err := nfs4acl.Parse("A::OWNER@:rwatTcCy\nA:g:GROUP@:rtcy\nA::EVERYONE@:tcy")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := nfs4acl.Append(nil, &a)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.LinuxNFSServer, To: aclmap.POSIX})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ mode, resMode, key uint32 }{
		{0o640, 0o640, 0o640},
		{0o660, 0o660, 0o640}, // a mask of rw- over a group that reads
		{0o670, 0o670, 0o640},
	} {
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw, Mode: c.mode, UID: 1000, GID: 100})
		if err != nil {
			t.Fatal(err)
		}
		b, ok := objmeta.BaselineFor(&res)
		if !ok || res.Mode != c.resMode || b.Mode != c.key || b.UID != 1000 || b.GID != 100 {
			t.Errorf("source mode %04o: the result has mode %04o and the baseline %+v (%v), want %04o and %04o", c.mode, res.Mode, b, ok, c.resMode, c.key)
		}
	}
}
