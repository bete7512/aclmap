package posixacl

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
)

// Values read with getfattr from files on ext4, Linux 6.8.
const (
	// setfacl -m u:1001:r--,g:2001:r--,m::r-- on a mode 640 file.
	capturedAccess = "0200000001000600ffffffff02000400e903000004000400ffffffff08000400d107000010000400ffffffff20000000ffffffff"
	// setfacl -d -m u::rwx,g::r-x,o::---,g:2001:rwx on a directory.
	capturedDefault = "0200000001000700ffffffff04000500ffffffff08000700d107000010000700ffffffff20000000ffffffff"
)

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCapturedValues(t *testing.T) {
	tests := []struct {
		name, hex, text string
		mode            uint32
	}{
		{"access", capturedAccess, "user::rw-\nuser:1001:r--\ngroup::r--\ngroup:2001:r--\nmask::r--\nother::---", 0o640},
		{"default", capturedDefault, "user::rwx\ngroup::r-x\ngroup:2001:rwx\nmask::rwx\nother::---", 0o770},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := mustHex(t, tt.hex)
			var a ACL
			if err := Decode(&a, raw); err != nil {
				t.Fatal(err)
			}
			if err := a.Valid(); err != nil {
				t.Fatal(err)
			}
			if got := a.String(); got != tt.text {
				t.Errorf("text:\n%s\nwant:\n%s", got, tt.text)
			}
			if got := a.Mode(); got != tt.mode {
				t.Errorf("mode %o, want %o", got, tt.mode)
			}
			out, err := Append(nil, &a)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, raw) {
				t.Errorf("re-encoded %x, want %x", out, raw)
			}
			parsed, _, err := Parse(tt.text)
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.Equal(&a) {
				t.Errorf("parsed text differs: %v, want %v", parsed.Entries, a.Entries)
			}
		})
	}
}

func TestHeaderOnlyIsNoACL(t *testing.T) {
	a := ACL{Entries: []Entry{{Tag: UserObj}}}
	if err := Decode(&a, []byte{2, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if len(a.Entries) != 0 {
		t.Fatalf("got %d entries, want none", len(a.Entries))
	}
	out, err := Append(nil, &a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, []byte{2, 0, 0, 0}) {
		t.Fatalf("empty ACL encodes to %x", out)
	}
	if a.Valid() == nil {
		t.Fatal("an empty ACL must not be valid")
	}
	if _, ok := a.EquivMode(); ok {
		t.Fatal("an empty ACL is not equivalent to a mode")
	}
}

// rawEntries encodes entries exactly as given, valid or not.
func rawEntries(version uint32, entries ...Entry) []byte {
	b := binary.LittleEndian.AppendUint32(nil, version)
	for _, e := range entries {
		b = binary.LittleEndian.AppendUint16(b, uint16(e.Tag))
		b = binary.LittleEndian.AppendUint16(b, uint16(e.Perm))
		b = binary.LittleEndian.AppendUint32(b, e.ID)
	}
	return b
}

func TestDecodeRejects(t *testing.T) {
	good := mustHex(t, capturedAccess)
	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"three bytes", []byte{2, 0, 0}},
		{"version 1", rawEntries(1)},
		{"version 3", rawEntries(3)},
		{"half an entry", good[:len(good)-4]},
		{"one byte too many", append(bytes.Clone(good), 0)},
		{"unknown tag", rawEntries(2, Entry{Tag: 0x40, Perm: 7, ID: UndefinedID})},
		{"tag zero", rawEntries(2, Entry{Tag: 0, Perm: 7, ID: UndefinedID})},
		{"two tags at once", rawEntries(2, Entry{Tag: UserObj | User, Perm: 7})},
		{"permission bit 8", rawEntries(2, Entry{Tag: UserObj, Perm: 8, ID: UndefinedID})},
		{"too large", append(rawEntries(2), make([]byte, MaxSize)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := ACL{Entries: []Entry{{Tag: UserObj}}}
			err := Decode(&a, tt.in)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
			if len(a.Entries) != 0 {
				t.Fatalf("a failed decode left %d entries behind", len(a.Entries))
			}
		})
	}
}

func TestValid(t *testing.T) {
	u, g, o := Entry{UserObj, 6, UndefinedID}, Entry{GroupObj, 4, UndefinedID}, Entry{Other, 0, UndefinedID}
	m := Entry{Mask, 7, UndefinedID}
	tests := []struct {
		name    string
		entries []Entry
		ok      bool
	}{
		{"three entries", []Entry{u, g, o}, true},
		{"with mask only", []Entry{u, g, m, o}, true},
		{"named user and mask", []Entry{u, {User, 4, 1001}, g, m, o}, true},
		{"named group and mask", []Entry{u, g, {Group, 4, 2001}, m, o}, true},
		{"ids not ascending", []Entry{u, {User, 4, 1002}, {User, 4, 1001}, g, m, o}, true},
		{"uid 0", []Entry{u, {User, 4, 0}, g, m, o}, true},
		{"empty", nil, false},
		{"no owner", []Entry{g, o}, false},
		{"no group", []Entry{u, o}, false},
		{"no other", []Entry{u, g}, false},
		{"two owners", []Entry{u, u, g, o}, false},
		{"two others", []Entry{u, g, o, o}, false},
		{"two masks", []Entry{u, g, m, m, o}, false},
		{"named user without mask", []Entry{u, {User, 4, 1001}, g, o}, false},
		{"named group without mask", []Entry{u, g, {Group, 4, 2001}, o}, false},
		{"out of order", []Entry{g, u, o}, false},
		{"mask before group", []Entry{u, m, g, o}, false},
		{"user after group", []Entry{u, g, {User, 4, 1001}, m, o}, false},
		{"same uid twice", []Entry{u, {User, 4, 1001}, {User, 6, 1001}, g, m, o}, false},
		{"same uid twice, apart", []Entry{u, {User, 4, 1001}, {User, 4, 5}, {User, 6, 1001}, g, m, o}, false},
		{"same gid twice", []Entry{u, g, {Group, 4, 7}, {Group, 4, 7}, m, o}, false},
		{"named user without id", []Entry{u, {User, 4, UndefinedID}, g, m, o}, false},
		{"permission bit 8", []Entry{{UserObj, 8, UndefinedID}, g, o}, false},
		{"unknown tag", []Entry{u, g, o, {Tag(0x40), 0, UndefinedID}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := ACL{Entries: tt.entries}
			err := a.Valid()
			if tt.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tt.ok && !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
		})
	}
}

func TestAppendSortsAndValidates(t *testing.T) {
	a := ACL{Entries: []Entry{
		{Other, 0, UndefinedID},
		{Group, 4, 2001},
		{Mask, 4, UndefinedID},
		{User, 4, 1002},
		{UserObj, 6, UndefinedID},
		{User, 4, 1001},
		{GroupObj, 4, UndefinedID},
	}}
	before := append([]Entry(nil), a.Entries...)
	out, err := Append(nil, &a)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Equal(&ACL{Entries: before}) {
		t.Fatal("Append changed its argument")
	}
	var back ACL
	if err := Decode(&back, out); err != nil {
		t.Fatal(err)
	}
	want := "user::rw-\nuser:1001:r--\nuser:1002:r--\ngroup::r--\ngroup:2001:r--\nmask::r--\nother::---"
	if got := back.String(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}

	bad := ACL{Entries: []Entry{{UserObj, 6, UndefinedID}, {User, 4, 1001}, {GroupObj, 4, UndefinedID}, {Other, 0, UndefinedID}}}
	dst := []byte("keep")
	out, err = Append(dst, &bad)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid", err)
	}
	if string(out) != "keep" {
		t.Fatalf("a failed Append changed dst to %q", out)
	}
}

func TestModeHelpers(t *testing.T) {
	for mode := uint32(0); mode < 0o1000; mode++ {
		a := FromMode(mode)
		if err := a.Valid(); err != nil {
			t.Fatalf("mode %o: %v", mode, err)
		}
		got, ok := a.EquivMode()
		if !ok || got != mode {
			t.Fatalf("mode %o: EquivMode gave %o, %v", mode, got, ok)
		}
	}
	// Special bits are not part of an ACL.
	if a := FromMode(0o4755); a.Mode() != 0o755 {
		t.Fatalf("got %o", a.Mode())
	}
	withMask, _, err := Parse("u::rwx,g::rwx,m::r-x,o::---")
	if err != nil {
		t.Fatal(err)
	}
	if mode, ok := withMask.EquivMode(); ok || mode != 0o750 {
		t.Fatalf("with a mask: %o, %v; want 750, false", mode, ok)
	}
	if got := withMask.Effective(Entry{GroupObj, 7, UndefinedID}); got != 5 {
		t.Fatalf("effective group permissions %v, want r-x", got)
	}
	if got := withMask.Effective(Entry{UserObj, 7, UndefinedID}); got != 7 {
		t.Fatalf("the mask must not limit the owner, got %v", got)
	}
	if got := withMask.Effective(Entry{Other, 7, UndefinedID}); got != 7 {
		t.Fatalf("the mask must not limit other, got %v", got)
	}
}

func TestParse(t *testing.T) {
	getfaclOutput := `# file: report.txt
# owner: alice
# group: staff
# flags: -s-
user::rw-
user:1001:rw-		#effective:r--
group::r--
group:2001:r--
mask::r--
other::---
default:user::rwx
default:group::r-x
default:other::---
`
	access, def, err := Parse(getfaclOutput)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := access.String(), "user::rw-\nuser:1001:rw-\ngroup::r--\ngroup:2001:r--\nmask::r--\nother::---"; got != want {
		t.Errorf("access:\n%s\nwant:\n%s", got, want)
	}
	if got, want := def.String(), "user::rwx\ngroup::r-x\nother::---"; got != want {
		t.Errorf("default:\n%s\nwant:\n%s", got, want)
	}
	if got, want := Format(&access, &def), "user::rw-\nuser:1001:rw-\ngroup::r--\ngroup:2001:r--\nmask::r--\nother::---\ndefault:user::rwx\ndefault:group::r-x\ndefault:other::---"; got != want {
		t.Errorf("Format:\n%s\nwant:\n%s", got, want)
	}
	// Either ACL may be absent.
	if got, want := Format(&access, nil), "user::rw-\nuser:1001:rw-\ngroup::r--\ngroup:2001:r--\nmask::r--\nother::---"; got != want {
		t.Errorf("without a default ACL:\n%s", got)
	}
	if got, want := Format(nil, &def), "default:user::rwx\ndefault:group::r-x\ndefault:other::---"; got != want {
		t.Errorf("without an access ACL:\n%s", got)
	}
	if got := Format(nil, nil); got != "" {
		t.Errorf("without any: %q", got)
	}

	short, shortDef, err := Parse("o::0, g:2001:5 ,u::7,g::r,m::rx, d:u::rwx,d:g::-,d:o:-")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := short.String(), "user::rwx\ngroup::r--\ngroup:2001:r-x\nmask::r-x\nother::---"; got != want {
		t.Errorf("short form:\n%s\nwant:\n%s", got, want)
	}
	if got, want := shortDef.String(), "user::rwx\ngroup::---\nother::---"; got != want {
		t.Errorf("short default:\n%s\nwant:\n%s", got, want)
	}

	if a, d, err := Parse("  \n# nothing\n"); err != nil || len(a.Entries) != 0 || len(d.Entries) != 0 {
		t.Errorf("a text with no entries must give two empty ACLs, got %v %v %v", a, d, err)
	}

	for _, bad := range []string{
		"user::rw-",                          // incomplete
		"user:alice:rw-,group::r--,o::---",   // a name
		"user::rwz,group::r--,other::---",    // bad permission
		"user::rr-,group::r--,other::---",    // repeated letter
		"user::8,group::r--,other::---",      // not octal
		"user::,group::r--,other::---",       // no permissions
		"user::rwxr,group::r--,other::---",   // too long
		"owner::rw-,group::r--,other::---",   // unknown tag
		"user:rw-",                           // owner needs an empty id field
		"mask:5:r--,u::r,g::r,o::r",          // a mask takes no id
		"u::r,g::r,o::r,u:4294967295:r,m::r", // reserved id
		"u::r,g::r,o::r,u:4294967296:r,m::r", // id out of range
		"u::r,u:1:r,g::r,o::r",               // named entry without a mask
		"a:b:c:d:e",
	} {
		if _, _, err := Parse(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q): got %v, want ErrInvalid", bad, err)
		}
	}
}

// randomACL returns a valid ACL in sorted order.
func randomACL(r *rand.Rand) ACL {
	perm := func() Perm { return Perm(r.IntN(8)) }
	a := ACL{Entries: []Entry{{UserObj, perm(), UndefinedID}}}
	named := false
	ids := func(tag Tag) {
		n := r.IntN(4)
		seen := map[uint32]bool{}
		for range n {
			id := uint32(r.IntN(6))
			if r.IntN(4) == 0 {
				id = r.Uint32N(UndefinedID)
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			a.Entries = append(a.Entries, Entry{tag, perm(), id})
			named = true
		}
	}
	ids(User)
	a.Entries = append(a.Entries, Entry{GroupObj, perm(), UndefinedID})
	ids(Group)
	if named || r.IntN(4) == 0 {
		a.Entries = append(a.Entries, Entry{Mask, perm(), UndefinedID})
	}
	a.Entries = append(a.Entries, Entry{Other, perm(), UndefinedID})
	a.Sort()
	return a
}

func TestRoundTripRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var back ACL
	var buf []byte
	for i := range 20000 {
		a := randomACL(r)
		if err := a.Valid(); err != nil {
			t.Fatalf("generator made an invalid ACL: %v\n%s", err, a.String())
		}
		var err error
		buf, err = Append(buf[:0], &a)
		if err != nil {
			t.Fatal(err)
		}
		if len(buf) != 4+8*len(a.Entries) {
			t.Fatalf("size %d for %d entries", len(buf), len(a.Entries))
		}
		if err := Decode(&back, buf); err != nil {
			t.Fatalf("the decoder rejects the encoder's output: %v", err)
		}
		if !back.Equal(&a) {
			t.Fatalf("round %d: got %v, want %v", i, back.Entries, a.Entries)
		}
		parsed, _, err := Parse(a.String())
		if err != nil {
			t.Fatalf("text round trip: %v\n%s", err, a.String())
		}
		if !parsed.Equal(&a) {
			t.Fatalf("text round trip: got %v, want %v", parsed.Entries, a.Entries)
		}
		asDefault := Format(&ACL{}, &a)
		_, def, err := Parse(asDefault)
		if err != nil || !def.Equal(&a) {
			t.Fatalf("default text round trip: %v\n%s", err, asDefault)
		}
	}
}

func TestDecodeDoesNotAllocate(t *testing.T) {
	raw := mustHex(t, capturedAccess)
	var a ACL
	if err := Decode(&a, raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 0, 128)
	allocs := testing.AllocsPerRun(200, func() {
		if err := Decode(&a, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := Append(buf, &a); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("%v allocations per decode and encode, want 0", allocs)
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range []string{capturedAccess, capturedDefault, "02000000", "", "0200000001000600ffffffff"} {
		b, _ := hex.DecodeString(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var a ACL
		if err := Decode(&a, data); err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error is not ErrInvalid: %v", err)
			}
			return
		}
		if len(a.Entries) != (len(data)-4)/8 {
			t.Fatalf("%d entries from %d bytes", len(a.Entries), len(data))
		}
		// Whatever decodes and is valid must encode, and decode to the same
		// thing again.
		if a.Valid() != nil {
			return
		}
		out, err := Append(nil, &a)
		if err != nil {
			t.Fatalf("valid ACL does not encode: %v", err)
		}
		var b ACL
		if err := Decode(&b, out); err != nil {
			t.Fatalf("encoder output does not decode: %v", err)
		}
		a.Sort()
		if !a.Equal(&b) {
			t.Fatalf("not a fixed point: %v then %v", a.Entries, b.Entries)
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add("user::rw-\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	f.Add("u::7,g::5,o::0,d:u::7,d:g::5,d:o::0")
	f.Add("# file: x\nuser::rw-\t#effective:r--\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 1<<16 {
			return
		}
		access, def, err := Parse(text)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error is not ErrInvalid: %v", err)
			}
			return
		}
		again, againDef, err := Parse(Format(&access, &def))
		if err != nil {
			t.Fatalf("formatted text does not parse: %v\n%s", err, Format(&access, &def))
		}
		if !again.Equal(&access) || !againDef.Equal(&def) {
			t.Fatalf("text is not a fixed point for %q", strings.TrimSpace(text))
		}
	})
}
