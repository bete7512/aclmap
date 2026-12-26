package nfs4acl

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
)

// Reference values. The first is the worked example of the design notes; all
// were packed with the XDR encoder of the Python standard library (xdrlib),
// which shares nothing with this package. None was read from a live NFSv4
// mount.
var vectors = []struct {
	name    string
	flagged bool
	hex     string
	text    string
}{
	{
		name: "one entry",
		hex:  "0000000100000000000000000016019f000000064f574e4552400000",
		text: "A::OWNER@:rwatTnNcCy",
	},
	{
		name: "padding of every length",
		hex: "00000007000000010000000000000006000000064f574e4552400000000000000000000000160187000000064f574e4552400000" +
			"0000000000000000001200810000000f626f62406578616d706c652e636f6d00000000000000004000120081000000116175646974" +
			"406578616d706c652e636f6d000000000000000000004b001200a1000000046140626300000002000000300000000100000001310000" +
			"000000000000000000001200800000000945564552594f4e4540000000",
		text: "D::OWNER@:wa\nA::OWNER@:rwatTcCy\nA::bob@example.com:rtcy\nA:g:audit@example.com:rtcy\n" +
			"A:fdig:a@bc:rxtcy\nU:SF:1:r\nA::EVERYONE@:tcy",
	},
	{
		name:    "4.1 form",
		flagged: true,
		hex: "00000003000000020000000000000003001f01ff00000011616c696365406578616d706c652e636f6d000000" +
			"000000000000000b001f01ff000000064f574e4552400000",
		text: "# acl-flags: 0x3\nA:fd:alice@example.com:rwaxdDtTnNcCoy\nA:fdi:OWNER@:rwaxdDtTnNcCoy",
	},
	{name: "no entries", hex: "00000000", text: ""},
	{name: "no entries, 4.1 form", flagged: true, hex: "0000000000000000", text: "# acl-flags: 0x0"},
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeAs(a *ACL, flagged bool, src []byte) error {
	if flagged {
		return DecodeFlagged(a, src)
	}
	return Decode(a, src)
}

func TestVectors(t *testing.T) {
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			raw := mustHex(t, v.hex)
			var a ACL
			if err := decodeAs(&a, v.flagged, raw); err != nil {
				t.Fatal(err)
			}
			if a.HasFlags != v.flagged {
				t.Fatalf("HasFlags = %v", a.HasFlags)
			}
			if got := a.String(); got != v.text {
				t.Errorf("text:\n%s\nwant:\n%s", got, v.text)
			}
			out, err := Append(nil, &a)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, raw) {
				t.Errorf("re-encoded\n%x\nwant\n%x", out, raw)
			}
			parsed, err := Parse(v.text)
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.Equal(&a) {
				t.Errorf("parsed text differs:\n%+v\nwant\n%+v", parsed, a)
			}
		})
	}
}

func TestDecodeClearsFlags(t *testing.T) {
	var a ACL
	if err := DecodeFlagged(&a, mustHex(t, vectors[2].hex)); err != nil {
		t.Fatal(err)
	}
	if err := Decode(&a, mustHex(t, vectors[0].hex)); err != nil {
		t.Fatal(err)
	}
	if a.HasFlags || a.Flags != 0 || len(a.ACEs) != 1 {
		t.Fatalf("a reused value kept state: %+v", a)
	}
}

// build encodes entries without any checking, so that tests can make broken
// values.
func build(count uint32, entries ...ACE) []byte {
	b := binary.BigEndian.AppendUint32(nil, count)
	for _, e := range entries {
		b = binary.BigEndian.AppendUint32(b, e.Type)
		b = binary.BigEndian.AppendUint32(b, e.Flags)
		b = binary.BigEndian.AppendUint32(b, e.Mask)
		b = binary.BigEndian.AppendUint32(b, uint32(len(e.Who)))
		b = append(b, e.Who...)
		for n := len(e.Who); n%4 != 0; n++ {
			b = append(b, 0)
		}
	}
	return b
}

func TestDecodeRejects(t *testing.T) {
	owner := ACE{Allow, 0, ReadData, Owner}
	good := build(1, owner)
	hugeWho := binary.BigEndian.AppendUint32(build(1)[:4], 0)
	hugeWho = append(hugeWho, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xf0)
	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"three bytes", []byte{0, 0, 0}},
		{"count without entries", build(1)},
		{"count of four billion", []byte{0xff, 0xff, 0xff, 0xff}},
		{"count larger than the data", build(3, owner, owner)},
		{"count smaller than the data", build(1, owner, owner)},
		{"entry cut in the fixed part", good[:len(good)-12]},
		{"entry cut in the principal", good[:len(good)-4]},
		{"principal without padding", good[:len(good)-2]},
		{"principal of length zero", build(1, ACE{Allow, 0, ReadData, ""})},
		{"principal length past the end", hugeWho},
		{"principal too long", build(1, ACE{Allow, 0, ReadData, strings.Repeat("a", MaxWho+1)})},
		{"unknown type", build(1, ACE{4, 0, ReadData, Owner})},
		{"trailing bytes", append(bytes.Clone(good), 0, 0, 0, 0)},
		{"too large", make([]byte, MaxSize+4)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := ACL{ACEs: []ACE{owner}, Flags: 7, HasFlags: true}
			if err := Decode(&a, tt.in); !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
			if len(a.ACEs) != 0 || a.HasFlags || a.Flags != 0 {
				t.Fatalf("a failed decode left state behind: %+v", a)
			}
			flagged := append([]byte{0, 0, 0, 0}, tt.in...)
			if err := DecodeFlagged(&a, flagged); !errors.Is(err, ErrInvalid) {
				t.Fatalf("flagged form: got %v, want ErrInvalid", err)
			}
			if len(a.ACEs) != 0 || a.HasFlags {
				t.Fatalf("a failed decode left state behind: %+v", a)
			}
		})
	}
	var a ACL
	if err := DecodeFlagged(&a, []byte{0, 0, 0}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("flags cut short: got %v", err)
	}
}

func TestAppendRejects(t *testing.T) {
	tests := []struct {
		name string
		acl  ACL
	}{
		{"unknown type", ACL{ACEs: []ACE{{9, 0, 0, Owner}}}},
		{"no principal", ACL{ACEs: []ACE{{Allow, 0, 0, ""}}}},
		{"principal too long", ACL{ACEs: []ACE{{Allow, 0, 0, strings.Repeat("a", MaxWho+1)}}}},
		{"too large", ACL{ACEs: make([]ACE, MaxSize/24+1)}},
	}
	for i := range tests[3].acl.ACEs {
		tests[3].acl.ACEs[i] = ACE{Allow, 0, ReadData, Owner}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := Append([]byte("keep"), &tt.acl)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
			if string(out) != "keep" {
				t.Fatalf("a failed Append changed dst to %q", out)
			}
		})
	}
}

func TestLargestACL(t *testing.T) {
	// 24 bytes per entry with a principal of up to 8 bytes.
	n := (MaxSize - 4) / 24
	a := ACL{ACEs: make([]ACE, n)}
	for i := range a.ACEs {
		a.ACEs[i] = ACE{Allow, 0, ReadData, Owner}
	}
	raw, err := Append(nil, &a)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > MaxSize {
		t.Fatalf("%d bytes", len(raw))
	}
	var back ACL
	if err := Decode(&back, raw); err != nil {
		t.Fatal(err)
	}
	if !back.Equal(&a) {
		t.Fatal("largest ACL does not round-trip")
	}
}

func TestText(t *testing.T) {
	a, err := Parse(`
# file: /mnt/x
A::OWNER@:rwatTnNcCy   # the owner
A:g:GROUP@:R, A::EVERYONE@:X
D:fdig:eng@example.com:W
A::1001:0x600
U:0xa00:alice@example.com:r
`)
	if err != nil {
		t.Fatal(err)
	}
	want := "A::OWNER@:rwatTnNcCy\nA:g:GROUP@:rtncy\nA::EVERYONE@:xtcy\nD:fdig:eng@example.com:watTNcCy\nA::1001:0x600\nU:0xa00:alice@example.com:r"
	if got := a.String(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	again, err := Parse(a.String())
	if err != nil || !again.Equal(&a) {
		t.Fatalf("text is not a fixed point: %v", err)
	}

	for _, bad := range []string{
		"A::OWNER@",                   // three fields
		"A:OWNER@:r",                  // three fields
		"X::OWNER@:r",                 // unknown type
		"A:z:OWNER@:r",                // unknown flag
		"A::OWNER@:rq",                // unknown permission
		"A:::r",                       // no principal
		"A::two words:r",              // separator in the principal
		"A::OWNER@:0xzz",              // bad number
		"A:0x1ffffffff:OWNER@:r",      // flags out of range
		"# acl-flags: 3\nA::OWNER@:r", // flags must be hexadecimal
		"# acl-flags: 0x1\n# acl-flags: 0x1",
		"A::" + strings.Repeat("a", MaxWho+1) + ":r",
	} {
		if _, err := Parse(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q): got %v, want ErrInvalid", bad, err)
		}
	}
	if got := MaskString(ReadData | WriteRetention); got != "0x201" {
		t.Errorf("a mask with a bit that has no letter prints as %q", got)
	}
}

func TestIsSpecial(t *testing.T) {
	for _, s := range specials {
		if !IsSpecial(s) {
			t.Errorf("%s not special", s)
		}
	}
	for _, s := range []string{"owner@", "OWNER", "alice@example.com", "", "@"} {
		if IsSpecial(s) {
			t.Errorf("%q special", s)
		}
	}
}

var testNames = []string{Owner, Group, Everyone, Authenticated, "alice@example.com", "eng@example.com", "1001", "a@b", "x", "user.name@sub.example.org"}

func randomACL(r *rand.Rand) ACL {
	var a ACL
	if r.IntN(2) == 0 {
		a.HasFlags = true
		a.Flags = uint32(r.IntN(8))
	}
	for range r.IntN(9) {
		e := ACE{
			Type:  uint32(r.IntN(4)),
			Flags: uint32(r.IntN(256)),
			Mask:  r.Uint32() & 0x001f01ff,
			Who:   testNames[r.IntN(len(testNames))],
		}
		if r.IntN(16) == 0 {
			e.Flags, e.Mask = r.Uint32(), r.Uint32()
		}
		a.ACEs = append(a.ACEs, e)
	}
	return a
}

func TestRoundTripRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	var back ACL
	var buf []byte
	for range 20000 {
		a := randomACL(r)
		var err error
		buf, err = Append(buf[:0], &a)
		if err != nil {
			t.Fatal(err)
		}
		if err := decodeAs(&back, a.HasFlags, buf); err != nil {
			t.Fatalf("the decoder rejects the encoder's output: %v", err)
		}
		if !back.Equal(&a) {
			t.Fatalf("got %+v\nwant %+v", back, a)
		}
		parsed, err := Parse(a.String())
		if err != nil {
			t.Fatalf("text round trip: %v\n%s", err, a.String())
		}
		if !parsed.Equal(&a) {
			t.Fatalf("text round trip:\n%s\ngot %+v\nwant %+v", a.String(), parsed, a)
		}
	}
}

func TestDecodeAllocatesOnlyForNames(t *testing.T) {
	special := build(3, ACE{Allow, 0, ReadData, Owner}, ACE{Allow, 0, ReadData, Group}, ACE{Allow, 0, 0, Everyone})
	named := build(2, ACE{Allow, 0, ReadData, Owner}, ACE{Allow, 0, ReadData, "alice@example.com"})
	var a ACL
	if err := Decode(&a, named); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 0, 256)
	if n := testing.AllocsPerRun(200, func() {
		if err := Decode(&a, special); err != nil {
			t.Fatal(err)
		}
		if _, err := Append(buf, &a); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Errorf("%v allocations for an ACL of special principals, want 0", n)
	}
	if n := testing.AllocsPerRun(200, func() {
		if err := Decode(&a, named); err != nil {
			t.Fatal(err)
		}
	}); n != 1 {
		t.Errorf("%v allocations for an ACL with one name, want 1", n)
	}
}

func FuzzDecode(f *testing.F) {
	for _, v := range vectors {
		b, _ := hex.DecodeString(v.hex)
		f.Add(b, v.flagged)
	}
	f.Fuzz(func(t *testing.T, data []byte, flagged bool) {
		var a ACL
		if err := decodeAs(&a, flagged, data); err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error is not ErrInvalid: %v", err)
			}
			if len(a.ACEs) != 0 {
				t.Fatal("a failed decode left entries behind")
			}
			return
		}
		if len(a.ACEs)*minACESize > len(data) {
			t.Fatalf("%d entries from %d bytes", len(a.ACEs), len(data))
		}
		out, err := Append(nil, &a)
		if err != nil {
			t.Fatalf("a decoded ACL does not encode: %v", err)
		}
		// Padding bytes are not checked on the way in and are zero on the
		// way out, so compare values, not bytes.
		var b ACL
		if err := decodeAs(&b, flagged, out); err != nil {
			t.Fatalf("encoder output does not decode: %v", err)
		}
		if !a.Equal(&b) {
			t.Fatal("not a fixed point")
		}
		if len(out) != len(data) {
			t.Fatalf("re-encoded to %d bytes from %d", len(out), len(data))
		}
	})
}

func FuzzParse(f *testing.F) {
	for _, v := range vectors {
		f.Add(v.text)
	}
	f.Add("A:g:GROUP@:R, A::EVERYONE@:X")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 1<<16 {
			return
		}
		a, err := Parse(text)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error is not ErrInvalid: %v", err)
			}
			return
		}
		again, err := Parse(a.String())
		if err != nil {
			t.Fatalf("formatted text does not parse: %v\n%s", err, a.String())
		}
		if !again.Equal(&a) {
			t.Fatalf("text is not a fixed point:\n%s", a.String())
		}
	})
}
