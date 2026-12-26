package ntsd

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"os/exec"
	"strings"
	"testing"
)

// Descriptors packed by Samba's library (samba.ndr.ndr_pack) from the SDDL
// next to them, with the ACL revision set to 2.
var sambaVectors = []struct {
	sddl, hex string
}{
	{
		"O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;;0x1200a9;;;WD)",
		"010004941400000024000000000000003000000001020000000000052000000020020000010100000000000512000000" +
			"020034000200000000031800ff011f000102000000000005200000002002000000001400a9001200010100000000000100000000",
	},
	{
		"O:BAG:SY",
		"010000801400000024000000000000000000000001020000000000052000000020020000010100000000000512000000",
	},
	{
		"D:",
		"01000480000000000000000000000000140000000200080000000000",
	},
	{
		"D:PARAI(A;OICINPIOID;FA;;;BA)S:PARAI(AU;SAFA;FA;;;WD)",
		"010014bf0000000000000000140000003000000002001c000100000002c01400ff011f00010100000000000100000000" +
			"0200200001000000001f1800ff011f0001020000000000052000000020020000",
	},
	{
		"D:(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(D;;0x9;;;S-1-22-2-100)",
		"01000480000000000000000000000000140000000200440002000000000024009f0116000105000000000005150000000100000002000000" +
			"03000000e8030000010018000900000001020000000000160200000064000000",
	},
}

// The layout Windows itself writes: the DACL right after the header, then
// the owner and the group. Built by hand from MS-DTYP; not captured from a
// Windows machine.
//
//	O:S-1-5-21-1-2-3-1000 G:S-1-5-21-1-2-3-513 D:(A;;FA;;;S-1-5-21-1-2-3-1000)
const windowsLayout = "01000480" + "40000000" + "5c000000" + "00000000" + "14000000" +
	"02002c0001000000" + "00002400ff011f00" + "010500000000000515000000010000000200000003000000e8030000" +
	"010500000000000515000000010000000200000003000000e8030000" +
	"01050000000000051500000001000000020000000300000001020000"

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSambaVectors(t *testing.T) {
	for _, v := range sambaVectors {
		t.Run(v.sddl, func(t *testing.T) {
			raw := mustHex(t, v.hex)
			var sd SD
			if err := Decode(&sd, raw); err != nil {
				t.Fatal(err)
			}
			out, err := Append(nil, &sd)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, raw) {
				t.Errorf("re-encoded\n%x\nwant\n%x", out, raw)
			}
			text, err := sd.SDDL()
			if err != nil {
				t.Fatal(err)
			}
			if text != v.sddl {
				t.Errorf("SDDL %q, want %q", text, v.sddl)
			}
			parsed, err := ParseSDDL(v.sddl)
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.Equal(&sd) {
				t.Errorf("parsed SDDL differs:\n%+v\nwant\n%+v", parsed, sd)
			}
			fromText, err := Append(nil, &parsed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(fromText, raw) {
				t.Errorf("SDDL encodes to\n%x\nSamba gives\n%x", fromText, raw)
			}
		})
	}
}

func TestLayoutIsKept(t *testing.T) {
	raw := mustHex(t, windowsLayout)
	var sd SD
	if err := Decode(&sd, raw); err != nil {
		t.Fatal(err)
	}
	if got, _ := sd.SDDL(); got != "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-1000)" {
		t.Fatalf("SDDL %q", got)
	}
	out, err := Append(nil, &sd)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, raw) {
		t.Fatalf("a descriptor in the Windows layout re-encodes to\n%x\nwant\n%x", out, raw)
	}

	// The same descriptor built from text uses the default layout and is
	// still equal.
	parsed, err := ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-1000)")
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Equal(&sd) {
		t.Fatal("equal descriptors in two layouts compare unequal")
	}
	other, _ := Append(nil, &parsed)
	if bytes.Equal(other, raw) {
		t.Fatal("expected a different layout from text")
	}
	if len(other) != len(raw) {
		t.Fatalf("layouts differ in size: %d and %d", len(other), len(raw))
	}

	// A reused value must not keep the layout of the descriptor before.
	if err := Decode(&sd, mustHex(t, sambaVectors[0].hex)); err != nil {
		t.Fatal(err)
	}
	out, _ = Append(nil, &sd)
	if !bytes.Equal(out, mustHex(t, sambaVectors[0].hex)) {
		t.Fatal("a reused value kept the layout of the previous descriptor")
	}
}

func TestNullAndEmptyDACL(t *testing.T) {
	null := SD{Control: DACLPresent, DACL: ACL{Null: true}}
	raw, err := Append(nil, &null)
	if err != nil {
		t.Fatal(err)
	}
	if want := "0100048000000000000000000000000000000000"; hex.EncodeToString(raw) != want {
		t.Fatalf("null DACL encodes to %x, want %s", raw, want)
	}
	var back SD
	if err := Decode(&back, raw); err != nil {
		t.Fatal(err)
	}
	if !back.HasDACL() || !back.DACL.Null {
		t.Fatalf("null DACL decodes to %+v", back)
	}
	if got, _ := back.SDDL(); got != "D:NO_ACCESS_CONTROL" {
		t.Fatalf("SDDL %q", got)
	}
	parsed, err := ParseSDDL("D:NO_ACCESS_CONTROLP")
	if err != nil || !parsed.DACL.Null || parsed.Control&DACLProtected == 0 {
		t.Fatalf("got %+v, %v", parsed, err)
	}

	empty, err := ParseSDDL("D:")
	if err != nil {
		t.Fatal(err)
	}
	if empty.DACL.Null || !empty.HasDACL() || len(empty.DACL.ACEs) != 0 {
		t.Fatalf("empty DACL parses to %+v", empty)
	}
	absent, err := ParseSDDL("O:BA")
	if err != nil || absent.HasDACL() {
		t.Fatalf("got %+v, %v", absent, err)
	}
	if null.Equal(&empty) || empty.Equal(&absent) {
		t.Fatal("null, empty and absent DACLs must all differ")
	}
}

func TestSID(t *testing.T) {
	tests := []struct {
		text string
		sid  SID
		hex  string
	}{
		{"S-1-1-0", Everyone, "010100000000000100000000"},
		{"S-1-5-32-544", Administrators, "01020000000000052000000020020000"},
		{"S-1-5-21-1-2-3-1000", NewSID(5, 21, 1, 2, 3, 1000), "010500000000000515000000010000000200000003000000e8030000"},
		{"S-1-0", NewSID(0), "0100000000000000"},
		{"S-1-0x123456789abc-7", NewSID(0x123456789abc, 7), "0101123456789abc07000000"},
		// The authority is six bytes: 00 00 ff ff ff ff.
		{"S-1-4294967295-4294967295", NewSID(0xffffffff, 0xffffffff), "01010000ffffffffffffffff"},
	}
	for _, tt := range tests {
		got, err := ParseSID(tt.text)
		if err != nil {
			t.Errorf("ParseSID(%q): %v", tt.text, err)
			continue
		}
		if got != tt.sid {
			t.Errorf("ParseSID(%q) = %+v, want %+v", tt.text, got, tt.sid)
		}
		if got.String() != tt.text {
			t.Errorf("String() = %q, want %q", got.String(), tt.text)
		}
		raw, err := got.AppendBinary(nil)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(raw) != tt.hex {
			t.Errorf("%s encodes to %x, want %s", tt.text, raw, tt.hex)
		}
		back, err := DecodeSID(raw)
		if err != nil || back != tt.sid {
			t.Errorf("DecodeSID(%x) = %+v, %v", raw, back, err)
		}
		if got.Size() != len(raw) {
			t.Errorf("Size() = %d, encoded %d", got.Size(), len(raw))
		}
	}
	if s, err := ParseSID("S-1-0x10-4096"); err != nil || s != NewSID(16, 4096) {
		t.Errorf("hexadecimal authority: %+v, %v", s, err)
	}
	if (SID{}).String() != "" {
		t.Error("the zero SID must print as nothing")
	}

	sixteen := "S-1-5" + strings.Repeat("-1", 16)
	for _, bad := range []string{
		"", "S", "S-1", "S-1-", "S-2-5-32", "S-1-5-", "S-1-5--3", "S-1-5-x", "S-1-+5", "S-1-5-+3", "S-1-5-1_0",
		"S-1-281474976710656", "S-1-0x1000000000000", "S-1-5-4294967296", "S-1-5-0x20", sixteen, " S-1-5", "S-1-5 ",
		"BA", "S-1-0x", "S-1-0xg",
	} {
		if s, err := ParseSID(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseSID(%q) = %+v, %v; want ErrInvalid", bad, s, err)
		}
	}
	fifteen := "S-1-5" + strings.Repeat("-1", 15)
	if s, err := ParseSID(fifteen); err != nil || s.Count != 15 {
		t.Errorf("fifteen sub-authorities: %v", err)
	}

	for _, bad := range []string{"", "01", "0101000000000001", "020100000000000100000000", "011000000000000100000000", "01010000000000010000000000"} {
		if _, err := DecodeSID(mustHex(t, bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("DecodeSID(%s): got %v, want ErrInvalid", bad, err)
		}
	}
	if _, err := (SID{Revision: 2}).AppendBinary(nil); !errors.Is(err, ErrInvalid) {
		t.Error("a SID of revision 2 must not encode")
	}
	if _, err := (SID{Revision: 1, Count: 1, Sub: [15]uint32{0, 9}}).AppendBinary(nil); !errors.Is(err, ErrInvalid) {
		t.Error("a SID with a value beyond its count must not encode")
	}

	parent, rid, ok := NewSID(5, 21, 1, 2, 3, 513).Parent()
	if !ok || rid != 513 || parent != NewSID(5, 21, 1, 2, 3) {
		t.Errorf("Parent() = %v, %d, %v", parent, rid, ok)
	}
	if child, ok := parent.Child(513); !ok || child != NewSID(5, 21, 1, 2, 3, 513) {
		t.Errorf("Child() = %v, %v", child, ok)
	}
	if _, _, ok := NewSID(5).Parent(); ok {
		t.Error("a SID without sub-authorities has no parent")
	}
	full, _ := ParseSID(fifteen)
	if _, ok := full.Child(1); ok {
		t.Error("a full SID has no room for a child")
	}
}

func TestMapGeneric(t *testing.T) {
	tests := []struct{ in, want uint32 }{
		{GenericAll, FileAllAccess},
		{GenericRead, FileGenericRead},
		{GenericWrite, FileGenericWrite},
		{GenericExecute, FileGenericExecute},
		{GenericRead | GenericExecute, 0x1200a9},
		{GenericRead | Delete, FileGenericRead | Delete},
		{0x1200a9, 0x1200a9},
		{0, 0},
	}
	for _, tt := range tests {
		if got := MapGeneric(tt.in); got != tt.want {
			t.Errorf("MapGeneric(%#x) = %#x, want %#x", tt.in, got, tt.want)
		}
	}
}

// header builds the 20 bytes in front of a descriptor.
func header(control uint16, owner, group, sacl, dacl uint32) []byte {
	b := []byte{1, 0}
	b = binary.LittleEndian.AppendUint16(b, control)
	for _, off := range []uint32{owner, group, sacl, dacl} {
		b = binary.LittleEndian.AppendUint32(b, off)
	}
	return b
}

func TestDecodeRejects(t *testing.T) {
	everyone := mustHex(t, "010100000000000100000000")
	ace := func(typ byte, size uint16, body ...byte) []byte {
		b := []byte{typ, 0}
		b = binary.LittleEndian.AppendUint16(b, size)
		return append(b, body...)
	}
	acl := func(revision byte, size, count uint16, aces ...[]byte) []byte {
		b := []byte{revision, 0}
		b = binary.LittleEndian.AppendUint16(b, size)
		b = binary.LittleEndian.AppendUint16(b, count)
		b = append(b, 0, 0)
		for _, a := range aces {
			b = append(b, a...)
		}
		return b
	}
	allow := ace(0, 20, append([]byte{0xff, 0x01, 0x1f, 0x00}, everyone...)...)
	withDACL := func(a []byte) []byte { return append(header(SelfRelative|DACLPresent, 0, 0, 0, 20), a...) }

	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"header cut short", header(SelfRelative, 0, 0, 0, 0)[:19]},
		{"revision 2", append([]byte{2}, header(SelfRelative, 0, 0, 0, 0)[1:]...)},
		{"owner offset inside the header", append(header(SelfRelative, 4, 0, 0, 0), everyone...)},
		{"owner offset at the end", header(SelfRelative, 20, 0, 0, 0)},
		{"owner offset far outside", header(SelfRelative, 0xfffffff0, 0, 0, 0)},
		{"owner cut short", append(header(SelfRelative, 20, 0, 0, 0), everyone[:10]...)},
		{"group with sixteen sub-authorities", append(header(SelfRelative, 0, 20, 0, 0), append([]byte{1, 16, 0, 0, 0, 0, 0, 5}, make([]byte, 64)...)...)},
		{"DACL stored but not marked present", append(header(SelfRelative, 0, 0, 0, 20), acl(2, 8, 0)...)},
		{"SACL stored but not marked present", append(header(SelfRelative, 0, 0, 20, 0), acl(2, 8, 0)...)},
		{"ACL header cut short", withDACL(acl(2, 8, 0)[:7])},
		{"ACL revision 1", withDACL(acl(1, 8, 0))},
		{"ACL revision 5", withDACL(acl(5, 8, 0))},
		{"ACL size below the header", withDACL(acl(2, 4, 0))},
		{"ACL size past the end", withDACL(acl(2, 64, 0))},
		{"entry count without entries", withDACL(acl(2, 8, 1))},
		{"entry count of 65535", withDACL(acl(2, 28, 0xffff, allow))},
		{"entry size past the ACL", withDACL(acl(2, 28, 1, ace(0, 24, allow[4:]...)))},
		{"entry size not a multiple of four", withDACL(acl(2, 30, 1, ace(0, 22, append(bytes.Clone(allow[4:]), 0, 0)...)))},
		{"entry smaller than a mask and a SID", withDACL(acl(2, 20, 1, ace(0, 12, 1, 0, 0, 0, 1, 0, 0, 0)))},
		{"entry SID longer than the entry", withDACL(acl(2, 28, 1, ace(0, 20, 1, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 2, 0, 0, 0)))},
		{"entry SID of revision 3", withDACL(acl(2, 28, 1, ace(0, 20, 1, 0, 0, 0, 3, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0)))},
		{"too large", make([]byte, MaxSize+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sd SD
			if err := Decode(&sd, mustHex(t, sambaVectors[0].hex)); err != nil {
				t.Fatal(err)
			}
			err := Decode(&sd, tt.in)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
			if sd.Control != 0 || !sd.Owner.IsZero() || !sd.Group.IsZero() || len(sd.DACL.ACEs) != 0 || len(sd.SACL.ACEs) != 0 {
				t.Fatalf("a failed decode left state behind: %+v", sd)
			}
		})
	}

	// What must be accepted: a gap between the parts, room at the end of an
	// ACL, and parts that share bytes.
	gap := append(header(SelfRelative|DACLPresent, 0, 0, 0, 24), 0xde, 0xad, 0xbe, 0xef)
	gap = append(gap, acl(2, 36, 1, allow, make([]byte, 8))...)
	var sd SD
	if err := Decode(&sd, gap); err != nil {
		t.Fatalf("gap and slack: %v", err)
	}
	out, _ := Append(nil, &sd)
	if want := withDACL(acl(2, 28, 1, allow)); !bytes.Equal(out, want) {
		t.Fatalf("canonical form is\n%x\nwant\n%x", out, want)
	}
	shared := append(header(SelfRelative, 20, 20, 0, 0), everyone...)
	if err := Decode(&sd, shared); err != nil || sd.Owner != Everyone || sd.Group != Everyone {
		t.Fatalf("owner and group at one offset: %+v, %v", sd, err)
	}
}

func TestAppendRejects(t *testing.T) {
	allow := ACE{Type: AccessAllowed, Mask: FileAllAccess, SID: Everyone}
	tests := []struct {
		name string
		sd   SD
	}{
		{"owner of revision 0 with content", SD{Owner: SID{Count: 1}}},
		{"group beyond its count", SD{Group: SID{Revision: 1, Count: 0, Sub: [15]uint32{7}}}},
		{"DACL entries without the present bit", SD{DACL: ACL{ACEs: []ACE{allow}}}},
		{"null SACL without the present bit", SD{SACL: ACL{Null: true}}},
		{"null DACL with entries", SD{Control: DACLPresent, DACL: ACL{Null: true, ACEs: []ACE{allow}}}},
		{"ACL revision 9", SD{Control: DACLPresent, DACL: ACL{Revision: 9}}},
		{"entry without a SID", SD{Control: DACLPresent, DACL: ACL{ACEs: []ACE{{Type: AccessAllowed}}}}},
		{"data not a multiple of four", SD{Control: DACLPresent, DACL: ACL{ACEs: []ACE{{Type: AccessAllowedCallback, SID: Everyone, Data: []byte{1, 2, 3}}}}}},
		{"SID on an opaque type", SD{Control: DACLPresent, DACL: ACL{ACEs: []ACE{{Type: AccessAllowedObject, SID: Everyone, Data: make([]byte, 8)}}}}},
		{"opaque entry too small", SD{Control: DACLPresent, DACL: ACL{ACEs: []ACE{{Type: AccessAllowedObject, Data: make([]byte, 4)}}}}},
		{"entry too large", SD{Control: DACLPresent, DACL: ACL{ACEs: []ACE{{Type: AccessAllowedCallback, SID: Everyone, Data: make([]byte, 0x10000)}}}}},
		{"ACL too large", SD{Control: DACLPresent, DACL: ACL{ACEs: slicesRepeat(allow, 3277)}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := Append([]byte("keep"), &tt.sd)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
			if string(out) != "keep" {
				t.Fatalf("a failed Append changed dst")
			}
		})
	}
	// Two ACLs that each fit, in a descriptor that does not.
	big := SD{Control: DACLPresent | SACLPresent, DACL: ACL{ACEs: slicesRepeat(allow, 3000)}, SACL: ACL{ACEs: slicesRepeat(allow, 3000)}}
	if _, err := Append(nil, &big); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a descriptor over the limit: got %v", err)
	}
	// A DACL close to the limit.
	most := SD{Control: DACLPresent, DACL: ACL{ACEs: slicesRepeat(allow, 3274)}}
	raw, err := Append(nil, &most)
	if err != nil {
		t.Fatal(err)
	}
	var back SD
	if err := Decode(&back, raw); err != nil || len(back.DACL.ACEs) != 3274 {
		t.Fatalf("largest DACL: %d entries, %v", len(back.DACL.ACEs), err)
	}
}

func slicesRepeat(e ACE, n int) []ACE {
	out := make([]ACE, n)
	for i := range out {
		out[i] = e
	}
	return out
}

func TestSDDL(t *testing.T) {
	tests := []struct{ in, out string }{
		{"O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;;0x1200a9;;;WD)", ""},
		{"G:SYO:BA", "O:BAG:SY"},
		{"D:(A;;FRFW;;;WD)", "D:(A;;0x12019f;;;WD)"},
		{"D:(A;;1179817;;;WD)", "D:(A;;0x1200a9;;;WD)"},
		{"D:(A;;0777;;;WD)", "D:(A;;0x1ff;;;WD)"},
		{"D:(A;;;;;WD)", "D:(A;;0x0;;;WD)"},
		{"D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)", "D:(A;;0xf01ff;;;WD)"},
		{"D:(A;;GA;;;CO)(A;;GR;;;CG)(A;;GW;;;OW)(A;;GX;;;AU)", ""},
		{"D:(D;OICINPIOID;FX;;;S-1-5-21-1-2-3-1000)", ""},
		{"S:AI(AU;SAFA;FA;;;WD)(AL;;FR;;;SY)", ""},
		{"O:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)", ""},
		{"O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-0x10-4096)", "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;LW)"},
		{"O:S-1-0x1AD:P", "O:S-1-26D:P"},
		{"", ""},
	}
	for _, tt := range tests {
		sd, err := ParseSDDL(tt.in)
		if err != nil {
			t.Errorf("ParseSDDL(%q): %v", tt.in, err)
			continue
		}
		want := tt.out
		if want == "" {
			want = tt.in
		}
		got, err := sd.SDDL()
		if err != nil {
			t.Errorf("SDDL() of %q: %v", tt.in, err)
			continue
		}
		if got != want {
			t.Errorf("ParseSDDL(%q) writes %q, want %q", tt.in, got, want)
		}
		again, err := ParseSDDL(got)
		if err != nil || !again.Equal(&sd) {
			t.Errorf("%q is not a fixed point: %v", got, err)
		}
	}

	domain := NewSID(5, 21, 1, 2, 3)
	sd, err := ParseSDDLIn("O:DAG:DUD:(A;;FA;;;LA)", domain)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := sd.SDDL(); got != "O:S-1-5-21-1-2-3-512G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-500)" {
		t.Errorf("domain aliases: %q", got)
	}

	for _, bad := range []string{
		"O:DA",                            // domain alias without a domain
		"X:BA",                            // unknown section
		"O",                               // no colon
		"O:BAO:BA",                        // twice
		"D:D:",                            // twice
		"O:ZZ",                            // unknown alias
		"O:S-1-",                          // bad SID
		"O:B",                             // alias cut short
		"D:(A;;FA;;;WD",                   // no closing parenthesis
		"D:(A;;FA;;WD)",                   // five fields
		"D:(A;;FA;;;WD;x)",                // seven fields
		"D:(Q;;FA;;;WD)",                  // unknown type
		"D:(OA;;FA;;;WD)",                 // object entry
		"D:(XA;;FA;;;WD;(a==1))",          // conditional entry
		"D:(A;ZZ;FA;;;WD)",                // unknown flag
		"D:(A;O;FA;;;WD)",                 // flag cut short
		"D:(A;;ZZ;;;WD)",                  // unknown right
		"D:(A;;0xfffffffff;;;WD)",         // number too large
		"D:(A;;09;;;WD)",                  // not octal
		"D:(A;;FA;x;;WD)",                 // object GUID
		"D:(A;;FA;;;WDx)",                 // text after the SID
		"D:(A;;FA;;;)",                    // no SID
		"D:NO_ACCESS_CONTROL(A;;FA;;;WD)", // a null ACL with an entry
		"D:(A;;FA;;;WD)junk",
	} {
		if sd, err := ParseSDDL(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseSDDL(%q) = %+v, %v; want ErrInvalid", bad, sd, err)
		}
	}

	// Values that SDDL cannot say.
	callback := SD{Control: DACLPresent, DACL: ACL{ACEs: []ACE{{Type: AccessAllowedCallback, SID: Everyone, Data: []byte{1, 2, 3, 4}}}}}
	if _, err := callback.SDDL(); !errors.Is(err, ErrInvalid) {
		t.Errorf("a callback entry: got %v", err)
	}
	flag := SD{Control: DACLPresent, DACL: ACL{ACEs: []ACE{{Type: AccessAllowed, Flags: 0x20, SID: Everyone}}}}
	if out, err := flag.AppendSDDL([]byte("keep")); !errors.Is(err, ErrInvalid) || string(out) != "keep" {
		t.Errorf("a flag without a name: got %q, %v", out, err)
	}
}

var testSIDs = []SID{
	Everyone, CreatorOwner, CreatorGroup, OwnerRights, AuthenticatedUsers, System, Administrators,
	NewSID(5, 21, 1, 2, 3, 1000), NewSID(5, 21, 1, 2, 3, 513), NewSID(22, 1, 1000), NewSID(22, 2, 100), NewSID(5, 88, 3, 0o644),
}

// randomSD returns a descriptor of entries of the four basic types, which is
// what both SDDL and Samba's parser can express.
func randomSD(r *rand.Rand) SD {
	sd := SD{Control: SelfRelative}
	if r.IntN(4) != 0 {
		sd.Owner = testSIDs[r.IntN(len(testSIDs))]
	}
	if r.IntN(4) != 0 {
		sd.Group = testSIDs[r.IntN(len(testSIDs))]
	}
	fill := func(a *ACL, types []uint8) {
		a.Revision = ACLRevision
		for range r.IntN(7) {
			e := ACE{Type: types[r.IntN(len(types))], SID: testSIDs[r.IntN(len(testSIDs))]}
			e.Flags = uint8(r.IntN(256)) &^ 0x20
			switch r.IntN(5) {
			case 0:
				e.Mask = []uint32{FileAllAccess, FileGenericRead, FileGenericWrite, FileGenericExecute, GenericAll, GenericRead, GenericWrite, GenericExecute}[r.IntN(8)]
			case 1:
				e.Mask = r.Uint32()
			default:
				e.Mask = r.Uint32() & FileAllAccess
			}
			a.ACEs = append(a.ACEs, e)
		}
	}
	if r.IntN(5) != 0 {
		sd.Control |= DACLPresent
		if r.IntN(8) == 0 {
			sd.DACL.Null = true
		} else {
			fill(&sd.DACL, []uint8{AccessAllowed, AccessDenied})
		}
		sd.Control |= []uint16{0, DACLProtected, DACLAutoInherited, DACLProtected | DACLAutoInherited | DACLAutoInheritReq}[r.IntN(4)]
	}
	if r.IntN(4) == 0 {
		sd.Control |= SACLPresent
		fill(&sd.SACL, []uint8{SystemAudit, SystemAlarm})
		sd.Control |= []uint16{0, SACLProtected, SACLAutoInherited}[r.IntN(3)]
	}
	return sd
}

func TestRoundTripRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	var back SD
	var buf []byte
	for range 20000 {
		sd := randomSD(r)
		// Bits SDDL has no place for, to exercise the binary form.
		binaryOnly := sd
		binaryOnly.Control |= uint16(r.IntN(4)) | DACLDefaulted&uint16(r.IntN(2)<<3)
		binaryOnly.RMControl = uint8(r.IntN(3))
		var err error
		buf, err = Append(buf[:0], &binaryOnly)
		if err != nil {
			t.Fatal(err)
		}
		if err := Decode(&back, buf); err != nil {
			t.Fatalf("the decoder rejects the encoder's output: %v\n%x", err, buf)
		}
		if !back.Equal(&binaryOnly) {
			t.Fatalf("got %+v\nwant %+v", back, binaryOnly)
		}
		again, err := Append(nil, &back)
		if err != nil || !bytes.Equal(again, buf) {
			t.Fatalf("not a fixed point: %v", err)
		}

		text, err := sd.SDDL()
		if err != nil {
			t.Fatalf("SDDL: %v\n%+v", err, sd)
		}
		parsed, err := ParseSDDL(text)
		if err != nil {
			t.Fatalf("ParseSDDL(%q): %v", text, err)
		}
		if !parsed.Equal(&sd) {
			t.Fatalf("text round trip of %q:\ngot  %+v\nwant %+v", text, parsed, sd)
		}
	}
}

func TestOpaqueEntriesPassThrough(t *testing.T) {
	// An object entry: mask, object flags, one GUID, a SID.
	body := append([]byte{1, 0, 0, 0}, bytes.Repeat([]byte{0xab}, 16)...)
	body = append(body, mustHex(t, "010100000000000100000000")...)
	sd := SD{Control: SelfRelative | DACLPresent, DACL: ACL{Revision: ACLRevisionDS, ACEs: []ACE{
		{Type: AccessAllowedObject, Flags: ContainerInherit, Mask: 0x100, Data: body},
		{Type: AccessAllowedCallback, Mask: FileGenericRead, SID: Everyone, Data: []byte{0x61, 0x72, 0x74, 0x78, 0, 0, 0, 0}},
		{Type: 0x42, Mask: 7, Data: make([]byte, 8)},
		{Type: AccessDenied, Mask: WriteData, SID: Administrators},
	}}}
	raw, err := Append(nil, &sd)
	if err != nil {
		t.Fatal(err)
	}
	var back SD
	if err := Decode(&back, raw); err != nil {
		t.Fatal(err)
	}
	if !back.Equal(&sd) {
		t.Fatalf("got %+v\nwant %+v", back, sd)
	}
	if back.DACL.Revision != ACLRevisionDS {
		t.Fatalf("revision %d", back.DACL.Revision)
	}
}

func TestDecodeDoesNotAllocate(t *testing.T) {
	raw := mustHex(t, sambaVectors[0].hex)
	other := mustHex(t, sambaVectors[3].hex)
	var sd SD
	for _, b := range [][]byte{raw, other} {
		if err := Decode(&sd, b); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 0, 256)
	allocs := testing.AllocsPerRun(200, func() {
		if err := Decode(&sd, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := Append(buf, &sd); err != nil {
			t.Fatal(err)
		}
		if err := Decode(&sd, other); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("%v allocations per decode and encode, want 0", allocs)
	}
}

func FuzzDecode(f *testing.F) {
	for _, v := range sambaVectors {
		b, _ := hex.DecodeString(v.hex)
		f.Add(b)
	}
	w, _ := hex.DecodeString(windowsLayout)
	f.Add(w)
	f.Fuzz(func(t *testing.T, data []byte) {
		var sd SD
		if err := Decode(&sd, data); err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error is not ErrInvalid: %v", err)
			}
			return
		}
		if (len(sd.DACL.ACEs)+len(sd.SACL.ACEs))*minACESize > 2*len(data) {
			t.Fatalf("%d entries from %d bytes", len(sd.DACL.ACEs)+len(sd.SACL.ACEs), len(data))
		}
		out, err := Append(nil, &sd)
		if err != nil {
			// Parts may share bytes on the way in, and are written apart on
			// the way out. That can pass the size limit and nothing else.
			if len(data) < MaxSize/4 {
				t.Fatalf("a decoded descriptor does not encode: %v", err)
			}
			return
		}
		var back SD
		if err := Decode(&back, out); err != nil {
			t.Fatalf("encoder output does not decode: %v", err)
		}
		// The input may lack the self-relative bit; the output never does.
		sd.Control |= SelfRelative
		if !back.Equal(&sd) {
			t.Fatalf("not a fixed point:\n%+v\n%+v", sd, back)
		}
		again, err := Append(nil, &back)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatal("the canonical form is not stable")
		}
		if text, err := sd.SDDL(); err == nil {
			parsed, err := ParseSDDL(text)
			if err != nil {
				t.Fatalf("SDDL %q does not parse: %v", text, err)
			}
			if _, err := parsed.SDDL(); err != nil {
				t.Fatalf("parsed SDDL does not print: %v", err)
			}
		}
	})
}

func FuzzParseSDDL(f *testing.F) {
	for _, v := range sambaVectors {
		f.Add(v.sddl)
	}
	f.Add("O:S-1-0x1AD:PNO_ACCESS_CONTROL")
	f.Add("O:DAG:DUD:(A;;FA;;;LA)")
	f.Fuzz(func(t *testing.T, text string) {
		sd, err := ParseSDDLIn(text, NewSID(5, 21, 1, 2, 3))
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error is not ErrInvalid: %v", err)
			}
			return
		}
		out, err := sd.SDDL()
		if err != nil {
			t.Fatalf("a parsed descriptor does not print: %v", err)
		}
		again, err := ParseSDDL(out)
		if err != nil {
			t.Fatalf("%q does not parse: %v", out, err)
		}
		if !again.Equal(&sd) {
			t.Fatalf("%q is not a fixed point", out)
		}
		if _, err := Append(nil, &sd); err != nil {
			t.Fatalf("a parsed descriptor does not encode: %v", err)
		}
	})
}

func FuzzParseSID(f *testing.F) {
	f.Add("S-1-5-21-1-2-3-1000")
	f.Add("S-1-0x123456789abc-7")
	f.Fuzz(func(t *testing.T, text string) {
		s, err := ParseSID(text)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("error is not ErrInvalid: %v", err)
			}
			return
		}
		again, err := ParseSID(s.String())
		if err != nil || again != s {
			t.Fatalf("%q is not a fixed point of %q", s.String(), text)
		}
		raw, err := s.AppendBinary(nil)
		if err != nil {
			t.Fatal(err)
		}
		if back, err := DecodeSID(raw); err != nil || back != s {
			t.Fatalf("binary round trip of %q", text)
		}
	})
}

// TestDecodeSetsSelfRelative: the bytes are the self-relative form whatever
// their control word says, and that is what Append writes. A descriptor that
// was decoded, written and decoded again is the same descriptor. (It was
// not: the first decoding kept the bit as found.)
func TestDecodeSetsSelfRelative(t *testing.T) {
	sd, err := ParseSDDL("O:BAG:SYD:P(A;;FA;;;BA)(A;OICI;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Append(nil, &sd)
	if err != nil {
		t.Fatal(err)
	}
	raw[3] &^= 0x80 // SE_SELF_RELATIVE
	var first, second SD
	if err := Decode(&first, raw); err != nil {
		t.Fatal(err)
	}
	if first.Control&SelfRelative == 0 {
		t.Error("the decoded descriptor does not say that it is self-relative")
	}
	again, err := Append(nil, &first)
	if err != nil {
		t.Fatal(err)
	}
	if err := Decode(&second, again); err != nil {
		t.Fatal(err)
	}
	if !first.Equal(&second) {
		t.Error("decoded, written and decoded again, the descriptor differs")
	}
}

// askSamba sends the requests to testdata/samba_oracle.py and returns one
// answer per request. The test is skipped when Python or Samba's bindings are
// not installed.
func askSamba(t *testing.T, requests []string) []string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found")
	}
	if err := exec.Command(python, "-c", "import samba.dcerpc.security, samba.ndr").Run(); err != nil {
		t.Skip("Samba's Python bindings are not installed")
	}
	cmd := exec.Command(python, "testdata/samba_oracle.py")
	cmd.Stdin = strings.NewReader(strings.Join(requests, "\n") + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("samba_oracle.py: %v", err)
	}
	answers := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(answers) != len(requests) {
		t.Fatalf("%d answers to %d requests", len(answers), len(requests))
	}
	return answers
}

// Samba's library and this package agree on what an SDDL text means and on
// the bytes of a descriptor, in both directions.
func TestAgainstSamba(t *testing.T) {
	r := rand.New(rand.NewPCG(21, 22))
	domain := NewSID(5, 21, 1, 2, 3)

	type sample struct {
		sd      SD
		raw     []byte
		text    string
		hasText bool // false when the descriptor has no SDDL form Samba reads
	}
	var samples []sample
	var requests []string
	for range 1500 {
		sd := randomSD(r)
		raw, err := Append(nil, &sd)
		if err != nil {
			t.Fatal(err)
		}
		s := sample{sd: sd, raw: raw}
		// Samba does not read NO_ACCESS_CONTROL.
		if !sd.DACL.Null {
			if s.text, err = sd.SDDL(); err != nil {
				t.Fatal(err)
			}
			s.hasText = true
			requests = append(requests, "sddl "+s.text)
		}
		requests = append(requests, "bytes "+hex.EncodeToString(raw))
		samples = append(samples, s)
	}
	answers := askSamba(t, requests)

	next := 0
	answer := func() string {
		a := answers[next]
		next++
		return a
	}
	texts, byteChecks := 0, 0
	for _, s := range samples {
		if s.hasText {
			a := answer()
			hexBytes, ok := strings.CutPrefix(a, "ok ")
			if !ok {
				t.Fatalf("Samba does not parse the SDDL this package wrote: %q", s.text)
			}
			if hexBytes != hex.EncodeToString(s.raw) {
				t.Fatalf("SDDL %q\nSamba packs it as %s\nthis package as  %x", s.text, hexBytes, s.raw)
			}
			texts++
		}
		a := answer()
		rest, ok := strings.CutPrefix(a, "ok ")
		if !ok {
			t.Fatalf("Samba does not unpack %x", s.raw)
		}
		hexBytes, sambaText, _ := strings.Cut(rest, " ")
		if hexBytes != hex.EncodeToString(s.raw) {
			t.Fatalf("Samba unpacks and packs\n%x\nas\n%s", s.raw, hexBytes)
		}
		byteChecks++
		if sambaText == "-" || s.sd.DACL.Null {
			continue
		}
		// What Samba prints, this package reads back to the same value.
		parsed, err := ParseSDDLIn(sambaText, domain)
		if err != nil {
			t.Fatalf("this package does not parse the SDDL Samba wrote: %q: %v", sambaText, err)
		}
		if !parsed.Equal(&s.sd) {
			t.Fatalf("Samba's SDDL %q parses to\n%+v\nwant\n%+v", sambaText, parsed, s.sd)
		}
	}
	if texts < 1000 || byteChecks < 1000 {
		t.Fatalf("too few comparisons: %d texts, %d descriptors", texts, byteChecks)
	}
}

// Every SID alias and every rights name means the same to Samba.
func TestAliasesAgainstSamba(t *testing.T) {
	domain := NewSID(5, 21, 1, 2, 3)
	var requests, texts []string
	for _, a := range sidAliases {
		texts = append(texts, "O:"+a.code)
	}
	for _, a := range domainAliases {
		texts = append(texts, "O:"+a.code)
	}
	for _, rt := range sddlRights {
		texts = append(texts, "D:(A;;"+rt.code+";;;WD)")
	}
	for _, f := range sddlACEFlags {
		texts = append(texts, "S:(AU;"+f.code+";FA;;;WD)")
	}
	for _, text := range texts {
		requests = append(requests, "sddl "+text)
	}
	for i, a := range askSamba(t, requests) {
		sd, err := ParseSDDLIn(texts[i], domain)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Append(nil, &sd)
		if err != nil {
			t.Fatal(err)
		}
		if want := "ok " + hex.EncodeToString(raw); a != want {
			t.Errorf("%s: Samba answers %s, this package %s", texts[i], a, want)
		}
	}

	// And no two-letter code that Samba knows is missing here.
	requests = requests[:0]
	var codes []string
	for a := byte('A'); a <= 'Z'; a++ {
		for b := byte('A'); b <= 'Z'; b++ {
			codes = append(codes, string([]byte{a, b}))
			requests = append(requests, "sddl O:"+codes[len(codes)-1])
		}
	}
	for i, a := range askSamba(t, requests) {
		_, err := ParseSDDLIn("O:"+codes[i], domain)
		if (err == nil) != strings.HasPrefix(a, "ok ") {
			t.Errorf("alias %s: Samba answers %q, this package %v", codes[i], a, err)
		}
	}
}

func TestSambaVectorsAreCurrent(t *testing.T) {
	var requests []string
	for _, v := range sambaVectors {
		requests = append(requests, "sddl "+v.sddl)
	}
	for i, a := range askSamba(t, requests) {
		if want := "ok " + sambaVectors[i].hex; a != want {
			t.Errorf("%s: the installed Samba gives %s, the test vector says %s", sambaVectors[i].sddl, a, want)
		}
	}
}
