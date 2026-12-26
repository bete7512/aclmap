package ntsd

import (
	"fmt"
	"strconv"
	"strings"
)

// SDDL aliases of SIDs that do not depend on a domain.
var sidAliases = [...]struct {
	code string
	sid  SID
}{
	{"AA", NewSID(5, 32, 579)}, {"AC", NewSID(15, 2, 1)}, {"AN", NewSID(5, 7)}, {"AO", NewSID(5, 32, 548)},
	{"AS", NewSID(18, 1)}, {"AU", NewSID(5, 11)}, {"BA", NewSID(5, 32, 544)}, {"BG", NewSID(5, 32, 546)},
	{"BO", NewSID(5, 32, 551)}, {"BU", NewSID(5, 32, 545)}, {"CD", NewSID(5, 32, 574)}, {"CG", NewSID(3, 1)},
	{"CO", NewSID(3, 0)}, {"CY", NewSID(5, 32, 569)}, {"ED", NewSID(5, 9)}, {"ER", NewSID(5, 32, 573)},
	{"ES", NewSID(5, 32, 576)}, {"HA", NewSID(5, 32, 578)}, {"HI", NewSID(16, 12288)}, {"IS", NewSID(5, 32, 568)},
	{"IU", NewSID(5, 4)}, {"LS", NewSID(5, 19)}, {"LU", NewSID(5, 32, 559)}, {"LW", NewSID(16, 4096)},
	{"ME", NewSID(16, 8192)}, {"MP", NewSID(16, 8448)}, {"MS", NewSID(5, 32, 577)}, {"MU", NewSID(5, 32, 558)},
	{"NO", NewSID(5, 32, 556)}, {"NS", NewSID(5, 20)}, {"NU", NewSID(5, 2)}, {"OW", NewSID(3, 4)},
	{"PO", NewSID(5, 32, 550)}, {"PS", NewSID(5, 10)}, {"PU", NewSID(5, 32, 547)}, {"RA", NewSID(5, 32, 575)},
	{"RC", NewSID(5, 12)}, {"RD", NewSID(5, 32, 555)}, {"RE", NewSID(5, 32, 552)}, {"RM", NewSID(5, 32, 580)},
	{"RU", NewSID(5, 32, 554)}, {"SI", NewSID(16, 16384)}, {"SO", NewSID(5, 32, 549)}, {"SS", NewSID(18, 2)},
	{"SU", NewSID(5, 6)}, {"SY", NewSID(5, 18)}, {"UD", NewSID(5, 84, 0, 0, 0, 0, 0)}, {"WD", NewSID(1, 0)},
	{"WR", NewSID(5, 33)},
}

// SDDL aliases that name an account of a domain, by its RID.
var domainAliases = [...]struct {
	code string
	rid  uint32
}{
	{"AP", 525}, {"CA", 517}, {"CN", 522}, {"DA", 512}, {"DC", 515}, {"DD", 516}, {"DG", 514}, {"DU", 513},
	{"EA", 519}, {"EK", 527}, {"KA", 526}, {"LA", 500}, {"LG", 501}, {"PA", 520}, {"RO", 498}, {"RS", 553},
	{"SA", 518},
}

var sddlACEFlags = [...]struct {
	code string
	bit  uint8
}{
	{"OI", ObjectInherit}, {"CI", ContainerInherit}, {"NP", NoPropagateInherit}, {"IO", InheritOnly},
	{"ID", Inherited}, {"SA", SuccessfulAccess}, {"FA", FailedAccess},
}

var sddlRights = [...]struct {
	code string
	mask uint32
}{
	{"GA", GenericAll}, {"GR", GenericRead}, {"GW", GenericWrite}, {"GX", GenericExecute},
	{"FA", FileAllAccess}, {"FR", FileGenericRead}, {"FW", FileGenericWrite}, {"FX", FileGenericExecute},
	{"RC", ReadControl}, {"SD", Delete}, {"WD", WriteDAC}, {"WO", WriteOwner},
	// The directory-service names of the low nine bits. On a file they are
	// the file rights with the same values.
	{"CC", 0x1}, {"DC", 0x2}, {"LC", 0x4}, {"SW", 0x8}, {"RP", 0x10}, {"WP", 0x20}, {"DT", 0x40}, {"LO", 0x80}, {"CR", 0x100},
}

// The rights written by name; every other mask is written as a number.
var sddlRightsOut = sddlRights[:8]

var sddlACETypes = [...]struct {
	code string
	typ  uint8
}{
	{"A", AccessAllowed}, {"D", AccessDenied}, {"AU", SystemAudit}, {"AL", SystemAlarm},
}

const nullACL = "NO_ACCESS_CONTROL"

// ParseSDDL reads the text form of a security descriptor, such as
// O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;;0x1200a9;;;WD). It understands the owner,
// the group, the DACL and the SACL with their flags (P, AR, AI and
// NO_ACCESS_CONTROL), entries of the types A, D, AU and AL, the entry flags,
// rights by name or as a number, and SIDs in full or by an alias that does
// not depend on a domain. An alias that names a domain account, such as DA,
// needs [ParseSDDLIn]. Object entries, conditional entries and resource
// attributes are not understood and give ErrInvalid.
func ParseSDDL(text string) (SD, error) {
	return ParseSDDLIn(text, SID{})
}

// ParseSDDLIn is ParseSDDL for a text that may use the aliases of domain
// accounts. Those are resolved in domain, the SID of the domain.
func ParseSDDLIn(text string, domain SID) (SD, error) {
	if len(text) > 4*MaxSize {
		return SD{}, fmt.Errorf("%w: SDDL of %d bytes", ErrInvalid, len(text))
	}
	p := sddlParser{text: text, domain: domain}
	sd := SD{Control: SelfRelative}
	var seen [4]bool
	for p.pos < len(p.text) {
		if p.pos+1 >= len(p.text) || p.text[p.pos+1] != ':' {
			return SD{}, p.errorf("expected one of O:, G:, D:, S:")
		}
		section := p.text[p.pos]
		p.pos += 2
		var err error
		switch section {
		case 'O':
			if seen[0] {
				return SD{}, p.errorf("O: given twice")
			}
			seen[0] = true
			sd.Owner, err = p.sid(true)
		case 'G':
			if seen[1] {
				return SD{}, p.errorf("G: given twice")
			}
			seen[1] = true
			sd.Group, err = p.sid(true)
		case 'D':
			if seen[2] {
				return SD{}, p.errorf("D: given twice")
			}
			seen[2] = true
			sd.Control |= DACLPresent
			err = p.acl(&sd.DACL, &sd.Control, DACLProtected, DACLAutoInheritReq, DACLAutoInherited)
		case 'S':
			if seen[3] {
				return SD{}, p.errorf("S: given twice")
			}
			seen[3] = true
			sd.Control |= SACLPresent
			err = p.acl(&sd.SACL, &sd.Control, SACLProtected, SACLAutoInheritReq, SACLAutoInherited)
		default:
			return SD{}, p.errorf("expected one of O:, G:, D:, S:")
		}
		if err != nil {
			return SD{}, err
		}
	}
	// The same limits as the encoder, so that what parses also encodes.
	if _, err := Append(nil, &sd); err != nil {
		return SD{}, err
	}
	return sd, nil
}

type sddlParser struct {
	text   string
	pos    int
	domain SID
}

func (p *sddlParser) errorf(format string, args ...any) error {
	return fmt.Errorf("%w: SDDL at offset %d: %s", ErrInvalid, p.pos, fmt.Sprintf(format, args...))
}

// sid reads a SID, in full or as a two-letter alias. The owner and the group
// are followed directly by the next section, whose letter may be a hex digit.
func (p *sddlParser) sid(section bool) (SID, error) {
	rest := p.text[p.pos:]
	if strings.HasPrefix(rest, "S-") || strings.HasPrefix(rest, "s-") {
		n := 2
		for n < len(rest) && isSIDByte(rest[n]) {
			n++
		}
		if section && n < len(rest) && rest[n] == ':' {
			n--
		}
		s, err := ParseSID(rest[:n])
		if err != nil {
			return SID{}, p.errorf("%q is not a SID", rest[:n])
		}
		p.pos += n
		return s, nil
	}
	if len(rest) < 2 {
		return SID{}, p.errorf("expected a SID")
	}
	code := rest[:2]
	for _, a := range sidAliases {
		if a.code == code {
			p.pos += 2
			return a.sid, nil
		}
	}
	for _, a := range domainAliases {
		if a.code == code {
			if p.domain.IsZero() {
				return SID{}, p.errorf("the alias %s names a domain account and no domain was given", code)
			}
			s, ok := p.domain.Child(a.rid)
			if !ok {
				return SID{}, p.errorf("the domain SID is too long for the alias %s", code)
			}
			p.pos += 2
			return s, nil
		}
	}
	return SID{}, p.errorf("unknown SID alias %q", code)
}

func isSIDByte(c byte) bool {
	return c == '-' || c == 'x' || c == 'X' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (p *sddlParser) acl(a *ACL, control *uint16, protected, autoReq, autoInherited uint16) error {
	rest := p.text[p.pos:]
	if strings.HasPrefix(rest, nullACL) {
		p.pos += len(nullACL)
		a.Null = true
		// A null ACL has no entries; flags may still follow.
	}
	for {
		rest = p.text[p.pos:]
		switch {
		case strings.HasPrefix(rest, "P"):
			*control |= protected
			p.pos++
		case strings.HasPrefix(rest, "AR"):
			*control |= autoReq
			p.pos += 2
		case strings.HasPrefix(rest, "AI"):
			*control |= autoInherited
			p.pos += 2
		default:
			goto entries
		}
	}
entries:
	a.Revision = ACLRevision
	for p.pos < len(p.text) && p.text[p.pos] == '(' {
		if a.Null {
			return p.errorf("a null ACL cannot have entries")
		}
		end := strings.IndexByte(p.text[p.pos:], ')')
		if end < 0 {
			return p.errorf("entry without a closing parenthesis")
		}
		e, err := p.ace(p.text[p.pos+1 : p.pos+end])
		if err != nil {
			return err
		}
		a.ACEs = append(a.ACEs, e)
		p.pos += end + 1
	}
	return nil
}

func (p *sddlParser) ace(body string) (ACE, error) {
	fields := strings.Split(body, ";")
	if len(fields) != 6 {
		return ACE{}, p.errorf("entry (%s): expected six fields; conditional and resource entries are not understood", body)
	}
	var e ACE
	found := false
	for _, t := range sddlACETypes {
		if t.code == fields[0] {
			e.Type, found = t.typ, true
		}
	}
	if !found {
		return ACE{}, p.errorf("entry (%s): type %q is not understood", body, fields[0])
	}
	flags := fields[1]
nextFlag:
	for flags != "" {
		for _, f := range sddlACEFlags {
			if strings.HasPrefix(flags, f.code) {
				e.Flags |= f.bit
				flags = flags[2:]
				continue nextFlag
			}
		}
		return ACE{}, p.errorf("entry (%s): unknown flags %q", body, flags)
	}
	mask, err := parseRights(fields[2])
	if err != nil {
		return ACE{}, p.errorf("entry (%s): %v", body, err)
	}
	e.Mask = mask
	if fields[3] != "" || fields[4] != "" {
		return ACE{}, p.errorf("entry (%s): object GUIDs are not understood", body)
	}
	sub := sddlParser{text: fields[5], domain: p.domain}
	sid, err := sub.sid(false)
	if err != nil || sub.pos != len(sub.text) {
		return ACE{}, p.errorf("entry (%s): %q is not a SID", body, fields[5])
	}
	e.SID = sid
	return e, nil
}

func parseRights(s string) (uint32, error) {
	if s == "" {
		return 0, nil
	}
	if s[0] >= '0' && s[0] <= '9' {
		digits, base := s, 10
		if hexDigits, isHex := cutHexPrefix(s); isHex {
			digits, base = hexDigits, 16
		} else if len(s) > 1 && s[0] == '0' {
			digits, base = s[1:], 8
		}
		if base == 8 {
			for i := 0; i < len(digits); i++ {
				if digits[i] > '7' {
					return 0, fmt.Errorf("rights %q are not a number", s)
				}
			}
		}
		n, err := parseDigits(digits, base, 32)
		if err != nil {
			return 0, fmt.Errorf("rights %q are not a number", s)
		}
		return uint32(n), nil
	}
	var mask uint32
next:
	for s != "" {
		for _, r := range sddlRights {
			if strings.HasPrefix(s, r.code) {
				mask |= r.mask
				s = s[2:]
				continue next
			}
		}
		return 0, fmt.Errorf("unknown rights %q", s)
	}
	return mask, nil
}

// AppendSDDL appends the text form of sd to dst. SIDs that have an alias
// independent of any domain are written by it, the rights FA, FR, FW, FX,
// GA, GR, GW and GX by name when the mask is exactly one of them, and every
// other mask as a hexadecimal number. A null ACL is written as
// NO_ACCESS_CONTROL. SDDL has no place for the defaulted bits, the resource
// manager byte and a few other control bits; they are left out. An entry of
// a type that [ParseSDDL] does not understand, or with a flag that has no
// name, gives ErrInvalid.
func (sd *SD) AppendSDDL(dst []byte) ([]byte, error) {
	start := len(dst)
	if !sd.Owner.IsZero() {
		dst = append(dst, "O:"...)
		dst = appendSDDLSID(dst, sd.Owner)
	}
	if !sd.Group.IsZero() {
		dst = append(dst, "G:"...)
		dst = appendSDDLSID(dst, sd.Group)
	}
	var err error
	if sd.HasDACL() {
		dst = append(dst, "D:"...)
		if dst, err = appendSDDLACL(dst, &sd.DACL, sd.Control, DACLProtected, DACLAutoInheritReq, DACLAutoInherited); err != nil {
			return dst[:start], err
		}
	}
	if sd.HasSACL() {
		dst = append(dst, "S:"...)
		if dst, err = appendSDDLACL(dst, &sd.SACL, sd.Control, SACLProtected, SACLAutoInheritReq, SACLAutoInherited); err != nil {
			return dst[:start], err
		}
	}
	return dst, nil
}

// SDDL returns the text form of sd. See [SD.AppendSDDL].
func (sd *SD) SDDL() (string, error) {
	b, err := sd.AppendSDDL(nil)
	return string(b), err
}

func appendSDDLSID(dst []byte, s SID) []byte {
	for _, a := range sidAliases {
		if a.sid == s {
			return append(dst, a.code...)
		}
	}
	return s.AppendText(dst)
}

func appendSDDLACL(dst []byte, a *ACL, control, protected, autoReq, autoInherited uint16) ([]byte, error) {
	if a.Null {
		dst = append(dst, nullACL...)
	}
	if control&protected != 0 {
		dst = append(dst, 'P')
	}
	if control&autoReq != 0 {
		dst = append(dst, "AR"...)
	}
	if control&autoInherited != 0 {
		dst = append(dst, "AI"...)
	}
	for i := range a.ACEs {
		e := &a.ACEs[i]
		code := ""
		for _, t := range sddlACETypes {
			if t.typ == e.Type {
				code = t.code
			}
		}
		if code == "" || len(e.Data) != 0 {
			return dst, fmt.Errorf("%w: entry %d of type %#x has no SDDL form in this package", ErrInvalid, i, e.Type)
		}
		dst = append(dst, '(')
		dst = append(dst, code...)
		dst = append(dst, ';')
		flags := e.Flags
		for _, f := range sddlACEFlags {
			if flags&f.bit != 0 {
				dst = append(dst, f.code...)
				flags &^= f.bit
			}
		}
		if flags != 0 {
			return dst, fmt.Errorf("%w: entry %d has flags %#x, which have no SDDL name", ErrInvalid, i, flags)
		}
		dst = append(dst, ';')
		dst = appendRights(dst, e.Mask)
		dst = append(dst, ";;;"...)
		dst = appendSDDLSID(dst, e.SID)
		dst = append(dst, ')')
	}
	return dst, nil
}

func appendRights(dst []byte, mask uint32) []byte {
	for _, r := range sddlRightsOut {
		if r.mask == mask {
			return append(dst, r.code...)
		}
	}
	dst = append(dst, "0x"...)
	return strconv.AppendUint(dst, uint64(mask), 16)
}
