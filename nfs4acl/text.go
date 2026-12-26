package nfs4acl

import (
	"fmt"
	"strconv"
	"strings"
)

// The letters of nfs4_getfacl, in the order it prints them.
var (
	typeLetters = [...]byte{Allow: 'A', Deny: 'D', Audit: 'U', Alarm: 'L'}

	flagLetters = [...]struct {
		letter byte
		bit    uint32
	}{
		{'f', FileInherit},
		{'d', DirectoryInherit},
		{'n', NoPropagate},
		{'i', InheritOnly},
		{'S', SuccessfulAccess},
		{'F', FailedAccess},
		{'g', IdentifierGroup},
		{'I', Inherited},
	}

	maskLetters = [...]struct {
		letter byte
		bit    uint32
	}{
		{'r', ReadData},
		{'w', WriteData},
		{'a', AppendData},
		{'x', Execute},
		{'d', Delete},
		{'D', DeleteChild},
		{'t', ReadAttributes},
		{'T', WriteAttributes},
		{'n', ReadNamedAttrs},
		{'N', WriteNamedAttrs},
		{'c', ReadACL},
		{'C', WriteACL},
		{'o', WriteOwner},
		{'y', Synchronize},
	}
)

// The aliases nfs4_setfacl accepts in the permission field.
const (
	genericRead    = ReadData | ReadNamedAttrs | ReadAttributes | ReadACL | Synchronize
	genericWrite   = WriteData | AppendData | ReadAttributes | WriteAttributes | WriteNamedAttrs | ReadACL | WriteACL | Synchronize
	genericExecute = Execute | ReadAttributes | ReadACL | Synchronize
)

const aclFlagsPrefix = "# acl-flags:"

// AppendMask appends the permission letters of mask to dst, in the order of
// nfs4_getfacl, or a hexadecimal number when a bit of mask has no letter.
func AppendMask(dst []byte, mask uint32) []byte {
	rest := mask
	for _, m := range maskLetters {
		rest &^= m.bit
	}
	if rest != 0 {
		dst = append(dst, "0x"...)
		return strconv.AppendUint(dst, uint64(mask), 16)
	}
	for _, m := range maskLetters {
		if mask&m.bit != 0 {
			dst = append(dst, m.letter)
		}
	}
	return dst
}

// MaskString returns the permission letters of mask.
func MaskString(mask uint32) string {
	return string(AppendMask(nil, mask))
}

// ParseMask reads a permission field: the letters of nfs4_getfacl, the
// aliases R, W and X of nfs4_setfacl, or a hexadecimal number.
func ParseMask(s string) (uint32, error) {
	if strings.HasPrefix(s, "0x") {
		n, err := strconv.ParseUint(s[2:], 16, 32)
		if err != nil {
			return 0, fmt.Errorf("%w: permissions %q", ErrInvalid, s)
		}
		return uint32(n), nil
	}
	var mask uint32
next:
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 'R':
			mask |= genericRead
			continue
		case 'W':
			mask |= genericWrite
			continue
		case 'X':
			mask |= genericExecute
			continue
		}
		for _, m := range maskLetters {
			if m.letter == s[i] {
				mask |= m.bit
				continue next
			}
		}
		return 0, fmt.Errorf("%w: unknown permission letter %q", ErrInvalid, s[i])
	}
	return mask, nil
}

func appendFlags(dst []byte, flags uint32) []byte {
	rest := flags
	for _, f := range flagLetters {
		rest &^= f.bit
	}
	if rest != 0 {
		dst = append(dst, "0x"...)
		return strconv.AppendUint(dst, uint64(flags), 16)
	}
	for _, f := range flagLetters {
		if flags&f.bit != 0 {
			dst = append(dst, f.letter)
		}
	}
	return dst
}

func parseFlags(s string) (uint32, error) {
	if strings.HasPrefix(s, "0x") {
		n, err := strconv.ParseUint(s[2:], 16, 32)
		if err != nil {
			return 0, fmt.Errorf("%w: flags %q", ErrInvalid, s)
		}
		return uint32(n), nil
	}
	var flags uint32
next:
	for i := 0; i < len(s); i++ {
		for _, f := range flagLetters {
			if f.letter == s[i] {
				flags |= f.bit
				continue next
			}
		}
		return 0, fmt.Errorf("%w: unknown flag letter %q", ErrInvalid, s[i])
	}
	return flags, nil
}

// AppendText appends the entry in the form of nfs4_getfacl; see [Parse].
func (e *ACE) AppendText(dst []byte) []byte {
	if e.Type < uint32(len(typeLetters)) {
		dst = append(dst, typeLetters[e.Type])
	} else {
		dst = strconv.AppendUint(dst, uint64(e.Type), 10)
	}
	dst = append(dst, ':')
	dst = appendFlags(dst, e.Flags)
	dst = append(dst, ':')
	dst = append(dst, e.Who...)
	dst = append(dst, ':')
	return AppendMask(dst, e.Mask)
}

// String returns the entry in the form of nfs4_getfacl.
func (e *ACE) String() string {
	return string(e.AppendText(nil))
}

// AppendText appends the ACL in the form of nfs4_getfacl, one entry per line
// without a final newline. The 4.1 form starts with a line "# acl-flags: 0x..".
func (a *ACL) AppendText(dst []byte) []byte {
	first := true
	if a.HasFlags {
		dst = append(dst, aclFlagsPrefix...)
		dst = append(dst, " 0x"...)
		dst = strconv.AppendUint(dst, uint64(a.Flags), 16)
		first = false
	}
	for i := range a.ACEs {
		if !first {
			dst = append(dst, '\n')
		}
		first = false
		dst = a.ACEs[i].AppendText(dst)
	}
	return dst
}

// String returns the ACL in the form of nfs4_getfacl.
func (a *ACL) String() string {
	return string(a.AppendText(nil))
}

// Parse reads the text form of nfs4_getfacl: one entry per line, or several
// separated by commas, each "type:flags:principal:permissions" with the type
// A, D, U or L. Everything from a '#' to the end of the line is ignored,
// except a line "# acl-flags: 0x..", which makes the result an ACL in the 4.1
// form with those flags. A principal may contain ':', so the fields are taken
// from both ends. The form has no way to quote: a principal with a comma,
// white space, a '#' or a line break in it is written as it is by AppendText
// and does not read back the same. To carry an ACL, use Append and Decode.
func Parse(text string) (ACL, error) {
	var a ACL
	for line := range strings.SplitSeq(text, "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, aclFlagsPrefix) {
			v := strings.TrimSpace(t[len(aclFlagsPrefix):])
			if !strings.HasPrefix(v, "0x") {
				return ACL{}, fmt.Errorf("%w: ACL flags %q must be a hexadecimal number", ErrInvalid, v)
			}
			n, err := strconv.ParseUint(v[2:], 16, 32)
			if err != nil {
				return ACL{}, fmt.Errorf("%w: ACL flags %q", ErrInvalid, v)
			}
			if a.HasFlags {
				return ACL{}, fmt.Errorf("%w: ACL flags given twice", ErrInvalid)
			}
			a.Flags, a.HasFlags = uint32(n), true
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for item := range strings.SplitSeq(line, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			e, err := parseACE(item)
			if err != nil {
				return ACL{}, err
			}
			a.ACEs = append(a.ACEs, e)
		}
	}
	// The same limits as the encoder, so that what parses also encodes.
	if _, err := Append(nil, &a); err != nil {
		return ACL{}, err
	}
	return a, nil
}

func parseACE(item string) (ACE, error) {
	bad := func(why string) (ACE, error) {
		return ACE{}, fmt.Errorf("%w: %q: %s", ErrInvalid, item, why)
	}
	first := strings.IndexByte(item, ':')
	last := strings.LastIndexByte(item, ':')
	if first < 0 || last == first {
		return bad("expected type:flags:principal:permissions")
	}
	second := first + 1 + strings.IndexByte(item[first+1:], ':')
	if second == last {
		return bad("expected type:flags:principal:permissions")
	}
	typ, flags, who, perms := item[:first], item[first+1:second], item[second+1:last], item[last+1:]

	var e ACE
	switch typ {
	case "A":
		e.Type = Allow
	case "D":
		e.Type = Deny
	case "U":
		e.Type = Audit
	case "L":
		e.Type = Alarm
	default:
		return bad("the type must be A, D, U or L")
	}
	var err error
	if e.Flags, err = parseFlags(flags); err != nil {
		return ACE{}, err
	}
	if e.Mask, err = ParseMask(perms); err != nil {
		return ACE{}, err
	}
	if who == "" {
		return bad("no principal")
	}
	if strings.ContainsAny(who, " \t\r,#") {
		return bad("the principal contains a separator")
	}
	e.Who = who
	return e, nil
}
