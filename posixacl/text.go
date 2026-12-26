package posixacl

import (
	"fmt"
	"strconv"
	"strings"
)

// Parse reads the text form that getfacl prints and setfacl accepts, with
// numeric ids, such as "user::rw-", "user:1001:r--" or "default:user::rwx".
// Entries may be separated by newlines or commas, the tags may be shortened to
// u, g, m, o and d, and the permissions may be an octal digit. Everything from
// a '#' to the end of the line is ignored, which covers the header lines and
// the "#effective:" notes of getfacl. Entries with a "default:" prefix go to
// def. Names are not looked up: an entry with a name is an error. The entries
// are sorted, and each ACL that is not empty must be valid.
func Parse(text string) (access, def ACL, err error) {
	for line := range strings.SplitSeq(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for item := range strings.SplitSeq(line, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			e, isDefault, perr := parseEntry(item)
			if perr != nil {
				return ACL{}, ACL{}, perr
			}
			if isDefault {
				def.Entries = append(def.Entries, e)
			} else {
				access.Entries = append(access.Entries, e)
			}
		}
	}
	for _, a := range []*ACL{&access, &def} {
		if len(a.Entries) == 0 {
			continue
		}
		if len(a.Entries) > MaxEntries {
			return ACL{}, ACL{}, fmt.Errorf("%w: %d entries exceed the limit of %d", ErrInvalid, len(a.Entries), MaxEntries)
		}
		a.Sort()
		if verr := a.Valid(); verr != nil {
			return ACL{}, ACL{}, verr
		}
	}
	return access, def, nil
}

func parseEntry(item string) (e Entry, isDefault bool, err error) {
	fields := strings.Split(item, ":")
	if f := strings.TrimSpace(fields[0]); f == "d" || f == "default" {
		isDefault = true
		fields = fields[1:]
	}
	bad := func(why string) (Entry, bool, error) {
		return Entry{}, false, fmt.Errorf("%w: %q: %s", ErrInvalid, item, why)
	}
	if len(fields) < 2 || len(fields) > 3 {
		return bad("expected tag:id:permissions")
	}
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	var named, object Tag
	switch fields[0] {
	case "u", "user":
		named, object = User, UserObj
	case "g", "group":
		named, object = Group, GroupObj
	case "m", "mask":
		object = Mask
	case "o", "other":
		object = Other
	default:
		return bad("unknown tag")
	}
	id := ""
	if len(fields) == 3 {
		id = fields[1]
	} else if named != 0 {
		return bad("expected tag:id:permissions")
	}
	perm, ok := parsePerm(fields[len(fields)-1])
	if !ok {
		return bad("permissions must be like rw-, or one octal digit")
	}
	e = Entry{Tag: object, Perm: perm, ID: UndefinedID}
	if id != "" {
		if named == 0 {
			return bad("this tag takes no id")
		}
		n, perr := strconv.ParseUint(id, 10, 32)
		if perr != nil {
			return bad("the id must be a number; names are not looked up")
		}
		if n == UndefinedID {
			return bad("the id is out of range")
		}
		e.Tag, e.ID = named, uint32(n)
	}
	return e, isDefault, nil
}

func parsePerm(s string) (Perm, bool) {
	if len(s) == 1 && s[0] >= '0' && s[0] <= '7' {
		return Perm(s[0] - '0'), true
	}
	if len(s) == 0 || len(s) > 3 {
		return 0, false
	}
	var p Perm
	for i := 0; i < len(s); i++ {
		var bit Perm
		switch s[i] {
		case 'r':
			bit = Read
		case 'w':
			bit = Write
		case 'x':
			bit = Execute
		case '-':
			continue
		default:
			return 0, false
		}
		if p&bit != 0 {
			return 0, false
		}
		p |= bit
	}
	return p, true
}

// String returns the permissions as getfacl prints them, for example "rw-".
func (p Perm) String() string {
	b := [3]byte{'-', '-', '-'}
	if p&Read != 0 {
		b[0] = 'r'
	}
	if p&Write != 0 {
		b[1] = 'w'
	}
	if p&Execute != 0 {
		b[2] = 'x'
	}
	return string(b[:])
}

// AppendText appends the entries of a in the form of getfacl -n, one per
// line, each line starting with prefix, with no newline after the last.
func (a *ACL) AppendText(dst []byte, prefix string) []byte {
	for i, e := range a.Entries {
		if i > 0 {
			dst = append(dst, '\n')
		}
		dst = append(dst, prefix...)
		switch e.Tag {
		case UserObj:
			dst = append(dst, "user::"...)
		case User:
			dst = append(dst, "user:"...)
			dst = strconv.AppendUint(dst, uint64(e.ID), 10)
			dst = append(dst, ':')
		case GroupObj:
			dst = append(dst, "group::"...)
		case Group:
			dst = append(dst, "group:"...)
			dst = strconv.AppendUint(dst, uint64(e.ID), 10)
			dst = append(dst, ':')
		case Mask:
			dst = append(dst, "mask::"...)
		case Other:
			dst = append(dst, "other::"...)
		default:
			dst = append(dst, "unknown::"...)
		}
		dst = append(dst, e.Perm.String()...)
	}
	return dst
}

// String returns the entries in the form of getfacl -n, one per line.
func (a *ACL) String() string {
	return string(a.AppendText(nil, ""))
}

// Format returns an access ACL and a default ACL as one text, the default
// entries with a "default:" prefix. Either may be empty, or nil.
func Format(access, def *ACL) string {
	var b []byte
	if access != nil {
		b = access.AppendText(b, "")
	}
	if def != nil && len(def.Entries) > 0 {
		if len(b) > 0 {
			b = append(b, '\n')
		}
		b = def.AppendText(b, "default:")
	}
	return string(b)
}
