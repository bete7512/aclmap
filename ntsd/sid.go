package ntsd

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// MaxSubAuthorities is the largest number of sub-authorities a SID can have.
const MaxSubAuthorities = 15

// SID is a Windows security identifier, a plain value that can be compared
// with == and used as a map key. The zero value stands for "no SID".
type SID struct {
	Revision  uint8  // 1 for every SID in use
	Count     uint8  // how many of Sub are used
	Authority uint64 // the 48-bit identifier authority
	Sub       [MaxSubAuthorities]uint32
}

// NewSID returns the SID S-1-authority-sub-sub... It panics for more than 15
// sub-authorities or an authority over 48 bits: a bug in the caller, not input.
func NewSID(authority uint64, sub ...uint32) SID {
	if len(sub) > MaxSubAuthorities || authority >= 1<<48 {
		panic("ntsd: NewSID: not a SID")
	}
	s := SID{Revision: 1, Count: uint8(len(sub)), Authority: authority}
	copy(s.Sub[:], sub)
	return s
}

// Well-known SIDs that matter to file permissions.
var (
	Everyone           = NewSID(1, 0)       // S-1-1-0
	CreatorOwner       = NewSID(3, 0)       // S-1-3-0
	CreatorGroup       = NewSID(3, 1)       // S-1-3-1
	OwnerRights        = NewSID(3, 4)       // S-1-3-4
	Dialup             = NewSID(5, 1)       // S-1-5-1
	Network            = NewSID(5, 2)       // S-1-5-2
	Batch              = NewSID(5, 3)       // S-1-5-3
	Interactive        = NewSID(5, 4)       // S-1-5-4
	Service            = NewSID(5, 6)       // S-1-5-6
	Anonymous          = NewSID(5, 7)       // S-1-5-7
	AuthenticatedUsers = NewSID(5, 11)      // S-1-5-11
	System             = NewSID(5, 18)      // S-1-5-18
	Administrators     = NewSID(5, 32, 544) // S-1-5-32-544
	Users              = NewSID(5, 32, 545) // S-1-5-32-545
)

// IsZero reports whether s is the zero value, "no SID".
func (s SID) IsZero() bool {
	return s == SID{}
}

// Size returns the number of bytes s takes in a security descriptor.
func (s SID) Size() int {
	return 8 + 4*int(s.Count)
}

// Parent returns s without its last sub-authority, and that sub-authority
// (the RID). ok is false when s has no sub-authority.
func (s SID) Parent() (parent SID, rid uint32, ok bool) {
	if s.Count == 0 || s.Count > MaxSubAuthorities {
		return SID{}, 0, false
	}
	rid = s.Sub[s.Count-1]
	s.Count--
	s.Sub[s.Count] = 0
	return s, rid, true
}

// Child returns s with one more sub-authority; ok is false when s has fifteen.
func (s SID) Child(rid uint32) (child SID, ok bool) {
	if s.Count >= MaxSubAuthorities {
		return SID{}, false
	}
	s.Sub[s.Count] = rid
	s.Count++
	return s, true
}

func (s SID) valid() bool {
	if s.Revision != 1 || s.Count > MaxSubAuthorities || s.Authority >= 1<<48 {
		return false
	}
	for i := int(s.Count); i < MaxSubAuthorities; i++ {
		if s.Sub[i] != 0 {
			return false
		}
	}
	return true
}

// decodeSID reads one SID from the start of b and returns its size.
func decodeSID(b []byte) (SID, int, error) {
	if len(b) < 8 {
		return SID{}, 0, fmt.Errorf("%w: SID cut short", ErrInvalid)
	}
	if b[0] != 1 {
		return SID{}, 0, fmt.Errorf("%w: SID revision %d", ErrInvalid, b[0])
	}
	n := int(b[1])
	if n > MaxSubAuthorities {
		return SID{}, 0, fmt.Errorf("%w: SID with %d sub-authorities", ErrInvalid, n)
	}
	size := 8 + 4*n
	if len(b) < size {
		return SID{}, 0, fmt.Errorf("%w: SID cut short", ErrInvalid)
	}
	s := SID{
		Revision:  1,
		Count:     uint8(n),
		Authority: uint64(b[2])<<40 | uint64(b[3])<<32 | uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7]),
	}
	for i := range n {
		s.Sub[i] = binary.LittleEndian.Uint32(b[8+4*i:])
	}
	return s, size, nil
}

func appendSID(dst []byte, s SID) []byte {
	a := s.Authority
	dst = append(dst, s.Revision, s.Count, byte(a>>40), byte(a>>32), byte(a>>24), byte(a>>16), byte(a>>8), byte(a))
	for i := range int(s.Count) {
		dst = binary.LittleEndian.AppendUint32(dst, s.Sub[i])
	}
	return dst
}

// DecodeSID parses the binary form of a SID. src must hold exactly one SID.
func DecodeSID(src []byte) (SID, error) {
	s, n, err := decodeSID(src)
	if err != nil {
		return SID{}, err
	}
	if n != len(src) {
		return SID{}, fmt.Errorf("%w: %d bytes after the SID", ErrInvalid, len(src)-n)
	}
	return s, nil
}

// AppendBinary appends the binary form of s to dst.
func (s SID) AppendBinary(dst []byte) ([]byte, error) {
	if !s.valid() {
		return dst, fmt.Errorf("%w: not a SID", ErrInvalid)
	}
	return appendSID(dst, s), nil
}

// AppendText appends the string form of s, such as S-1-5-32-544. An authority
// that does not fit in 32 bits is written in hexadecimal, as Windows does.
func (s SID) AppendText(dst []byte) []byte {
	dst = append(dst, "S-"...)
	dst = strconv.AppendUint(dst, uint64(s.Revision), 10)
	dst = append(dst, '-')
	if s.Authority >= 1<<32 {
		dst = append(dst, "0x"...)
		dst = strconv.AppendUint(dst, s.Authority, 16)
	} else {
		dst = strconv.AppendUint(dst, s.Authority, 10)
	}
	for i := 0; i < int(s.Count) && i < MaxSubAuthorities; i++ {
		dst = append(dst, '-')
		dst = strconv.AppendUint(dst, uint64(s.Sub[i]), 10)
	}
	return dst
}

// String returns the string form of s, and "" for the zero SID.
func (s SID) String() string {
	if s.IsZero() {
		return ""
	}
	var buf [8 + 11 + 15 + 11*MaxSubAuthorities]byte
	return string(s.AppendText(buf[:0]))
}

// ParseSID reads the string form of a SID: S-1-, the authority in decimal or
// as 0x and hexadecimal digits, and up to fifteen decimal sub-authorities.
func ParseSID(text string) (SID, error) {
	bad := func() (SID, error) {
		return SID{}, fmt.Errorf("%w: %q is not a SID", ErrInvalid, text)
	}
	rest, ok := strings.CutPrefix(text, "S-1-")
	if !ok {
		rest, ok = strings.CutPrefix(text, "s-1-")
		if !ok {
			return bad()
		}
	}
	s := SID{Revision: 1}
	field, rest, more := strings.Cut(rest, "-")
	var err error
	if hexDigits, isHex := cutHexPrefix(field); isHex {
		s.Authority, err = parseDigits(hexDigits, 16, 48)
	} else {
		s.Authority, err = parseDigits(field, 10, 48)
	}
	if err != nil {
		return bad()
	}
	for more {
		if s.Count == MaxSubAuthorities {
			return bad()
		}
		field, rest, more = strings.Cut(rest, "-")
		n, err := parseDigits(field, 10, 32)
		if err != nil {
			return bad()
		}
		s.Sub[s.Count] = uint32(n)
		s.Count++
	}
	return s, nil
}

func cutHexPrefix(s string) (string, bool) {
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return s[2:], true
	}
	return s, false
}

// parseDigits is strconv.ParseUint without the sign, the underscores and the
// base prefixes it would otherwise let through.
func parseDigits(s string, base, bits int) (uint64, error) {
	if s == "" {
		return 0, strconv.ErrSyntax
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		digit := c >= '0' && c <= '9'
		if base == 16 {
			digit = digit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		}
		if !digit {
			return 0, strconv.ErrSyntax
		}
	}
	return strconv.ParseUint(s, base, bits)
}
