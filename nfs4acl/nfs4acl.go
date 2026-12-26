// Package nfs4acl encodes and decodes NFSv4 ACLs in the form the Linux NFS
// client exposes them: the XDR value of the system.nfs4_acl,
// system.nfs4_dacl and system.nfs4_sacl extended attributes. It does no I/O
// and imports only the standard library.
//
// Every word is big-endian and 32 bits wide. system.nfs4_acl is a count
// followed by the entries; each entry is a type, flags, an access mask and a
// principal, the principal being a length and UTF-8 bytes padded to a multiple
// of four. The two NFSv4.1 attributes put one word of ACL flags in front.
package nfs4acl

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// ErrInvalid is returned for a value or a text that is not an NFSv4 ACL.
var ErrInvalid = errors.New("nfs4acl: invalid ACL")

const (
	// MaxSize is the largest value accepted or produced, in bytes. The Linux
	// client limits an ACL to 64 KiB.
	MaxSize = 64 << 10
	// MaxWho is the longest principal accepted or produced, in bytes.
	MaxWho = 1024

	minACESize = 16 // type, flags, mask and the length of the principal
)

// Entry types (acetype4).
const (
	Allow uint32 = 0
	Deny  uint32 = 1
	Audit uint32 = 2
	Alarm uint32 = 3
)

// Entry flags (aceflag4).
const (
	FileInherit      uint32 = 0x01
	DirectoryInherit uint32 = 0x02
	NoPropagate      uint32 = 0x04
	InheritOnly      uint32 = 0x08
	SuccessfulAccess uint32 = 0x10
	FailedAccess     uint32 = 0x20
	IdentifierGroup  uint32 = 0x40
	Inherited        uint32 = 0x80 // NFSv4.1
)

// Access mask bits (acemask4). The first three have a second name on
// directories: LIST_DIRECTORY, ADD_FILE and ADD_SUBDIRECTORY.
const (
	ReadData           uint32 = 0x00000001
	WriteData          uint32 = 0x00000002
	AppendData         uint32 = 0x00000004
	ReadNamedAttrs     uint32 = 0x00000008
	WriteNamedAttrs    uint32 = 0x00000010
	Execute            uint32 = 0x00000020
	DeleteChild        uint32 = 0x00000040
	ReadAttributes     uint32 = 0x00000080
	WriteAttributes    uint32 = 0x00000100
	WriteRetention     uint32 = 0x00000200 // NFSv4.1
	WriteRetentionHold uint32 = 0x00000400 // NFSv4.1
	Delete             uint32 = 0x00010000
	ReadACL            uint32 = 0x00020000
	WriteACL           uint32 = 0x00040000
	WriteOwner         uint32 = 0x00080000
	Synchronize        uint32 = 0x00100000
)

// ACL flags (aclflag4), present only in the NFSv4.1 form.
const (
	AutoInherit uint32 = 0x1
	Protected   uint32 = 0x2
	Defaulted   uint32 = 0x4
)

// The special principals of RFC 8881 section 6.2.1.5.
const (
	Owner         = "OWNER@"
	Group         = "GROUP@"
	Everyone      = "EVERYONE@"
	Interactive   = "INTERACTIVE@"
	Network       = "NETWORK@"
	Dialup        = "DIALUP@"
	Batch         = "BATCH@"
	Anonymous     = "ANONYMOUS@"
	Authenticated = "AUTHENTICATED@"
	Service       = "SERVICE@"
)

var specials = [...]string{Owner, Group, Everyone, Interactive, Network, Dialup, Batch, Anonymous, Authenticated, Service}

// IsSpecial reports whether who is one of the special principals.
func IsSpecial(who string) bool {
	return slices.Contains(specials[:], who)
}

// ACE is one entry. Who is a special principal, a name@domain string or a
// numeric string, exactly as it is on the wire.
type ACE struct {
	Type  uint32
	Flags uint32
	Mask  uint32
	Who   string
}

// ACL is an NFSv4 ACL. The order of the entries is significant. HasFlags says
// the value is in the NFSv4.1 form, with Flags in front; the 4.0 form has none.
type ACL struct {
	Flags    uint32
	HasFlags bool
	ACEs     []ACE
}

// Decode parses the 4.0 form, the value of system.nfs4_acl, reusing a.ACEs.
func Decode(a *ACL, src []byte) error {
	a.Flags, a.HasFlags = 0, false
	return decode(a, src)
}

// DecodeFlagged parses the 4.1 form, the value of system.nfs4_dacl or
// system.nfs4_sacl: one word of ACL flags, then the entries.
func DecodeFlagged(a *ACL, src []byte) error {
	a.Flags, a.HasFlags = 0, false
	if len(src) < 4 {
		a.ACEs = a.ACEs[:0]
		return fmt.Errorf("%w: %d bytes, too short for the ACL flags", ErrInvalid, len(src))
	}
	if err := decode(a, src[4:]); err != nil {
		return err
	}
	a.Flags, a.HasFlags = binary.BigEndian.Uint32(src), true
	return nil
}

func decode(a *ACL, src []byte) (err error) {
	a.ACEs = a.ACEs[:0]
	defer func() {
		if err != nil {
			a.ACEs = a.ACEs[:0]
		}
	}()
	if len(src) > MaxSize {
		return fmt.Errorf("%w: %d bytes exceed the limit of %d", ErrInvalid, len(src), MaxSize)
	}
	if len(src) < 4 {
		return fmt.Errorf("%w: %d bytes, too short for the entry count", ErrInvalid, len(src))
	}
	count := binary.BigEndian.Uint32(src)
	rest := src[4:]
	// Checked before anything is allocated: an entry is at least 16 bytes.
	if uint64(count)*minACESize > uint64(len(rest)) {
		return fmt.Errorf("%w: %d entries cannot fit in %d bytes", ErrInvalid, count, len(rest))
	}
	a.ACEs = slices.Grow(a.ACEs, int(count))
	for i := range int(count) {
		if len(rest) < minACESize {
			return fmt.Errorf("%w: entry %d is cut short", ErrInvalid, i)
		}
		e := ACE{
			Type:  binary.BigEndian.Uint32(rest),
			Flags: binary.BigEndian.Uint32(rest[4:]),
			Mask:  binary.BigEndian.Uint32(rest[8:]),
		}
		n := binary.BigEndian.Uint32(rest[12:])
		rest = rest[minACESize:]
		if e.Type > Alarm {
			return fmt.Errorf("%w: entry %d has unknown type %d", ErrInvalid, i, e.Type)
		}
		if n == 0 || n > MaxWho {
			return fmt.Errorf("%w: entry %d has a principal of %d bytes", ErrInvalid, i, n)
		}
		padded := (int(n) + 3) &^ 3
		if padded > len(rest) {
			return fmt.Errorf("%w: entry %d: principal of %d bytes runs past the end", ErrInvalid, i, n)
		}
		e.Who = who(rest[:n])
		rest = rest[padded:]
		a.ACEs = append(a.ACEs, e)
	}
	if len(rest) != 0 {
		return fmt.Errorf("%w: %d bytes after the last entry", ErrInvalid, len(rest))
	}
	return nil
}

// who returns b as a string, without allocating for the special principals.
func who(b []byte) string {
	if b[len(b)-1] == '@' {
		for _, s := range specials {
			if string(b) == s {
				return s
			}
		}
	}
	return string(b)
}

// Append appends the value of a to dst: the 4.1 form if a.HasFlags, else 4.0.
func Append(dst []byte, a *ACL) ([]byte, error) {
	size := 4
	if a.HasFlags {
		size += 4
	}
	for i := range a.ACEs {
		e := &a.ACEs[i]
		if e.Type > Alarm {
			return dst, fmt.Errorf("%w: entry %d has unknown type %d", ErrInvalid, i, e.Type)
		}
		if len(e.Who) == 0 || len(e.Who) > MaxWho {
			return dst, fmt.Errorf("%w: entry %d has a principal of %d bytes", ErrInvalid, i, len(e.Who))
		}
		size += minACESize + (len(e.Who)+3)&^3
		if size > MaxSize {
			return dst, fmt.Errorf("%w: more than %d bytes", ErrInvalid, MaxSize)
		}
	}
	dst = slices.Grow(dst, size)
	if a.HasFlags {
		dst = binary.BigEndian.AppendUint32(dst, a.Flags)
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(a.ACEs)))
	for i := range a.ACEs {
		e := &a.ACEs[i]
		dst = binary.BigEndian.AppendUint32(dst, e.Type)
		dst = binary.BigEndian.AppendUint32(dst, e.Flags)
		dst = binary.BigEndian.AppendUint32(dst, e.Mask)
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(e.Who)))
		dst = append(dst, e.Who...)
		for pad := len(e.Who); pad%4 != 0; pad++ {
			dst = append(dst, 0)
		}
	}
	return dst, nil
}

// Equal reports whether a and b are the same ACL in the same form.
func (a *ACL) Equal(b *ACL) bool {
	return a.HasFlags == b.HasFlags && a.Flags == b.Flags && slices.Equal(a.ACEs, b.ACEs)
}
