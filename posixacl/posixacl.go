// Package posixacl encodes and decodes POSIX.1e draft ACLs as Linux stores
// them, in the system.posix_acl_access and system.posix_acl_default extended
// attributes. It does no I/O and imports only the standard library.
//
// An attribute value is a little-endian 32-bit version (2) followed by 8 bytes
// per entry: a 16-bit tag, 16 bits of permissions and a 32-bit id. A value
// that is only the header means "no ACL".
package posixacl

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// ErrInvalid is returned for a value or a text that is not a POSIX ACL.
var ErrInvalid = errors.New("posixacl: invalid ACL")

const (
	// Version is the only version of the attribute value.
	Version = 2
	// MaxSize is the largest value accepted or produced, in bytes. It is the
	// kernel's limit for an extended attribute value.
	MaxSize = 64 << 10
	// MaxEntries is the number of entries that fit in MaxSize.
	MaxEntries = (MaxSize - headerSize) / entrySize
	// UndefinedID is the id of entries that have none: all but User and Group.
	UndefinedID = 0xFFFFFFFF

	headerSize = 4
	entrySize  = 8
)

// Tag says what an entry applies to. The values are those of the attribute.
type Tag uint16

const (
	UserObj  Tag = 0x01 // the owner
	User     Tag = 0x02 // a named user
	GroupObj Tag = 0x04 // the owning group
	Group    Tag = 0x08 // a named group
	Mask     Tag = 0x10 // the upper bound for named users and all groups
	Other    Tag = 0x20 // everyone else
)

// Perm is a set of permissions.
type Perm uint16

const (
	Execute Perm = 1
	Write   Perm = 2
	Read    Perm = 4
	All     Perm = Read | Write | Execute
)

// Entry is one ACL entry. ID is a uid for User, a gid for Group and
// UndefinedID for the other tags.
type Entry struct {
	Tag  Tag
	Perm Perm
	ID   uint32
}

// ACL is one POSIX ACL: an access ACL or a default ACL. An ACL with no
// entries means "no ACL", which is not the same as an ACL of three entries.
type ACL struct {
	Entries []Entry
}

// Decode parses an attribute value into a, reusing a.Entries. A value that is
// only the header leaves a empty. Decode checks version, size, known tags and
// permission bits, and not that the entries form a valid ACL; see [ACL.Valid].
func Decode(a *ACL, src []byte) error {
	a.Entries = a.Entries[:0]
	if len(src) < headerSize {
		return fmt.Errorf("%w: %d bytes, the header alone is %d", ErrInvalid, len(src), headerSize)
	}
	if len(src) > MaxSize {
		return fmt.Errorf("%w: %d bytes exceed the limit of %d", ErrInvalid, len(src), MaxSize)
	}
	if v := binary.LittleEndian.Uint32(src); v != Version {
		return fmt.Errorf("%w: version %d", ErrInvalid, v)
	}
	body := src[headerSize:]
	if len(body)%entrySize != 0 {
		return fmt.Errorf("%w: %d bytes after the header are not a whole number of entries", ErrInvalid, len(body))
	}
	n := len(body) / entrySize
	a.Entries = slices.Grow(a.Entries, n)
	for i := range n {
		b := body[i*entrySize : (i+1)*entrySize]
		e := Entry{
			Tag:  Tag(binary.LittleEndian.Uint16(b)),
			Perm: Perm(binary.LittleEndian.Uint16(b[2:])),
			ID:   binary.LittleEndian.Uint32(b[4:]),
		}
		switch e.Tag {
		case UserObj, GroupObj, Mask, Other:
			// The kernel ignores the id of these entries.
			e.ID = UndefinedID
		case User, Group:
		default:
			a.Entries = a.Entries[:0]
			return fmt.Errorf("%w: entry %d has unknown tag %#x", ErrInvalid, i, uint16(e.Tag))
		}
		if e.Perm&^All != 0 {
			a.Entries = a.Entries[:0]
			return fmt.Errorf("%w: entry %d has permission bits %#x", ErrInvalid, i, uint16(e.Perm))
		}
		a.Entries = append(a.Entries, e)
	}
	return nil
}

// Append appends the attribute value of a to dst, with the entries in the
// kernel's order whatever their order in a; a is not modified. An empty ACL
// gives the header alone. One that is neither empty nor valid, or that has
// more than MaxEntries entries, gives ErrInvalid.
func Append(dst []byte, a *ACL) ([]byte, error) {
	if len(a.Entries) > MaxEntries {
		return dst, fmt.Errorf("%w: %d entries exceed the limit of %d", ErrInvalid, len(a.Entries), MaxEntries)
	}
	entries := a.Entries
	if !slices.IsSortedFunc(entries, compareEntries) {
		entries = slices.Clone(entries)
		slices.SortStableFunc(entries, compareEntries)
	}
	if len(entries) > 0 {
		if err := valid(entries); err != nil {
			return dst, err
		}
	}
	dst = slices.Grow(dst, headerSize+entrySize*len(entries))
	dst = binary.LittleEndian.AppendUint32(dst, Version)
	for _, e := range entries {
		dst = binary.LittleEndian.AppendUint16(dst, uint16(e.Tag))
		dst = binary.LittleEndian.AppendUint16(dst, uint16(e.Perm))
		dst = binary.LittleEndian.AppendUint32(dst, e.ID)
	}
	return dst, nil
}

func compareEntries(x, y Entry) int {
	if x.Tag != y.Tag {
		if x.Tag < y.Tag {
			return -1
		}
		return 1
	}
	switch {
	case x.ID < y.ID:
		return -1
	case x.ID > y.ID:
		return 1
	}
	return 0
}

// Sort puts the entries in the kernel's order: owner, named users by uid,
// owning group, named groups by gid, mask, other.
func (a *ACL) Sort() {
	slices.SortStableFunc(a.Entries, compareEntries)
}

// Valid reports whether a is an ACL the kernel accepts: the entries grouped by
// tag in the kernel's order, exactly one owner, owning group and other entry,
// a mask when there is a named entry and at most one otherwise, only the three
// permission bits, and a real id on every named entry. Unlike the kernel it
// also rejects two entries for the same user or the same group, as libacl
// does. An empty ACL is not valid; it stands for "no ACL".
func (a *ACL) Valid() error {
	return valid(a.Entries)
}

func valid(entries []Entry) error {
	if len(entries) == 0 {
		return fmt.Errorf("%w: no entries", ErrInvalid)
	}
	// state is the tag that may come next, as in the kernel's posix_acl_valid.
	state := UserObj
	needMask := false
	unsorted := false
	for i, e := range entries {
		if e.Perm&^All != 0 {
			return fmt.Errorf("%w: entry %d has permission bits %#x", ErrInvalid, i, uint16(e.Perm))
		}
		switch e.Tag {
		case UserObj:
			if state != UserObj {
				return fmt.Errorf("%w: entry %d: owner entry out of place", ErrInvalid, i)
			}
			state = User
		case User:
			if state != User {
				return fmt.Errorf("%w: entry %d: named user out of place", ErrInvalid, i)
			}
			if e.ID == UndefinedID {
				return fmt.Errorf("%w: entry %d: named user without an id", ErrInvalid, i)
			}
			if i > 0 && entries[i-1].Tag == User && entries[i-1].ID >= e.ID {
				unsorted = true
			}
			needMask = true
		case GroupObj:
			if state != User {
				return fmt.Errorf("%w: entry %d: owning-group entry out of place", ErrInvalid, i)
			}
			state = Group
		case Group:
			if state != Group {
				return fmt.Errorf("%w: entry %d: named group out of place", ErrInvalid, i)
			}
			if e.ID == UndefinedID {
				return fmt.Errorf("%w: entry %d: named group without an id", ErrInvalid, i)
			}
			if i > 0 && entries[i-1].Tag == Group && entries[i-1].ID >= e.ID {
				unsorted = true
			}
			needMask = true
		case Mask:
			if state != Group {
				return fmt.Errorf("%w: entry %d: mask out of place", ErrInvalid, i)
			}
			state = Other
		case Other:
			if state != Other && (state != Group || needMask) {
				if state == Group {
					return fmt.Errorf("%w: named entries need a mask", ErrInvalid)
				}
				return fmt.Errorf("%w: entry %d: other entry out of place", ErrInvalid, i)
			}
			state = 0
		default:
			return fmt.Errorf("%w: entry %d has unknown tag %#x", ErrInvalid, i, uint16(e.Tag))
		}
	}
	if state != 0 {
		return fmt.Errorf("%w: incomplete: owner, owning group and other are all required", ErrInvalid)
	}
	if unsorted {
		// The kernel does not ask for the ids to be in order, so neither does
		// this. Finding a repeated id then needs a sorted copy.
		sorted := slices.Clone(entries)
		slices.SortStableFunc(sorted, compareEntries)
		for i := 1; i < len(sorted); i++ {
			if sorted[i].Tag == sorted[i-1].Tag && sorted[i].ID == sorted[i-1].ID && (sorted[i].Tag == User || sorted[i].Tag == Group) {
				return fmt.Errorf("%w: two entries for id %d", ErrInvalid, sorted[i].ID)
			}
		}
	}
	return nil
}

// FromMode returns the three-entry ACL that says exactly what the permission
// bits of mode say.
func FromMode(mode uint32) ACL {
	return ACL{Entries: []Entry{
		{Tag: UserObj, Perm: Perm(mode>>6) & All, ID: UndefinedID},
		{Tag: GroupObj, Perm: Perm(mode>>3) & All, ID: UndefinedID},
		{Tag: Other, Perm: Perm(mode) & All, ID: UndefinedID},
	}}
}

// Mode returns the permission bits the kernel shows for a file with this
// access ACL: the owner entry, the mask when there is one and the owning
// group otherwise, and the other entry.
func (a *ACL) Mode() uint32 {
	var owner, group, mask, other Perm
	hasMask := false
	for _, e := range a.Entries {
		switch e.Tag {
		case UserObj:
			owner = e.Perm
		case GroupObj:
			group = e.Perm
		case Mask:
			mask, hasMask = e.Perm, true
		case Other:
			other = e.Perm
		}
	}
	if hasMask {
		group = mask
	}
	return uint32(owner&All)<<6 | uint32(group&All)<<3 | uint32(other&All)
}

// EquivMode reports whether the ACL says nothing beyond a mode: it has exactly
// the owner, owning-group and other entries. The mode is returned either way.
// An empty ACL is not equivalent to a mode: it carries no permissions at all.
func (a *ACL) EquivMode() (mode uint32, ok bool) {
	if len(a.Entries) == 0 {
		return 0, false
	}
	ok = true
	for _, e := range a.Entries {
		switch e.Tag {
		case UserObj, GroupObj, Other:
		default:
			ok = false
		}
	}
	return a.Mode(), ok && len(a.Entries) == 3
}

// Effective returns the permissions an entry really gives: named users and
// all group entries are limited by the mask, the owner and other are not.
func (a *ACL) Effective(e Entry) Perm {
	switch e.Tag {
	case User, GroupObj, Group:
		for _, m := range a.Entries {
			if m.Tag == Mask {
				return e.Perm & m.Perm
			}
		}
	}
	return e.Perm
}

// Equal reports whether a and b hold the same entries in the same order.
func (a *ACL) Equal(b *ACL) bool {
	return slices.Equal(a.Entries, b.Entries)
}
