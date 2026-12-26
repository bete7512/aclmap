// Package ntsd encodes and decodes Windows security descriptors in the
// self-relative form of MS-DTYP section 2.4.6: the bytes an SMB server
// returns, NtQuerySecurityObject fills in, and the Linux cifs client exposes
// as system.cifs_ntsd and system.smb3_ntsd. It also reads and writes SDDL,
// their text form. It does no I/O and imports only the standard library.
//
// A descriptor is a 20-byte header (revision, control bits and four offsets)
// followed by the owner SID, the group SID, the SACL and the DACL in any
// order. Every multi-byte number is little-endian, except a SID's authority.
package ntsd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// ErrInvalid is returned for bytes or text that are not a security
// descriptor, and for a value that cannot be encoded.
var ErrInvalid = errors.New("ntsd: invalid security descriptor")

// MaxSize is the largest descriptor accepted or produced, in bytes.
const MaxSize = 64 << 10

const (
	headerSize    = 20
	aclHeaderSize = 8
	aceHeaderSize = 4
	// Every defined entry type holds at least an access mask and a SID.
	minACESize = aceHeaderSize + 4 + 8
)

// Control bits of a security descriptor.
const (
	OwnerDefaulted     uint16 = 0x0001
	GroupDefaulted     uint16 = 0x0002
	DACLPresent        uint16 = 0x0004
	DACLDefaulted      uint16 = 0x0008
	SACLPresent        uint16 = 0x0010
	SACLDefaulted      uint16 = 0x0020
	DACLTrusted        uint16 = 0x0040
	ServerSecurity     uint16 = 0x0080
	DACLAutoInheritReq uint16 = 0x0100
	SACLAutoInheritReq uint16 = 0x0200
	DACLAutoInherited  uint16 = 0x0400
	SACLAutoInherited  uint16 = 0x0800
	DACLProtected      uint16 = 0x1000
	SACLProtected      uint16 = 0x2000
	RMControlValid     uint16 = 0x4000
	SelfRelative       uint16 = 0x8000
)

// Entry types.
const (
	AccessAllowed               uint8 = 0x00
	AccessDenied                uint8 = 0x01
	SystemAudit                 uint8 = 0x02
	SystemAlarm                 uint8 = 0x03
	AccessAllowedCompound       uint8 = 0x04
	AccessAllowedObject         uint8 = 0x05
	AccessDeniedObject          uint8 = 0x06
	SystemAuditObject           uint8 = 0x07
	SystemAlarmObject           uint8 = 0x08
	AccessAllowedCallback       uint8 = 0x09
	AccessDeniedCallback        uint8 = 0x0a
	AccessAllowedCallbackObject uint8 = 0x0b
	AccessDeniedCallbackObject  uint8 = 0x0c
	SystemAuditCallback         uint8 = 0x0d
	SystemAlarmCallback         uint8 = 0x0e
	SystemAuditCallbackObject   uint8 = 0x0f
	SystemAlarmCallbackObject   uint8 = 0x10
	SystemMandatoryLabel        uint8 = 0x11
	SystemResourceAttribute     uint8 = 0x12
	SystemScopedPolicyID        uint8 = 0x13
)

// Entry flags.
const (
	ObjectInherit      uint8 = 0x01
	ContainerInherit   uint8 = 0x02
	NoPropagateInherit uint8 = 0x04
	InheritOnly        uint8 = 0x08
	Inherited          uint8 = 0x10
	SuccessfulAccess   uint8 = 0x40
	FailedAccess       uint8 = 0x80
)

// Access mask bits for files and directories.
const (
	ReadData             uint32 = 0x00000001 // list a directory
	WriteData            uint32 = 0x00000002 // add a file
	AppendData           uint32 = 0x00000004 // add a subdirectory
	ReadEA               uint32 = 0x00000008
	WriteEA              uint32 = 0x00000010
	Execute              uint32 = 0x00000020 // traverse
	DeleteChild          uint32 = 0x00000040
	ReadAttributes       uint32 = 0x00000080
	WriteAttributes      uint32 = 0x00000100
	Delete               uint32 = 0x00010000
	ReadControl          uint32 = 0x00020000
	WriteDAC             uint32 = 0x00040000
	WriteOwner           uint32 = 0x00080000
	Synchronize          uint32 = 0x00100000
	AccessSystemSecurity uint32 = 0x01000000
	MaximumAllowed       uint32 = 0x02000000
	GenericAll           uint32 = 0x10000000
	GenericExecute       uint32 = 0x20000000
	GenericWrite         uint32 = 0x40000000
	GenericRead          uint32 = 0x80000000

	FileAllAccess      uint32 = 0x001f01ff
	FileGenericRead    uint32 = 0x00120089
	FileGenericWrite   uint32 = 0x00120116
	FileGenericExecute uint32 = 0x001200a0
)

// ACL revisions.
const (
	ACLRevision   uint8 = 2 // entries of the basic types only
	ACLRevisionDS uint8 = 4 // object entries allowed
)

// MapGeneric replaces the four generic bits of mask by the file rights they
// stand for, as the file system does when it stores an entry.
func MapGeneric(mask uint32) uint32 {
	if mask&GenericRead != 0 {
		mask |= FileGenericRead
	}
	if mask&GenericWrite != 0 {
		mask |= FileGenericWrite
	}
	if mask&GenericExecute != 0 {
		mask |= FileGenericExecute
	}
	if mask&GenericAll != 0 {
		mask |= FileAllAccess
	}
	return mask &^ (GenericRead | GenericWrite | GenericExecute | GenericAll)
}

// ACE is one entry of an ACL. For the types that hold a mask and a SID (see
// [HasSID]), Data is whatever follows the SID: the condition of a callback
// entry, the claim of a resource attribute entry, and nothing otherwise. For
// the object types and for types this package does not know, SID is zero and
// Data holds everything after the mask, undecoded, so such entries pass
// through unchanged. The length of Data is always a multiple of four.
type ACE struct {
	Type  uint8
	Flags uint8
	Mask  uint32
	SID   SID
	Data  []byte
}

// HasSID reports whether entries of type t are decoded into Mask and SID.
func HasSID(t uint8) bool {
	switch t {
	case AccessAllowed, AccessDenied, SystemAudit, SystemAlarm,
		AccessAllowedCallback, AccessDeniedCallback, SystemAuditCallback, SystemAlarmCallback,
		SystemMandatoryLabel, SystemResourceAttribute, SystemScopedPolicyID:
		return true
	}
	return false
}

// Equal reports whether e and f are the same entry.
func (e *ACE) Equal(f *ACE) bool {
	return e.Type == f.Type && e.Flags == f.Flags && e.Mask == f.Mask && e.SID == f.SID && bytes.Equal(e.Data, f.Data)
}

func (e *ACE) size() int {
	n := aceHeaderSize + 4 + len(e.Data)
	if HasSID(e.Type) {
		n += e.SID.Size()
	}
	return n
}

// ACL is a DACL or a SACL. Null marks the null ACL: the descriptor says an
// ACL is present and stores none. A null DACL grants everything to everyone,
// which is the opposite of an empty one.
type ACL struct {
	Revision uint8 // ACLRevision or ACLRevisionDS; 0 is written as ACLRevision
	Null     bool
	ACEs     []ACE
}

// Equal reports whether a and b are the same ACL; revision 0 means ACLRevision.
func (a *ACL) Equal(b *ACL) bool {
	if a.Null != b.Null || a.revision() != b.revision() || len(a.ACEs) != len(b.ACEs) {
		return false
	}
	for i := range a.ACEs {
		if !a.ACEs[i].Equal(&b.ACEs[i]) {
			return false
		}
	}
	return true
}

func (a *ACL) revision() uint8 {
	if a.Revision == 0 {
		return ACLRevision
	}
	return a.Revision
}

func (a *ACL) reset() {
	a.Revision, a.Null = 0, false
	a.ACEs = a.ACEs[:0]
}

// next returns a cleared entry at the end of a; its Data keeps its capacity.
func (a *ACL) next() *ACE {
	if len(a.ACEs) < cap(a.ACEs) {
		a.ACEs = a.ACEs[:len(a.ACEs)+1]
	} else {
		a.ACEs = append(a.ACEs, ACE{})
	}
	e := &a.ACEs[len(a.ACEs)-1]
	*e = ACE{Data: e.Data[:0]}
	return e
}

// SD is a security descriptor. Whether a DACL or a SACL is present is said
// by Control (DACLPresent, SACLPresent) and nowhere else. Owner and Group are
// present when they are not the zero SID.
type SD struct {
	Control   uint16
	RMControl uint8 // the Sbz1 byte; meaningful with RMControlValid
	Owner     SID
	Group     SID
	SACL      ACL
	DACL      ACL

	// The order the parts were found in, kept through a decode and encode.
	// Zero means what Samba and most clients write: owner, group, SACL, DACL.
	order [4]uint8
}

const (
	partOwner = 1 + iota
	partGroup
	partSACL
	partDACL
)

// HasDACL reports whether the descriptor says a DACL is present.
func (sd *SD) HasDACL() bool { return sd.Control&DACLPresent != 0 }

// HasSACL reports whether the descriptor says a SACL is present.
func (sd *SD) HasSACL() bool { return sd.Control&SACLPresent != 0 }

// Equal reports whether sd and other describe the same security, layout aside.
func (sd *SD) Equal(other *SD) bool {
	if sd.Control != other.Control || sd.RMControl != other.RMControl || sd.Owner != other.Owner || sd.Group != other.Group {
		return false
	}
	if sd.HasDACL() && !sd.DACL.Equal(&other.DACL) {
		return false
	}
	if sd.HasSACL() && !sd.SACL.Equal(&other.SACL) {
		return false
	}
	return true
}

// Reset empties sd and keeps the memory of its entries for the next Decode.
func (sd *SD) Reset() {
	sd.Control, sd.RMControl = 0, 0
	sd.Owner, sd.Group = SID{}, SID{}
	sd.SACL.reset()
	sd.DACL.reset()
	sd.order = [4]uint8{}
}

// Decode parses a self-relative security descriptor into sd, reusing the
// memory sd already holds. It checks every offset, size and count against
// the bytes it was given before it uses them. Gaps between the parts and
// unused room at the end of an ACL are accepted and dropped. Whether the
// entries make sense together is not checked.
func Decode(sd *SD, src []byte) (err error) {
	sd.Reset()
	defer func() {
		if err != nil {
			sd.Reset()
		}
	}()
	if len(src) < headerSize {
		return fmt.Errorf("%w: %d bytes, the header alone is %d", ErrInvalid, len(src), headerSize)
	}
	if len(src) > MaxSize {
		return fmt.Errorf("%w: %d bytes exceed the limit of %d", ErrInvalid, len(src), MaxSize)
	}
	if src[0] != 1 {
		return fmt.Errorf("%w: revision %d", ErrInvalid, src[0])
	}
	sd.RMControl = src[1]
	// This is the self-relative form whatever the control word says, and
	// Append writes it with the bit set. Setting it here keeps them in step.
	sd.Control = binary.LittleEndian.Uint16(src[2:]) | SelfRelative
	offsets := [5]uint32{
		partOwner: binary.LittleEndian.Uint32(src[4:]),
		partGroup: binary.LittleEndian.Uint32(src[8:]),
		partSACL:  binary.LittleEndian.Uint32(src[12:]),
		partDACL:  binary.LittleEndian.Uint32(src[16:]),
	}
	for part := partOwner; part <= partDACL; part++ {
		off := offsets[part]
		if off == 0 {
			continue
		}
		if off < headerSize || uint64(off) >= uint64(len(src)) {
			return fmt.Errorf("%w: offset %d is outside the descriptor", ErrInvalid, off)
		}
		rest := src[off:]
		switch part {
		case partOwner:
			if sd.Owner, _, err = decodeSID(rest); err != nil {
				return fmt.Errorf("owner: %w", err)
			}
		case partGroup:
			if sd.Group, _, err = decodeSID(rest); err != nil {
				return fmt.Errorf("group: %w", err)
			}
		case partSACL:
			if !sd.HasSACL() {
				return fmt.Errorf("%w: a SACL is stored but not marked present", ErrInvalid)
			}
			if err = decodeACL(&sd.SACL, rest); err != nil {
				return fmt.Errorf("SACL: %w", err)
			}
		case partDACL:
			if !sd.HasDACL() {
				return fmt.Errorf("%w: a DACL is stored but not marked present", ErrInvalid)
			}
			if err = decodeACL(&sd.DACL, rest); err != nil {
				return fmt.Errorf("DACL: %w", err)
			}
		}
	}
	sd.SACL.Null = sd.HasSACL() && offsets[partSACL] == 0
	sd.DACL.Null = sd.HasDACL() && offsets[partDACL] == 0

	n := 0
	for part := uint8(partOwner); part <= partDACL; part++ {
		if offsets[part] != 0 {
			sd.order[n] = part
			n++
		}
	}
	slices.SortStableFunc(sd.order[:n], func(x, y uint8) int {
		switch {
		case offsets[x] < offsets[y]:
			return -1
		case offsets[x] > offsets[y]:
			return 1
		}
		return 0
	})
	return nil
}

func decodeACL(a *ACL, b []byte) error {
	if len(b) < aclHeaderSize {
		return fmt.Errorf("%w: ACL header cut short", ErrInvalid)
	}
	revision := b[0]
	size := int(binary.LittleEndian.Uint16(b[2:]))
	count := int(binary.LittleEndian.Uint16(b[4:]))
	if revision < 2 || revision > 4 {
		return fmt.Errorf("%w: ACL revision %d", ErrInvalid, revision)
	}
	if size < aclHeaderSize || size > len(b) {
		return fmt.Errorf("%w: ACL size %d does not fit in the %d bytes left", ErrInvalid, size, len(b))
	}
	body := b[aclHeaderSize:size]
	// Checked before any entry is made room for.
	if count*minACESize > len(body) {
		return fmt.Errorf("%w: %d entries cannot fit in %d bytes", ErrInvalid, count, len(body))
	}
	a.Revision = revision
	for i := range count {
		if len(body) < aceHeaderSize {
			return fmt.Errorf("%w: entry %d is cut short", ErrInvalid, i)
		}
		aceSize := int(binary.LittleEndian.Uint16(body[2:]))
		if aceSize < minACESize || aceSize%4 != 0 || aceSize > len(body) {
			return fmt.Errorf("%w: entry %d has size %d", ErrInvalid, i, aceSize)
		}
		e := a.next()
		e.Type, e.Flags = body[0], body[1]
		e.Mask = binary.LittleEndian.Uint32(body[aceHeaderSize:])
		rest := body[aceHeaderSize+4 : aceSize]
		if HasSID(e.Type) {
			sid, n, err := decodeSID(rest)
			if err != nil {
				return fmt.Errorf("entry %d: %w", i, err)
			}
			e.SID = sid
			rest = rest[n:]
		}
		e.Data = append(e.Data, rest...)
		body = body[aceSize:]
	}
	return nil
}

// Append appends the self-relative form of sd to dst. The SelfRelative
// control bit is always set in the output, and each ACL is written without
// unused room. The parts are written in the order they had when sd was
// decoded, and otherwise as owner, group, SACL, DACL.
func Append(dst []byte, sd *SD) ([]byte, error) {
	if sd.Owner != (SID{}) && !sd.Owner.valid() {
		return dst, fmt.Errorf("%w: owner is not a SID", ErrInvalid)
	}
	if sd.Group != (SID{}) && !sd.Group.valid() {
		return dst, fmt.Errorf("%w: group is not a SID", ErrInvalid)
	}
	saclSize, err := aclSize(&sd.SACL, sd.HasSACL(), "SACL")
	if err != nil {
		return dst, err
	}
	daclSize, err := aclSize(&sd.DACL, sd.HasDACL(), "DACL")
	if err != nil {
		return dst, err
	}
	var sizes [5]int
	if !sd.Owner.IsZero() {
		sizes[partOwner] = sd.Owner.Size()
	}
	if !sd.Group.IsZero() {
		sizes[partGroup] = sd.Group.Size()
	}
	sizes[partSACL], sizes[partDACL] = saclSize, daclSize
	total := headerSize + sizes[partOwner] + sizes[partGroup] + saclSize + daclSize
	if total > MaxSize {
		return dst, fmt.Errorf("%w: %d bytes exceed the limit of %d", ErrInvalid, total, MaxSize)
	}

	// The remembered order first, then whatever it does not mention.
	var order [8]uint8
	n := copy(order[:], sd.order[:])
	n += copy(order[n:], []uint8{partOwner, partGroup, partSACL, partDACL})
	var offsets [5]uint32
	var written [5]bool
	next := uint32(headerSize)
	for _, part := range order[:n] {
		if part < partOwner || part > partDACL || written[part] {
			continue
		}
		written[part] = true
		if sizes[part] != 0 {
			offsets[part] = next
			next += uint32(sizes[part])
		}
	}

	start := len(dst)
	dst = slices.Grow(dst, total)
	dst = append(dst, 1, sd.RMControl)
	dst = binary.LittleEndian.AppendUint16(dst, sd.Control|SelfRelative)
	for part := partOwner; part <= partDACL; part++ {
		dst = binary.LittleEndian.AppendUint32(dst, offsets[part])
	}
	written = [5]bool{}
	for _, part := range order[:n] {
		if part < partOwner || part > partDACL || written[part] || sizes[part] == 0 {
			continue
		}
		written[part] = true
		switch part {
		case partOwner:
			dst = appendSID(dst, sd.Owner)
		case partGroup:
			dst = appendSID(dst, sd.Group)
		case partSACL:
			dst = appendACL(dst, &sd.SACL, saclSize)
		case partDACL:
			dst = appendACL(dst, &sd.DACL, daclSize)
		}
	}
	if len(dst)-start != total {
		panic("ntsd: size computed and size written differ")
	}
	return dst, nil
}

// aclSize validates a and returns its size, 0 for an absent or null ACL.
func aclSize(a *ACL, present bool, name string) (int, error) {
	if !present {
		if a.Null || len(a.ACEs) != 0 {
			return 0, fmt.Errorf("%w: the %s has content but is not marked present", ErrInvalid, name)
		}
		return 0, nil
	}
	if a.Null {
		if len(a.ACEs) != 0 {
			return 0, fmt.Errorf("%w: a null %s cannot have entries", ErrInvalid, name)
		}
		return 0, nil
	}
	if r := a.revision(); r < 2 || r > 4 {
		return 0, fmt.Errorf("%w: %s revision %d", ErrInvalid, name, r)
	}
	if len(a.ACEs) > 0xffff {
		return 0, fmt.Errorf("%w: %d entries in the %s", ErrInvalid, len(a.ACEs), name)
	}
	size := aclHeaderSize
	for i := range a.ACEs {
		e := &a.ACEs[i]
		if len(e.Data)%4 != 0 {
			return 0, fmt.Errorf("%w: %s entry %d: %d bytes of data, not a multiple of four", ErrInvalid, name, i, len(e.Data))
		}
		if HasSID(e.Type) {
			if !e.SID.valid() {
				return 0, fmt.Errorf("%w: %s entry %d has no valid SID", ErrInvalid, name, i)
			}
		} else if !e.SID.IsZero() {
			return 0, fmt.Errorf("%w: %s entry %d: type %#x keeps its SID inside Data", ErrInvalid, name, i, e.Type)
		}
		n := e.size()
		if n < minACESize || n > 0xffff {
			return 0, fmt.Errorf("%w: %s entry %d has size %d", ErrInvalid, name, i, n)
		}
		size += n
		if size > 0xffff {
			return 0, fmt.Errorf("%w: the %s exceeds 64 KiB", ErrInvalid, name)
		}
	}
	return size, nil
}

func appendACL(dst []byte, a *ACL, size int) []byte {
	dst = append(dst, a.revision(), 0)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(size))
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(a.ACEs)))
	dst = append(dst, 0, 0)
	for i := range a.ACEs {
		e := &a.ACEs[i]
		dst = append(dst, e.Type, e.Flags)
		dst = binary.LittleEndian.AppendUint16(dst, uint16(e.size()))
		dst = binary.LittleEndian.AppendUint32(dst, e.Mask)
		if HasSID(e.Type) {
			dst = appendSID(dst, e.SID)
		}
		dst = append(dst, e.Data...)
	}
	return dst
}
