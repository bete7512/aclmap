// Package objmeta records the permissions of a file in the metadata of an
// object (S3, Google Cloud Storage, Azure Blob) and reads them back, without a
// request to any store. [Encode] adds keys to the map the caller sends with
// its own PutObject: owner, group and mode under the names the tools of the
// store use (see [Dialect]), and the ACL exactly as it was read, with the name
// of its system. [Decode] reads the map that came back, and [Record.Source]
// returns a source for a translator made with From: aclmap.AnySystem.
//
// A record is not signed: whoever can write an object can write its metadata,
// and so choose the owner, the mode and the ACL of the file made from it.
// Whether to apply the owner at all is for the caller to decide.
package objmeta

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/posixacl"
)

// Errors, to be checked with errors.Is.
var (
	// ErrInvalid: the metadata, or a sidecar, is not what this package or
	// the dialect writes.
	ErrInvalid = errors.New("objmeta: invalid metadata")
	// ErrNoRecord: the object carries no mode, or no owner or group to go
	// with it, or stands for neither a file nor a directory.
	ErrNoRecord = errors.New("objmeta: no permissions recorded")
	// ErrStale: a key for owner, group or mode was changed after the record
	// was written, and the record says more than the keys. See Record.Stale.
	ErrStale = errors.New("objmeta: owner, group or mode changed after the record was written")
	// ErrNoRoom: the metadata is full, and not even a sidecar reference fits.
	ErrNoRoom = errors.New("objmeta: no room in the metadata of the object")
)

// maxACL is the largest ACL value: what an extended attribute holds on
// Linux, and more than a security descriptor can be.
const maxACL = 64 << 10

type modeForm uint8

const (
	modeOctalType modeForm = iota + 1
	modeOctal3
	modeDecimalType
)

// Dialect is the spelling of one kind of store: its key names, its form of the
// mode and its limit for metadata. The zero value is [S3].
type Dialect struct {
	name               string
	id                 uint8 // in a record: which spelling it was written in
	owner, group, mode string
	form               modeForm
	acl, ref           string
	limit, perKey      int
}

// The dialects. They are values, not variables to assign to.
var (
	// S3 is the spelling of Amazon's file services (S3 Files, FSx for
	// Lustre, File Gateway), the mode in octal with the file type
	// (0100644). S3 does not say how it counts its 2 KB of metadata, so
	// the limit is 2,000 bytes, the x-amz-meta- prefix of each key counted.
	S3 = Dialect{
		name: "s3", id: 1, owner: "file-owner", group: "file-group", mode: "file-permissions", form: modeOctalType,
		acl: "aclmap-acl", ref: "aclmap-ref", limit: 2000, perKey: len("x-amz-meta-"),
	}
	// GCS is the spelling of Google's gsutil -P and Storage Transfer Service:
	// the mode is three octal digits (644), special bits only in the record.
	GCS = Dialect{
		name: "gcs", id: 2, owner: "goog-reserved-posix-uid", group: "goog-reserved-posix-gid", mode: "goog-reserved-posix-mode", form: modeOctal3,
		acl: "aclmap-acl", ref: "aclmap-ref", limit: 8192, perKey: len("x-goog-meta-"),
	}
	// AzureBlob is the spelling of AzCopy's --preserve-posix-properties in
	// its standard style, the mode in decimal with the file type (33188).
	// Blob metadata names take no hyphen: hence aclmap_acl and aclmap_ref.
	AzureBlob = Dialect{
		name: "azure-blob", id: 3, owner: "posix_owner", group: "posix_group", mode: "permissions", form: modeDecimalType,
		acl: "aclmap_acl", ref: "aclmap_ref", limit: 8000, perKey: len("x-ms-meta-"),
	}
)

// String returns the name of the dialect.
func (d Dialect) String() string { return d.orS3().name }

func (d Dialect) orS3() Dialect {
	if d.owner == "" {
		return S3
	}
	return d
}

// Options change what Encode and Decode do. Nil and the zero value stand for
// the S3 dialect with its limit, sidecars under ".aclmap/" and no special bits.
type Options struct {
	Dialect Dialect
	// Limit is the number of bytes of metadata the store accepts for one
	// object, keys and values together. 0 means the limit of the dialect.
	Limit int
	// SidecarPrefix goes in front of a sidecar's name. "" means ".aclmap/".
	SidecarPrefix string
	// SpecialBits keeps the set-user-id bit, and the set-group-id and
	// sticky bits of what is not a directory. Decode returns them only
	// from a record that Encode wrote with it, never from the keys alone,
	// which anybody may have written. Those of a directory are always kept.
	SpecialBits bool
	// Baseline is the owner, the group and the mode to write to the three
	// keys in place of what Encode works out. Its mode is written less the
	// bits that need SpecialBits, and less the set-group-id bit of a file
	// that runs with its group where it shows no x for the group. The
	// record keeps what the source had either way. See BaselineFor.
	Baseline *Baseline
}

// Baseline is an owner, a group and a mode.
type Baseline struct {
	UID, GID uint32
	Mode     uint32
}

// BaselineFor makes a Baseline from the result of translating an ACL for a
// POSIX destination: the way to get the three keys for a security descriptor.
// The mode is what the access ACL of the result comes to when it names nobody,
// and the bits of the owner alone otherwise. It reports false for a result
// that names no owner or no group, or that is not for POSIX ACLs.
func BaselineFor(res *aclmap.Result) (Baseline, bool) {
	if res == nil || res.System.Model != aclmap.POSIXACL || !res.HasOwner || !res.HasGroup {
		return Baseline{}, false
	}
	mode := res.Mode & 0o7700
	if bits, plain := modeOf(res); plain {
		// Otherwise the group bits are those of a mask, and the bits of
		// other may be more than somebody with an entry gets.
		mode = res.Mode&0o7000 | bits
	}
	if !res.IsDir && res.Mode&0o2010 == 0o2010 && mode&0o010 == 0 {
		// As in Encode: no set-group-id bit without the x of the group.
		mode &^= 0o2000
	}
	return Baseline{UID: res.UID, GID: res.GID, Mode: mode}, true
}

// modeOf returns the permission bits that say all the access ACL of a POSIX
// result says, and reports whether there are such bits: the ACL names nobody.
// The group bits are what the owning group gets, not a mask as in Result.Mode.
func modeOf(res *aclmap.Result) (uint32, bool) {
	if res.Trivial {
		return res.Mode & 0o777, true
	}
	var access posixacl.ACL
	if err := posixacl.Decode(&access, res.ACL); err != nil || len(access.Entries) == 0 {
		return 0, false
	}
	var owner, group, other posixacl.Perm
	mask := posixacl.All
	for _, e := range access.Entries {
		switch e.Tag {
		case posixacl.UserObj:
			owner = e.Perm
		case posixacl.GroupObj:
			group = e.Perm
		case posixacl.Other:
			other = e.Perm
		case posixacl.Mask:
			mask = e.Perm
		default:
			return 0, false
		}
	}
	return uint32(owner&posixacl.All)<<6 | uint32(group&mask&posixacl.All)<<3 | uint32(other&posixacl.All), true
}

const defaultPrefix = ".aclmap/"

func settings(o *Options) (d Dialect, limit int, prefix string, special bool, base *Baseline) {
	if o == nil {
		return S3, S3.limit, defaultPrefix, false, nil
	}
	d = o.Dialect.orS3()
	limit, prefix = d.limit, defaultPrefix
	if o.Limit > 0 {
		limit = o.Limit
	}
	if o.SidecarPrefix != "" {
		prefix = o.SidecarPrefix
	}
	return d, limit, prefix, o.SpecialBits, o.Baseline
}

// Sidecar is an ACL that did not fit into the metadata of its object, for the
// caller to store as an object of its own: Body under Key. Key is made from
// the digest of Body, so objects with the same ACL share one sidecar.
type Sidecar struct {
	Key  string
	Body []byte
}

// A record is a stamp, which belongs to one object, and a body, the ACL, which
// many objects share.
//
//	stamp:  version (1), bits (1: directory, security descriptor, keys
//	        written, their values follow; two bits for the dialect),
//	        mode, uid, gid of the source (4 each, little-endian),
//	        and where the bits say so the mode, uid and gid that were
//	        written to the keys of the dialect (4 each)
//	body:   version (1), model (1), bits (1), zero (1),
//	        length of the ACL, length of the default ACL (4 each), both ACLs
//
// The ACL key holds stamp and body, the reference key the stamp and the
// SHA-256 of the body, both in base64. The sidecar is the body.
const (
	recordVersion = 1
	stampSize     = 14 // without the values of the keys
	shownSize     = 12
	bodyHeader    = 12

	stampDir        = 0x01
	stampDescriptor = 0x02 // the ACL is a security descriptor
	stampKeys       = 0x04 // owner, group and mode were written to the keys of the dialect
	stampShown      = 0x08 // with other values than those of the source, which follow
	stampDialect    = 0x30 // the id of the dialect

	bodyFlagged     = 0x01
	bodyPOSIXBacked = 0x02
)

var b64 = base64.RawURLEncoding

// File types, as in the mode stat returns.
const (
	typeMask = 0o170000
	typeFile = 0o100000
	typeDir  = 0o040000
)

type triple struct{ mode, uid, gid uint32 }

type stamp struct {
	dir, descriptor bool
	dialect         uint8
	// own is what the source had. A security descriptor has none.
	own triple
	// keys says that the three keys were written, shown says with what.
	keys  bool
	shown triple
}

// size is the length of the stamp. The values of the keys are written out
// where they are not those of the source, which a security descriptor lacks.
func (s stamp) size() int {
	if s.keys && (s.descriptor || s.shown != s.own) {
		return stampSize + shownSize
	}
	return stampSize
}

func (t triple) append(b []byte) []byte {
	b = binary.LittleEndian.AppendUint32(b, t.mode)
	b = binary.LittleEndian.AppendUint32(b, t.uid)
	return binary.LittleEndian.AppendUint32(b, t.gid)
}

func (s stamp) append(b []byte) []byte {
	bits := s.dialect << 4 & stampDialect
	if s.dir {
		bits |= stampDir
	}
	if s.descriptor {
		bits |= stampDescriptor
	}
	if s.keys {
		bits |= stampKeys
	}
	if s.size() > stampSize {
		bits |= stampShown
	}
	b = s.own.append(append(b, recordVersion, bits))
	if bits&stampShown != 0 {
		b = s.shown.append(b)
	}
	return b
}

func parseTriple(b []byte) triple {
	return triple{binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint32(b[8:])}
}

func parseStamp(b []byte) (stamp, []byte, error) {
	if len(b) < stampSize {
		return stamp{}, nil, fmt.Errorf("%w: the record is cut short", ErrInvalid)
	}
	if b[0] != recordVersion {
		return stamp{}, nil, fmt.Errorf("%w: record version %d is not known", ErrInvalid, b[0])
	}
	bits := b[1]
	if bits&^(stampDir|stampDescriptor|stampKeys|stampShown|stampDialect) != 0 {
		return stamp{}, nil, fmt.Errorf("%w: unknown bits %#x in the record", ErrInvalid, bits)
	}
	s := stamp{
		dir:        bits&stampDir != 0,
		descriptor: bits&stampDescriptor != 0,
		keys:       bits&stampKeys != 0,
		dialect:    bits & stampDialect >> 4,
		own:        parseTriple(b[2:]),
	}
	rest := b[stampSize:]
	s.shown = s.own
	switch {
	case bits&stampShown != 0 && !s.keys:
		return stamp{}, nil, fmt.Errorf("%w: the record holds values for keys it says were not written", ErrInvalid)
	case bits&stampShown != 0:
		if len(rest) < shownSize {
			return stamp{}, nil, fmt.Errorf("%w: the record is cut short", ErrInvalid)
		}
		s.shown, rest = parseTriple(rest), rest[shownSize:]
		if s.shown == s.own && !s.descriptor {
			return stamp{}, nil, fmt.Errorf("%w: the record repeats the values of the source as those of the keys", ErrInvalid)
		}
	case s.descriptor && s.keys:
		return stamp{}, nil, fmt.Errorf("%w: a security descriptor has no owner, group and mode to write to the keys", ErrInvalid)
	}
	if s.dialect == 0 {
		return stamp{}, nil, fmt.Errorf("%w: the record does not say in which spelling it was written", ErrInvalid)
	}
	if s.own.mode&^0o7777 != 0 || s.shown.mode&^0o7777 != 0 {
		return stamp{}, nil, fmt.Errorf("%w: the recorded mode has bits that are no permission", ErrInvalid)
	}
	if s.descriptor && s.own != (triple{}) {
		return stamp{}, nil, fmt.Errorf("%w: an owner, a group or a mode beside a security descriptor, which names its own", ErrInvalid)
	}
	// 0xffffffff means "leave as it is" to chown. Encode does not write it.
	if (!s.descriptor && (s.own.uid == 0xffffffff || s.own.gid == 0xffffffff)) || (s.keys && (s.shown.uid == 0xffffffff || s.shown.gid == 0xffffffff)) {
		return stamp{}, nil, fmt.Errorf("%w: the recorded owner or group is the value that stands for no id", ErrInvalid)
	}
	return s, rest, nil
}

func appendBody(b []byte, src *aclmap.Source) []byte {
	bits := byte(0)
	if src.System.ACLFlags {
		bits |= bodyFlagged
	}
	if src.System.POSIXBacked {
		bits |= bodyPOSIXBacked
	}
	b = append(b, recordVersion, byte(src.System.Model), bits, 0)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(src.ACL)))
	b = binary.LittleEndian.AppendUint32(b, uint32(len(src.DefaultACL)))
	b = append(b, src.ACL...)
	return append(b, src.DefaultACL...)
}

// parseBody checks a body against the stamp it belongs to and fills the ACL
// fields of src from it. The slices of src point into b.
func parseBody(b []byte, st stamp, src *aclmap.Source) error {
	dir := st.dir
	if len(b) > bodyHeader+2*maxACL {
		return fmt.Errorf("%w: %d bytes is more than an ACL record can be", ErrInvalid, len(b))
	}
	if len(b) < bodyHeader {
		return fmt.Errorf("%w: the ACL record is cut short", ErrInvalid)
	}
	if b[0] != recordVersion {
		return fmt.Errorf("%w: ACL record version %d is not known", ErrInvalid, b[0])
	}
	model, bits := aclmap.Model(b[1]), b[2]
	if b[3] != 0 || bits&^(bodyFlagged|bodyPOSIXBacked) != 0 {
		return fmt.Errorf("%w: unknown bits in the ACL record", ErrInvalid)
	}
	rawLen := binary.LittleEndian.Uint32(b[4:])
	defLen := binary.LittleEndian.Uint32(b[8:])
	if rawLen > maxACL || defLen > maxACL || uint64(len(b)-bodyHeader) != uint64(rawLen)+uint64(defLen) {
		return fmt.Errorf("%w: the lengths in the ACL record do not fit its size", ErrInvalid)
	}
	switch model {
	case aclmap.POSIXACL:
		if bits != 0 {
			return fmt.Errorf("%w: a POSIX ACL has no variant", ErrInvalid)
		}
		if defLen != 0 && !dir {
			return fmt.Errorf("%w: a default ACL on something that is not a directory", ErrInvalid)
		}
	case aclmap.NFS4ACL:
		if defLen != 0 {
			return fmt.Errorf("%w: only a POSIX ACL has a default ACL", ErrInvalid)
		}
	case aclmap.SecurityDescriptor:
		if bits != 0 || defLen != 0 || rawLen == 0 {
			return fmt.Errorf("%w: a security descriptor is one value with no variant", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: unknown model %d in the ACL record", ErrInvalid, b[1])
	}
	if rawLen == 0 && defLen == 0 {
		return fmt.Errorf("%w: an ACL record with no ACL", ErrInvalid)
	}
	if st.descriptor != (model == aclmap.SecurityDescriptor) {
		return fmt.Errorf("%w: the ACL record is not of the kind its object names", ErrInvalid)
	}
	// The system as far as a record keeps it: the kind of ACL and its form.
	src.System = aclmap.System{Model: model, ACLFlags: bits&bodyFlagged != 0, POSIXBacked: bits&bodyPOSIXBacked != 0}
	src.ACL, src.DefaultACL = nil, nil
	if rawLen > 0 {
		src.ACL = b[bodyHeader : bodyHeader+rawLen : bodyHeader+rawLen]
	}
	if defLen > 0 {
		src.DefaultACL = b[bodyHeader+rawLen:]
	}
	return nil
}

// checkSource refuses a source whose form Translate would refuse. The entries
// of an ACL are not read: they are checked when the record is translated.
func checkSource(src *aclmap.Source) error {
	if len(src.ACL) > maxACL || len(src.DefaultACL) > maxACL {
		return fmt.Errorf("%w: an ACL of more than %d bytes", aclmap.ErrInvalid, maxACL)
	}
	if src.Mode&^(typeMask|0o7777) != 0 {
		return fmt.Errorf("%w: the mode %#o has bits that no file mode has", aclmap.ErrInvalid, src.Mode)
	}
	if kind := src.Mode & typeMask; kind != 0 && (kind == typeDir) != src.IsDir {
		return fmt.Errorf("%w: the mode %#o and Source.IsDir (%v) do not agree on whether the object is a directory", aclmap.ErrInvalid, src.Mode, src.IsDir)
	}
	if kind := src.Mode & typeMask; kind != 0 && kind != typeFile && kind != typeDir {
		// A record says "a file" or "a directory" and nothing else. The
		// mode of a symbolic link would become the mode 0777 of a file.
		return fmt.Errorf("%w: the mode %#o is that of something which is neither a file nor a directory (type %#o), and a record stands for one of the two", aclmap.ErrInvalid, src.Mode, kind)
	}
	sys := src.System
	switch {
	case sys == aclmap.System{}:
		// A record has to say what kind of ACL it holds, to be read back.
		return fmt.Errorf("%w: the source does not say which system it is from", aclmap.ErrInvalid)
	case sys == aclmap.AnySystem:
		return fmt.Errorf("%w: AnySystem names no system", aclmap.ErrUnsupported)
	}
	switch sys.Model {
	case aclmap.POSIXACL:
		if sys.ACLFlags || sys.POSIXBacked {
			return fmt.Errorf("%w: a system with POSIX ACLs has no options", aclmap.ErrUnsupported)
		}
		if len(src.DefaultACL) != 0 && !src.IsDir {
			return fmt.Errorf("%w: only a directory has a default ACL", aclmap.ErrInvalid)
		}
	case aclmap.NFS4ACL:
		if len(src.DefaultACL) != 0 {
			return fmt.Errorf("%w: only a POSIX source has a default ACL", aclmap.ErrInvalid)
		}
	case aclmap.SecurityDescriptor:
		if sys.ACLFlags || sys.POSIXBacked {
			return fmt.Errorf("%w: ACLFlags and POSIXBacked are for a system with NFSv4 ACLs", aclmap.ErrUnsupported)
		}
		if len(src.DefaultACL) != 0 {
			return fmt.Errorf("%w: only a POSIX source has a default ACL", aclmap.ErrInvalid)
		}
		if len(src.ACL) == 0 {
			return fmt.Errorf("%w: no security descriptor", aclmap.ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: unknown source model %d", aclmap.ErrUnsupported, uint8(sys.Model))
	}
	return nil
}

func (d *Dialect) formatMode(mode uint32, dir bool) string {
	typ := uint32(typeFile)
	if dir {
		typ = typeDir
	}
	switch d.form {
	case modeOctal3:
		s := strconv.FormatUint(uint64(mode&0o777), 8)
		return "000"[len(s):] + s
	case modeDecimalType:
		return strconv.FormatUint(uint64(typ|mode), 10)
	}
	s := strconv.FormatUint(uint64(typ|mode), 8)
	return "0000000"[len(s):] + s
}

// parseMode reads a mode in the forms the tools of the dialect write: the
// permission and special bits, and the file type bits if the value has them.
func (d *Dialect) parseMode(v string) (mode, typ uint32, err error) {
	base := 8
	if d.form == modeDecimalType && !(len(v) > 1 && v[0] == '0') {
		// AzCopy writes decimal in its standard style and octal with a
		// leading zero in its other one, and tells them apart like this.
		base = 10
	}
	if v == "" || len(v) > 8 || strings.TrimLeft(v, "0123456789") != "" {
		return 0, 0, fmt.Errorf("%w: %q is not a mode", ErrInvalid, v)
	}
	n, perr := strconv.ParseUint(v, base, 32)
	if perr != nil || n > typeMask|0o7777 {
		return 0, 0, fmt.Errorf("%w: %q is not a mode", ErrInvalid, v)
	}
	if base == 10 && uint32(n)&typeMask == 0 {
		// AzCopy's decimal has a file type. A number without one may be octal
		// digits typed by hand, and 700 as decimal gives the group everything.
		return 0, 0, fmt.Errorf("%w: %q is a decimal mode without a file type. The st_mode this spelling holds has one (33188 for a file with 0644), and octal digits take a zero in front (0644)", ErrInvalid, v)
	}
	return uint32(n) & 0o7777, uint32(n) & typeMask, nil
}

func parseID(v string) (uint32, error) {
	if v == "" || len(v) > 10 || strings.TrimLeft(v, "0123456789") != "" {
		return 0, fmt.Errorf("%w: %q is not a uid or gid", ErrInvalid, v)
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil || n == 0xffffffff {
		// The largest value means "leave as it is" to chown.
		return 0, fmt.Errorf("%w: %q is not a uid or gid", ErrInvalid, v)
	}
	return uint32(n), nil
}

// own reports which of the dialect's keys k is, ignoring case: stores and
// their clients return the names in lower case, capitalised, or as sent.
func (d *Dialect) own(k string) int {
	for i, name := range [...]string{d.owner, d.group, d.mode, d.acl, d.ref} {
		if strings.EqualFold(k, name) {
			return i
		}
	}
	return -1
}

const (
	keyOwner = iota
	keyGroup
	keyMode
	keyACL
	keyRef
	numKeys
)

// Encode records the permissions of src in md, the user metadata of an object:
// owner, group and mode under the names of the dialect, and the ACL of src, if
// any, as it was read. Keys of an earlier record are replaced, other keys are
// left alone, and on an error md is unchanged. An ACL that does not fit within
// the limit is returned as a sidecar, and md gets a reference to it.
//
// For a source with an ACL the mode key shows only what is safe when a tool
// applies it alone (see alone). A security descriptor has no owner, group or
// mode: its keys are written only with Options.Baseline. A source that names
// no system, or is neither a file nor a directory, is refused.
func Encode(md map[string]string, src *aclmap.Source, o *Options) (*Sidecar, error) {
	if md == nil {
		return nil, errors.New("objmeta: no metadata map to write to")
	}
	if src == nil {
		return nil, fmt.Errorf("%w: no source", aclmap.ErrInvalid)
	}
	if err := checkSource(src); err != nil {
		return nil, err
	}
	d, limit, prefix, special, base := settings(o)

	var values [numKeys]string
	var has [numKeys]bool
	st := stamp{dir: src.IsDir, descriptor: src.System.Model == aclmap.SecurityDescriptor, dialect: d.id}
	if !st.descriptor {
		if src.UID == 0xffffffff || src.GID == 0xffffffff {
			return nil, fmt.Errorf("%w: the owner or the group is the value that stands for no id", aclmap.ErrInvalid)
		}
		st.own = triple{kept(src.Mode, src.IsDir, special), src.UID, src.GID}
		st.keys, st.shown = true, st.own
		st.shown.mode = alone(src, st.own.mode)
	}
	if base != nil {
		if base.UID == 0xffffffff || base.GID == 0xffffffff {
			return nil, fmt.Errorf("%w: the owner or the group of the baseline is the value that stands for no id", aclmap.ErrInvalid)
		}
		if base.Mode&^0o7777 != 0 {
			return nil, fmt.Errorf("%w: the mode %#o of the baseline has bits that are no permission", aclmap.ErrInvalid, base.Mode)
		}
		st.keys, st.shown = true, triple{kept(base.Mode, src.IsDir, special), base.UID, base.GID}
	}
	if st.keys && !st.descriptor && !src.IsDir && st.own.mode&0o2010 == 0o2010 && st.shown.mode&0o010 == 0 {
		// Without the x of the group the set-group-id bit of a file means
		// something else (mandatory locks): keys that lost the x drop it.
		st.shown.mode &^= 0o2000
	}
	if st.keys && d.form == modeOctal3 && src.IsDir && st.shown.mode&0o1000 != 0 {
		// Three digits have no place for the sticky bit, and a tool that
		// applies them alone makes a directory in which whoever may write
		// removes what others own. So the keys show no w for group and others.
		st.shown.mode &^= 0o022
	}
	if st.keys {
		values[keyOwner], values[keyGroup] = strconv.FormatUint(uint64(st.shown.uid), 10), strconv.FormatUint(uint64(st.shown.gid), 10)
		values[keyMode] = d.formatMode(st.shown.mode, src.IsDir)
		has[keyOwner], has[keyGroup], has[keyMode] = true, true, true
	}

	used := 0
	for k, v := range md {
		if d.own(k) < 0 {
			used += d.perKey + len(k) + len(v)
		}
	}
	names := [numKeys]string{d.owner, d.group, d.mode, d.acl, d.ref}
	for i := keyOwner; i <= keyMode; i++ {
		if has[i] {
			used += d.perKey + len(names[i]) + len(values[i])
		}
	}

	var side *Sidecar
	if len(src.ACL) > 0 || len(src.DefaultACL) > 0 {
		size := st.size()
		record := st.append(make([]byte, 0, size+bodyHeader+len(src.ACL)+len(src.DefaultACL)))
		record = appendBody(record, src)
		body := record[size:]
		if used+d.perKey+len(d.acl)+b64.EncodedLen(len(record)) <= limit {
			values[keyACL], has[keyACL] = b64.EncodeToString(record), true
		} else {
			sum := sha256.Sum256(body)
			if used+d.perKey+len(d.ref)+b64.EncodedLen(size+len(sum)) > limit {
				return nil, fmt.Errorf("%w: %d bytes are allowed and the other keys take %d", ErrNoRoom, limit, used)
			}
			ref := append(record[:size:size], sum[:]...)
			values[keyRef], has[keyRef] = b64.EncodeToString(ref), true
			side = &Sidecar{Key: prefix + hex.EncodeToString(sum[:]), Body: body}
		}
	} else {
		// No ACL: a stamp is needed only where the keys show other values
		// than the source had, where three digits cannot say "directory" or
		// the special bits, and for the special bits of a file (see Decode).
		if st.shown != st.own || (d.form == modeOctal3 && (st.dir || st.own.mode&0o7000 != 0)) || kept(st.own.mode, st.dir, false) != st.own.mode {
			values[keyACL], has[keyACL] = b64.EncodeToString(st.append(nil)), true
			used += d.perKey + len(d.acl) + len(values[keyACL])
		}
		if used > limit {
			return nil, fmt.Errorf("%w: %d bytes are allowed and the keys take %d", ErrNoRoom, limit, used)
		}
	}

	for k := range md {
		if d.own(k) >= 0 {
			delete(md, k)
		}
	}
	for i, name := range names {
		if has[i] {
			md[name] = values[i]
		}
	}
	return side, nil
}

// Record is what Decode found in the metadata of one object.
type Record struct {
	// UID, GID and Mode are what the object shows, as far as HasOwner,
	// HasGroup and HasMode say: the keys of the dialect, which other tools
	// write too, or failing those what the record says they held. With an
	// ACL they are not what the file had (see Encode): Source returns that.
	UID, GID                    uint32
	Mode                        uint32
	HasOwner, HasGroup, HasMode bool
	// Type holds the file type bits stored with the mode (0o100000 file,
	// 0o040000 directory, 0o120000 symbolic link), or 0 if it had none.
	Type uint32
	// IsDir says that the object stands for a directory.
	IsDir bool

	// HasACL says that an ACL was recorded with the object.
	HasACL bool
	// SidecarKey names the object that holds an ACL that did not fit.
	SidecarKey string

	// Stale says that a key for owner, group or mode was changed after the
	// record was written, and the record says more than the keys: an ACL,
	// or other values for the source than the keys showed. Nothing tells
	// which is meant, so Source refuses. To go by the record as written,
	// clear Stale and call Source; to go by the keys alone, call ModeOnly.
	// A record that only adds what the keys have no place for is not
	// stale: the changed key counts, and a file's special bits are dropped.
	Stale bool

	st      stamp
	stamped bool     // a record of this package is there
	changed bool     // and a key no longer says what it said when it was written
	inline  []byte   // the body, when it came with the object
	digest  [32]byte // of the body, when it is in a sidecar
	special bool     // Options.SpecialBits: which mode bits to hand out
	// keyMode is the mode key as read, keyBits the bits of it that count.
	keyMode, keyBits uint32
}

// Decode reads the permissions recorded in md, the user metadata of an object.
// Names are matched without regard to case. An object that carries nothing is
// no error: its Record has no field set, and Source returns ErrNoRecord. Every
// value is checked for form, and a record must be read in the dialect it was
// written in. The ACL itself is checked only when it is translated.
func Decode(md map[string]string, o *Options) (Record, error) {
	d, _, prefix, special, _ := settings(o)
	rec := Record{special: special}

	var values [numKeys]string
	var has [numKeys]bool
	for k, v := range md {
		i := d.own(k)
		if i < 0 {
			continue
		}
		if has[i] {
			return Record{}, fmt.Errorf("%w: the key %s is there twice, in different spellings", ErrInvalid, strings.ToLower(k))
		}
		values[i], has[i] = v, true
	}

	var err error
	if has[keyOwner] {
		if rec.UID, err = parseID(values[keyOwner]); err != nil {
			return Record{}, fmt.Errorf("%s: %w", d.owner, err)
		}
		rec.HasOwner = true
	}
	if has[keyGroup] {
		if rec.GID, err = parseID(values[keyGroup]); err != nil {
			return Record{}, fmt.Errorf("%s: %w", d.group, err)
		}
		rec.HasGroup = true
	}
	keyType := uint32(0)
	if has[keyMode] {
		if rec.keyMode, keyType, err = d.parseMode(values[keyMode]); err != nil {
			return Record{}, fmt.Errorf("%s: %w", d.mode, err)
		}
		rec.Type, rec.HasMode = keyType, true
		rec.IsDir = keyType == typeDir
		rec.keyBits = 0o7777
		if d.form == modeOctal3 && len(values[keyMode]) <= 3 {
			// Three digits have no place for the special bits and say
			// nothing of them. A fourth digit says something, a zero too.
			rec.keyBits = 0o777
		}
		// The keys alone never hand out the special bits of a file,
		// whoever asks: they may be anybody's.
		rec.Mode = kept(rec.keyMode, rec.IsDir, false)
	}

	if has[keyACL] && has[keyRef] {
		return Record{}, fmt.Errorf("%w: both %s and %s are there", ErrInvalid, d.acl, d.ref)
	}
	if !has[keyACL] && !has[keyRef] {
		return rec, nil
	}
	name, value := d.acl, values[keyACL]
	if has[keyRef] {
		name, value = d.ref, values[keyRef]
	}
	if len(value) > b64.EncodedLen(stampSize+shownSize+bodyHeader+2*maxACL) {
		return Record{}, fmt.Errorf("%s: %w: %d bytes is more than a record can be", name, ErrInvalid, len(value))
	}
	raw, err := b64.DecodeString(value)
	if err != nil {
		return Record{}, fmt.Errorf("%s: %w: not base64", name, ErrInvalid)
	}
	var rest []byte
	if rec.st, rest, err = parseStamp(raw); err != nil {
		return Record{}, fmt.Errorf("%s: %w", name, err)
	}
	if rec.st.dialect != d.id {
		return Record{}, fmt.Errorf("%s: %w: the record was written in another spelling than %v, whose keys it goes with", name, ErrInvalid, d)
	}
	rec.stamped = true
	switch {
	case has[keyRef]:
		if len(rest) != len(rec.digest) {
			return Record{}, fmt.Errorf("%s: %w: not a reference to a sidecar", name, ErrInvalid)
		}
		copy(rec.digest[:], rest)
		rec.SidecarKey = prefix + hex.EncodeToString(rec.digest[:])
		rec.HasACL = true
	case len(rest) == 0:
		// A stamp alone: no ACL, only what the keys do not say.
		if rec.st.descriptor {
			return Record{}, fmt.Errorf("%s: %w: a security descriptor is announced and none is there", name, ErrInvalid)
		}
	default:
		var probe aclmap.Source
		rec.inline = rest
		if err = parseBody(rec.inline, rec.st, &probe); err != nil {
			return Record{}, fmt.Errorf("%s: %w", name, err)
		}
		rec.HasACL = true
	}

	// The keys are what the object shows now, the stamp what they showed
	// when the record was written. A changed key contradicts a record that
	// says more than the keys, and is otherwise simply the newer word.
	rec.changed = rec.differs(keyType)
	rec.Stale = rec.changed && rec.more()
	if keyType == 0 {
		// No file type in the mode key: only the record says what this is.
		rec.IsDir = rec.st.dir
	}
	switch {
	case !rec.HasOwner && !rec.HasGroup && !rec.HasMode:
		// Something dropped the keys and kept the record.
		if rec.st.keys {
			rec.UID, rec.GID, rec.Mode = rec.st.shown.uid, rec.st.shown.gid, kept(rec.st.shown.mode, rec.st.dir, special)
			rec.HasOwner, rec.HasGroup, rec.HasMode = true, true, true
		}
	case !rec.HasMode:
	case !rec.changed:
		// The key is as it was written, so the stamp may add what the
		// key has no place for, and what only a record can vouch for.
		rec.Mode = kept(rec.st.shown.mode, rec.st.dir, special)
	case rec.st.keys:
		// A key was changed. The mode key counts for what it can say; what
		// it has no place for stays as recorded, but no special bit of a
		// file, which a record vouches for only in step with its keys.
		rec.Mode = kept(rec.keyMode&rec.keyBits|rec.st.shown.mode&^rec.keyBits, rec.IsDir, false)
	default:
		// The record was written without the three keys, and they are there
		// now. The mode key counts as it is, for the kind of object the
		// record names: without a file type it was cut above as a file's.
		rec.Mode = kept(rec.keyMode, rec.IsDir, false)
	}
	return rec, nil
}

// more reports whether the record says more than the three keys (see Stale).
func (r *Record) more() bool {
	return r.HasACL || r.st.shown != r.st.own
}

// differs reports whether a key of the dialect contradicts the stamp. The mode
// counts with every bit its key can hold and with its file type. For a record
// written without the three keys, a key that is there now was added since.
func (r *Record) differs(keyType uint32) bool {
	if !r.st.keys {
		return r.HasOwner || r.HasGroup || r.HasMode
	}
	want := uint32(typeFile)
	if r.st.dir {
		want = typeDir
	}
	switch {
	case r.HasOwner && r.UID != r.st.shown.uid, r.HasGroup && r.GID != r.st.shown.gid:
		return true
	case r.HasMode && (r.keyMode^r.st.shown.mode)&r.keyBits != 0:
		return true
	case r.HasMode && keyType != 0 && keyType != want:
		return true
	}
	return false
}

// kept returns the bits of a mode that are written and handed out: the
// permission bits, the sticky and the set-group-id bit of a directory, and
// with special set the other special bits too.
func kept(mode uint32, isDir, special bool) uint32 {
	keep := uint32(0o777)
	if special {
		keep = 0o7777
	}
	if isDir {
		keep |= 0o3000
	}
	return mode & keep
}

// alone returns the mode to show for a source to tools that apply a mode and
// know no ACL: mode itself where the source has no ACL, and otherwise mode
// with only the permission bits that the ACL gives for certain, none where it
// cannot be read. For a POSIX ACL those are the bits of the owner entry: the
// group bits of the mode are the mask, and the ACL can hold a user or a group
// below what everyone else gets. For an NFSv4 ACL see given: the mode is not
// believed there, as its group bits can be a mask (a Linux NFS server) and it
// can show a right given does not count, such as writing without appending.
func alone(src *aclmap.Source, mode uint32) uint32 {
	if len(src.ACL) == 0 {
		return mode
	}
	var bits uint32
	switch src.System.Model {
	case aclmap.POSIXACL:
		var a posixacl.ACL
		if posixacl.Decode(&a, src.ACL) != nil {
			break
		}
		for _, e := range a.Entries {
			if e.Tag == posixacl.UserObj {
				bits = uint32(e.Perm&posixacl.All) << 6
			}
		}
	case aclmap.NFS4ACL:
		var a nfs4acl.ACL
		var err error
		if src.System.ACLFlags {
			err = nfs4acl.DecodeFlagged(&a, src.ACL)
		} else {
			err = nfs4acl.Decode(&a, src.ACL)
		}
		if err == nil {
			// A server that keeps POSIX ACLs shows w with DELETE_CHILD
			// in a sticky directory too, and reads it so.
			bits = given(&a, src.IsDir, src.IsDir && mode&0o1000 != 0 && !src.System.POSIXBacked)
		}
	}
	return mode&0o7000 | mode&bits
}

// given returns the permission bits that the entries of an NFSv4 ACL give for
// certain. Inherit-only, audit and alarm entries are not read. The owner gets
// what OWNER@ or EVERYONE@ is allowed and no entry in front denies to anybody:
// a deny for a group or a name may be one for the owner, and an allow for one
// may not be. The owning group and everyone else get bits only where every
// entry is an allow for OWNER@, GROUP@ or EVERYONE@: any other entry may hold
// somebody below what everyone has.
func given(a *nfs4acl.ACL, isDir, sticky bool) uint32 {
	var owner, group, other, denied uint32
	roles := true
	for i := range a.ACEs {
		e := &a.ACEs[i]
		if e.Flags&nfs4acl.InheritOnly != 0 || e.Type == nfs4acl.Audit || e.Type == nfs4acl.Alarm {
			continue
		}
		if e.Type != nfs4acl.Allow {
			// A deny, and any type this package does not know: read as
			// taking its rights from everybody.
			roles = false
			denied |= e.Mask
			continue
		}
		switch e.Who {
		case nfs4acl.Owner:
			owner |= e.Mask &^ denied
		case nfs4acl.Group:
			group |= e.Mask
		case nfs4acl.Everyone:
			owner |= e.Mask &^ denied
			group |= e.Mask
			other |= e.Mask
		default:
			roles = false
		}
	}
	bits := permBits(owner, isDir, false) << 6
	if roles {
		bits |= permBits(group, isDir, sticky)<<3 | permBits(other, isDir, sticky)
	}
	return bits
}

// permBits returns the r, w and x of a set of rights: r is READ_DATA, x is
// EXECUTE, and w is WRITE_DATA with APPEND_DATA and, in a directory,
// DELETE_CHILD. With others set w needs no DELETE_CHILD: in a sticky directory
// the w of a mode lets those who do not own it remove only what is theirs.
func permBits(rights uint32, isDir, others bool) uint32 {
	write := uint32(nfs4acl.WriteData | nfs4acl.AppendData)
	if isDir && !others {
		write |= nfs4acl.DeleteChild
	}
	var bits uint32
	if rights&nfs4acl.ReadData != 0 {
		bits |= 4
	}
	if rights&write == write {
		bits |= 2
	}
	if rights&nfs4acl.Execute != 0 {
		bits |= 1
	}
	return bits
}

// Source returns the recorded permissions as a source for
// aclmap.Translator.Translate: the ACL as it was read, with the owner, the
// group and the mode it had there, or without an ACL what the record says the
// source had, or else what the keys show (see ModeOnly). sidecar is the
// contents of the object named by SidecarKey, and is not looked at when that
// is empty. The slices of the source point into sidecar or into the Record.
//
// It fails with ErrStale (see Stale), with ErrNoRecord, and with ErrInvalid
// for a sidecar that is missing, malformed or does not match its digest.
func (r *Record) Source(sidecar []byte) (aclmap.Source, error) {
	if !r.HasACL {
		if r.Stale {
			return aclmap.Source{}, ErrStale
		}
		if r.stamped && (!r.changed || r.more()) {
			// The record is in step with its keys, or the caller
			// chose it over them by clearing Stale.
			own := r.st.own
			return aclmap.Source{System: aclmap.POSIX, IsDir: r.st.dir, Mode: kept(own.mode, r.st.dir, r.special), UID: own.uid, GID: own.gid}, nil
		}
		return r.ModeOnly()
	}
	body := r.inline
	if r.SidecarKey != "" {
		if sidecar == nil {
			return aclmap.Source{}, fmt.Errorf("%w: the ACL is in the sidecar %s, which was not given", ErrInvalid, r.SidecarKey)
		}
		if len(sidecar) > bodyHeader+2*maxACL {
			return aclmap.Source{}, fmt.Errorf("%w: the sidecar %s is larger than an ACL record can be", ErrInvalid, r.SidecarKey)
		}
		if sha256.Sum256(sidecar) != r.digest {
			return aclmap.Source{}, fmt.Errorf("%w: the sidecar %s does not match its digest", ErrInvalid, r.SidecarKey)
		}
		body = sidecar
	}
	own := r.st.own
	src := aclmap.Source{IsDir: r.st.dir, Mode: kept(own.mode, r.st.dir, r.special), UID: own.uid, GID: own.gid}
	if err := parseBody(body, r.st, &src); err != nil {
		return aclmap.Source{}, err
	}
	if r.Stale {
		return aclmap.Source{}, ErrStale
	}
	return src, nil
}

// ModeOnly returns a source made of the owner, the group and the mode the
// object shows, without any ACL. It fails with ErrNoRecord unless all three
// are there (a mode without an owner says nothing about who it is for), and
// for a mode that says the object is neither a file nor a directory.
func (r *Record) ModeOnly() (aclmap.Source, error) {
	if !r.HasMode || !r.HasOwner || !r.HasGroup {
		return aclmap.Source{}, ErrNoRecord
	}
	if r.Type != 0 && r.Type != typeFile && r.Type != typeDir {
		return aclmap.Source{}, fmt.Errorf("%w: the mode is that of something which is neither a file nor a directory (type %#o)", ErrNoRecord, r.Type)
	}
	return aclmap.Source{System: aclmap.POSIX, IsDir: r.IsDir, Mode: r.Mode, UID: r.UID, GID: r.GID}, nil
}
