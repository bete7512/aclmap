// Package aclmap translates access control lists between POSIX ACLs, NFSv4
// ACLs and the security descriptors of Windows and SMB. It works on bytes and
// does no I/O: packages linuxfs and objmeta read and write them.
//
//	tr, err := aclmap.New(aclmap.Config{
//		From: aclmap.NFSv4, To: aclmap.POSIX, Resolver: ids,
//	})
//	src := aclmap.Source{ACL: raw, Mode: 0o640, UID: 1000, GID: 100}
//	res, err := tr.Translate(ctx, src)
//
// res.ACL is the ACL to write. Under the default [Policy] the destination
// never allows what the source refused: the [Report] names every entry that
// lost something, and a translation that would have to widen fails.
package aclmap

import (
	"errors"
	"fmt"
)

// Model is a kind of ACL and its byte format. Every [System] keeps one.
type Model uint8

const (
	// POSIXACL is a POSIX.1e draft ACL in its Linux attribute form.
	POSIXACL Model = iota + 1
	// NFS4ACL is an NFSv4 ACL in XDR, as the protocol carries it.
	NFS4ACL
	// SecurityDescriptor is a self-relative Windows security descriptor.
	SecurityDescriptor
)

func (m Model) String() string {
	switch m {
	case POSIXACL:
		return "POSIX ACL"
	case NFS4ACL:
		return "NFSv4 ACL"
	case SecurityDescriptor:
		return "security descriptor"
	}
	return fmt.Sprintf("model(%d)", uint8(m))
}

// System is one end of a copy, as far as permissions go: which kind of ACL
// it keeps, in which form, and how it behaves where servers differ. Nothing
// is guessed from the bytes: the caller names the system. [POSIX], [NFSv4],
// [NFSv41], [LinuxNFSServer] and [SMB] are the usual ones; a field can be
// changed on a copy of one of them. Systems are compared with ==.
type System struct {
	// Model is the kind of ACL the system keeps.
	Model Model

	// ACLFlags says that an NFSv4 ACL is in the form of the dacl attribute
	// of NFSv4.1 (system.nfs4_dacl): a word of ACL flags, then the entries.
	// Otherwise it is the acl attribute (system.nfs4_acl): entries alone.
	ACLFlags bool
	// POSIXBacked says that an NFSv4 server keeps POSIX ACLs and only shows
	// them as NFSv4 ACLs, as the Linux NFS server does. It decides by the
	// POSIX ACL, so the entries it shows can say more than it allows. As a
	// source, the ACL is read the way that server reads one, and
	// [Source.Mode] must hold the mode. As a destination, the result is in
	// the one order that server reads back unchanged. No client can tell
	// such a server from one that keeps NFSv4 ACLs: the caller has to say.
	POSIXBacked bool

	// NumericIDs is for an NFSv4 destination that uses numeric ids on the
	// wire: a uid or gid is written as its digits, and the resolver is
	// asked for ids, never for names. Between two systems that keep NFSv4
	// ACLs nothing is translated: principals arrive as the source has them.
	NumericIDs bool
	// UnixSIDs is for an SMB destination that knows the SIDs Samba makes
	// of ids: a uid or gid the resolver has no SID for is written as
	// S-1-22-1-uid or S-1-22-2-gid. Sources need neither it nor NumericIDs.
	UnixSIDs bool

	any bool
}

var (
	// POSIX is a file system with POSIX ACLs, such as ext4 or XFS, or one
	// reached with NFSv3. Its ACL is the value of system.posix_acl_access
	// and, for a directory, the default ACL in system.posix_acl_default.
	POSIX = System{Model: POSIXACL}

	// NFSv4 is a server that keeps NFSv4 ACLs, such as a filer or ZFS on
	// Solaris or FreeBSD, through the acl attribute (system.nfs4_acl).
	NFSv4 = System{Model: NFS4ACL}

	// NFSv41 is the same server through the dacl attribute of NFSv4.1, with
	// its ACL flags (system.nfs4_dacl). Not every server has it.
	NFSv41 = System{Model: NFS4ACL, ACLFlags: true}

	// LinuxNFSServer is the NFS server of the Linux kernel reached with
	// NFSv4: see [System.POSIXBacked]. Its ACL is in the form of [NFSv4].
	LinuxNFSServer = System{Model: NFS4ACL, POSIXBacked: true}

	// SMB is a system that keeps Windows security descriptors: an SMB share
	// of Windows, of a filer or of Samba with its NT ACL module, and NTFS
	// and ReFS on Windows itself. Its ACL is a self-relative descriptor
	// with owner, group and DACL: the value of system.cifs_ntsd on Linux.
	SMB = System{Model: SecurityDescriptor}

	// AnySystem can only be the From of a [Config]. It stands for sources
	// from several systems, where each [Source] says which one it is from.
	AnySystem = System{any: true}
)

// String returns a short name: posix, nfs4, nfs4.1, linux-nfs-server, smb.
func (s System) String() string {
	var name string
	switch {
	case s.any:
		return "any"
	case s == System{}:
		return "unset"
	case s.Model == POSIXACL:
		name = "posix"
	case s.Model == NFS4ACL && s.POSIXBacked:
		name = "linux-nfs-server"
	case s.Model == NFS4ACL:
		name = "nfs4"
	case s.Model == SecurityDescriptor:
		name = "smb"
	default:
		return fmt.Sprintf("system(model %d)", uint8(s.Model))
	}
	if s.ACLFlags {
		name += ".1"
	}
	if s.NumericIDs {
		name += " numeric-ids"
	}
	if s.UnixSIDs {
		name += " unix-sids"
	}
	return name
}

func (s System) check() error {
	switch {
	case s.any:
		return errors.New("AnySystem stands for no system of its own")
	case s == System{}:
		return errors.New("no system is named: it takes aclmap.POSIX, NFSv4, NFSv41, LinuxNFSServer or SMB")
	}
	switch s.Model {
	case POSIXACL:
		if s.ACLFlags || s.POSIXBacked || s.NumericIDs || s.UnixSIDs {
			return errors.New("a system with POSIX ACLs has no options")
		}
	case NFS4ACL:
		if s.UnixSIDs {
			return errors.New("UnixSIDs is for a system with security descriptors")
		}
	case SecurityDescriptor:
		if s.ACLFlags || s.POSIXBacked || s.NumericIDs {
			return errors.New("ACLFlags, POSIXBacked and NumericIDs are for a system with NFSv4 ACLs")
		}
	default:
		return fmt.Errorf("unknown model %d", uint8(s.Model))
	}
	return nil
}

// sameACLs reports whether two systems keep the same ACLs in the same form.
// How a destination writes its principals does not matter to that.
func (s System) sameACLs(o System) bool {
	return s.Model == o.Model && s.ACLFlags == o.ACLFlags && s.POSIXBacked == o.POSIXBacked && s.any == o.any
}

// Level says how much of the source a translation kept. Higher is better.
type Level uint8

const (
	// Widened: some requester is allowed something the source refused it.
	// Only a policy that opts in can produce this.
	Widened Level = iota
	// Conservative: nobody gained anything, and somebody lost something.
	Conservative
	// Equivalent: every requester gets the same answer for every right the
	// two models can both express.
	Equivalent
	// Lossless: the result carries everything the source said.
	Lossless
)

func (l Level) String() string {
	switch l {
	case Widened:
		return "widened"
	case Conservative:
		return "conservative"
	case Equivalent:
		return "equivalent"
	case Lossless:
		return "lossless"
	}
	return fmt.Sprintf("level(%d)", uint8(l))
}

// Source is the permissions of one file or directory as read at the source.
type Source struct {
	// System says where the ACL was read, and so what kind of ACL it is.
	// Zero means the translator's From, which must then not be [AnySystem].
	System System

	// ACL is the ACL byte for byte, in the form its System names. For POSIX
	// and NFSv4 it may be empty, which means the object has only its mode.
	ACL []byte
	// DefaultACL is the default ACL of a directory, for [POSIX].
	DefaultACL []byte

	// IsDir says that the object is a directory. It has to be right: an
	// ACL with entries to inherit is refused when it is false, since a
	// directory read as a file would lose them without a word.
	IsDir bool
	// Mode holds the mode of the object, for POSIX and NFSv4: the st_mode
	// that fstat gives, with or without its file type bits. An os.FileMode
	// keeps the directory and the special bits elsewhere, and a value with
	// such bits is refused. The permission bits are used when ACL is empty
	// and for a source that is [System.POSIXBacked]. The sticky and the
	// set-group-id bit of a directory are always used, since they change
	// what its ACL means: left out, the directory is taken to have neither.
	Mode uint32
	// UID and GID are the owner and the owning group of the object, for
	// POSIX and NFSv4. A security descriptor names its own.
	UID, GID uint32
}

// Result is the permissions to write at the destination, and what the
// translation kept of the source. Its slices and its report are shared with
// the cache and with other results: they must not be modified.
type Result struct {
	// System is the destination the result is for: the translator's To.
	System System

	// ACL is the value to write, in the form [Source.ACL] has for System.
	ACL []byte
	// DefaultACL is a directory's default ACL at [POSIX], empty for none.
	DefaultACL []byte

	// IsDir is the IsDir of the source.
	IsDir bool
	// Mode is the mode that goes with the ACL for POSIX and NFSv4, and zero
	// for SMB. Writing the ACL makes a POSIX file system show these bits. A
	// mover that sets a mode first, for the special bits, sets the owner's
	// bits with them and no others: the group bits are the mask, which can
	// be more than the owning group gets. Never set the mode after the ACL:
	// chmod rewrites the ACL to fit. The sticky and set-group-id bits of a
	// directory are in Mode and must be set, since the ACL counts on them.
	// Other special bits are there only with Policy.SpecialBits.
	Mode uint32
	// Trivial is set when the translator knows that the ACL says nothing
	// beyond Mode, so that setting the mode is enough.
	Trivial bool

	// UID and GID are the owner and the group the object has to have at a
	// POSIX or NFSv4 destination, where the ACL says "the owner" and "the
	// owning group" and means these two: those of the source, or for an SMB
	// source the ids the resolver gave for those of the descriptor.
	// HasOwner and HasGroup say which are set; an SMB destination has both
	// inside ACL. One that is not set is 4294967295, which chown takes to
	// mean "leave it as it is", and never 0, also after a call that failed.
	UID, GID           uint32
	HasOwner, HasGroup bool

	// Level says how much of the source was kept, and Report what was not.
	Level  Level
	Report *Report
}

// Errors. A failed translation returns an error that matches exactly one of
// them with errors.Is, or the error of the caller's context when that ended.
var (
	// ErrInvalid: the source's ACL does not read as one of its system, its
	// mode is not that of a file or a directory, its owner or group is the
	// id that stands for nobody, or it does not name the system it is from.
	ErrInvalid = errors.New("aclmap: invalid source")
	// ErrUnsupported: the request names a system this version does not
	// handle, or gives a translator a source from another system than the
	// one it was made for. It matches errors.ErrUnsupported too.
	ErrUnsupported = fmt.Errorf("aclmap: %w", errors.ErrUnsupported)
	// ErrUnmappable: a principal has no counterpart at the destination, in
	// a place where leaving it out would widen access.
	ErrUnmappable = errors.New("aclmap: principal has no mapping")
	// ErrNotRepresentable: the destination model cannot hold the source
	// without widening, or not at the level the policy requires.
	ErrNotRepresentable = errors.New("aclmap: not representable at the destination")
	// ErrTooLarge: the translated ACL exceeds a size limit of its format.
	ErrTooLarge = errors.New("aclmap: ACL too large for the destination")
	// ErrUnavailable: the identity resolver could not be asked. Not cached.
	ErrUnavailable = errors.New("aclmap: identity resolver unavailable")
)
