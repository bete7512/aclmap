//go:build linux

package linuxfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/nfs4acl"
)

// ErrDeclare is what [Probe] returns for an NFSv4 mount. No client can see
// whether its server keeps NFSv4 ACLs or keeps POSIX ACLs and shows them as
// NFSv4 ACLs, and an ACL written for the one gives more than it should on
// the other. So the program says which it is, with [Declare].
var ErrDeclare = errors.New("linuxfs: an NFSv4 mount, and only Declare can say what its server keeps")

// ErrModeNotKept is what [Mount.Write] returns when the file system did not
// keep a mode it was given: the set-user-id, set-group-id or sticky bit of
// the result, its permission bits on a file system without ACLs, or the mode
// that closes a file after a write that failed. FAT can take an fchmod
// without an error and show what its mount options make.
var ErrModeNotKept = errors.New("linuxfs: the file system did not keep the mode it was given")

// ErrOtherFileSystem is what [Mount.Read] and [Mount.Write] return for an
// object of another file system, such as one mounted below the tree: it does
// not answer to the ACL attribute of the mount, or, where the mount keeps no
// ACLs, is on another device. Read as this mount's, it would lose its ACLs.
var ErrOtherFileSystem = errors.New("linuxfs: the object is not on the file system the Mount was made for")

// The largest value an extended attribute can have on Linux.
const maxValue = 64 << 10

// BufferSize is the size of a buffer that Read and ReadACL never outgrow: one
// attribute value, or two for a directory with a POSIX ACL and a default ACL.
const BufferSize = 2 * maxValue

type attr uint8

const (
	posixAccess attr = iota
	posixDefault
	nfs4ACL
	nfs4DACL
	cifsNTSD
	cifsACL
	numAttrs
)

var attrNames = [numAttrs]string{
	posixAccess:  "system.posix_acl_access",
	posixDefault: "system.posix_acl_default",
	nfs4ACL:      "system.nfs4_acl",
	nfs4DACL:     "system.nfs4_dacl",
	cifsNTSD:     "system.cifs_ntsd",
	cifsACL:      "system.cifs_acl",
}

// File system types, as fstatfs reports them.
const (
	fsNFS  = 0x6969
	fsCIFS = 0xff534d42
	fsSMB2 = 0xfe534d42
)

// kernel is the handful of system calls the package makes. The tests put a
// model of an NFS or cifs mount in its place.
type kernel struct {
	fsType func(fd int) (uint32, syscall.Errno)
	// get reads an attribute into buf, or with an empty buf only its length.
	get    func(fd int, a attr, buf []byte) (int, syscall.Errno)
	set    func(fd int, a attr, value []byte) syscall.Errno
	remove func(fd int, a attr) syscall.Errno
	stat   func(fd int) (status, syscall.Errno)
	chmod  func(fd int, mode uint32) syscall.Errno
	// chown sets the owner and the group; -1 leaves one as it is.
	chown func(fd int, uid, gid int) syscall.Errno
}

// status is what fstat says about an object, as far as the package looks.
type status struct {
	mode, uid, gid uint32
	dev            uint64
}

// Mount is one mounted file system and the kind of ACL it keeps. [Probe] or
// [Declare] makes it, once per mount, and it is then used for every file and
// directory of that mount, from any number of goroutines.
type Mount struct {
	k      *kernel
	sys    aclmap.System
	acl    attr
	none   bool
	fsType uint32
	// dev is the device of a file system without ACLs; see sameDevice.
	dev uint64
}

// Probe finds out what the file system that holds fd, an open file or
// directory, keeps, and guesses nothing: fstatfs says whether it is an NFS
// mount, an SMB mount or anything else, and the first ACL attribute the mount
// answers to decides. An NFSv4 mount gets an error that matches [ErrDeclare].
//
// A file system that answers to none keeps no ACLs, which is no error:
// HasACLs is false and Read returns the mode alone. An NFS mount made with
// noacl looks the same, and the group bits of its modes are the mask of an
// ACL that cannot be seen. An SMB mount that shows no security descriptor is
// refused with aclmap.ErrUnsupported: its modes come from its mount options.
func Probe(fd int) (*Mount, error) { return probe(&linux, fd) }

func probe(k *kernel, fd int) (*Mount, error) {
	fsType, errno := k.fsType(fd)
	if errno != 0 {
		return nil, fmt.Errorf("linuxfs: fstatfs: %w", errno)
	}
	m := &Mount{k: k, fsType: fsType}
	candidates := []attr{posixAccess}
	switch fsType {
	case fsNFS:
		candidates = []attr{nfs4DACL, nfs4ACL, posixAccess}
	case fsCIFS, fsSMB2:
		candidates = []attr{cifsNTSD, cifsACL}
	}
	for _, a := range candidates {
		known, err := m.knows(fd, a)
		if err != nil {
			return nil, err
		}
		if !known {
			continue
		}
		m.acl = a
		switch a {
		case nfs4DACL:
			return nil, fmt.Errorf("%w: the mount has %s, so it is NFSv4.1 or later. Declare it as aclmap.NFSv41 (or aclmap.NFSv4) if the server keeps NFSv4 ACLs, and as aclmap.LinuxNFSServer if it keeps POSIX ACLs, as the Linux NFS server does", ErrDeclare, attrNames[a])
		case nfs4ACL:
			return nil, fmt.Errorf("%w: the mount has %s. Declare it as aclmap.NFSv4 if the server keeps NFSv4 ACLs, and as aclmap.LinuxNFSServer if it keeps POSIX ACLs, as the Linux NFS server does", ErrDeclare, attrNames[a])
		case cifsNTSD, cifsACL:
			m.sys = aclmap.SMB
		default:
			m.sys = aclmap.POSIX
		}
		return m, nil
	}
	if fsType == fsCIFS || fsType == fsSMB2 {
		return nil, fmt.Errorf("linuxfs: %w: an SMB mount that shows no security descriptor (neither %s nor %s). The modes such a mount shows are made by the client from its mount options and are not the permissions of its files, so there is nothing to read here and nothing a mode could set", aclmap.ErrUnsupported, attrNames[cifsNTSD], attrNames[cifsACL])
	}
	st, errno := k.stat(fd)
	if errno != 0 {
		return nil, fmt.Errorf("linuxfs: fstat: %w", errno)
	}
	m.sys, m.none, m.dev = aclmap.POSIX, true, st.dev
	return m, nil
}

// knows reports whether the file system of fd has the attribute a at all.
func (m *Mount) knows(fd int, a attr) (bool, error) {
	_, errno := m.k.get(fd, a, nil)
	switch errno {
	case 0, syscall.ENODATA, syscall.ERANGE, syscall.EACCES, syscall.EPERM:
		return true, nil
	case syscall.EOPNOTSUPP:
		return false, nil
	}
	return false, fmt.Errorf("linuxfs: reading %s: %w", attrNames[a], errno)
}

// Declare is for a caller who knows what the file system that holds fd
// keeps: sys, any system that aclmap.New takes as either end of a copy. For an
// NFSv4 mount it is the only way: aclmap.NFSv4 or aclmap.NFSv41 where the
// server keeps NFSv4 ACLs, aclmap.LinuxNFSServer where it keeps POSIX ACLs.
// A mount without the ACL attribute of sys gets aclmap.ErrUnsupported.
func Declare(fd int, sys aclmap.System) (*Mount, error) { return declare(&linux, fd, sys) }

func declare(k *kernel, fd int, sys aclmap.System) (*Mount, error) {
	var candidates []attr
	switch {
	case sys == aclmap.AnySystem || sys == aclmap.System{}:
		return nil, fmt.Errorf("linuxfs: %w: no system is named: Declare takes aclmap.POSIX, NFSv4, NFSv41, LinuxNFSServer or SMB", aclmap.ErrUnsupported)
	case sys.Model == aclmap.POSIXACL:
		candidates = []attr{posixAccess}
	case sys.Model == aclmap.NFS4ACL && sys.ACLFlags:
		candidates = []attr{nfs4DACL}
	case sys.Model == aclmap.NFS4ACL:
		candidates = []attr{nfs4ACL}
	case sys.Model == aclmap.SecurityDescriptor:
		candidates = []attr{cifsNTSD, cifsACL}
	default:
		return nil, fmt.Errorf("linuxfs: %w: unknown model %d", aclmap.ErrUnsupported, uint8(sys.Model))
	}
	// What a translator would not take as an end is not a mount either.
	if _, err := aclmap.New(aclmap.Config{From: sys, To: sys}); err != nil {
		return nil, fmt.Errorf("linuxfs: %w", err)
	}
	fsType, errno := k.fsType(fd)
	if errno != 0 {
		return nil, fmt.Errorf("linuxfs: fstatfs: %w", errno)
	}
	m := &Mount{k: k, sys: sys, fsType: fsType}
	for _, a := range candidates {
		known, err := m.knows(fd, a)
		if err != nil {
			return nil, err
		}
		if known {
			m.acl = a
			return m, nil
		}
	}
	return nil, fmt.Errorf("linuxfs: %w: the file system does not have %s, so it does not keep the ACLs of %v", aclmap.ErrUnsupported, attrNames[candidates[0]], sys)
}

// System returns what the mount keeps: the system to name as From or To of
// a translator. For a file system without ACLs it is aclmap.POSIX.
func (m *Mount) System() aclmap.System { return m.sys }

// HasACLs reports whether the file system keeps ACLs at all.
func (m *Mount) HasACLs() bool { return !m.none }

// Attribute returns the name of the extended attribute that holds the ACL,
// or "" for a file system without ACLs. Kernels before Linux 5.6 have
// system.cifs_acl in place of system.cifs_ntsd; see [Mount.WriteEntries].
func (m *Mount) Attribute() string {
	if m.none {
		return ""
	}
	return attrNames[m.acl]
}

// Read reads the permissions of the open file or directory fd: its ACL, and
// with one fstat its mode, owner and group. The Source goes to a translator
// as it is. It points into buf, so it is good until buf is used again. With
// a buf smaller than BufferSize, or none, Read allocates when it has to.
func (m *Mount) Read(fd int, buf []byte) (aclmap.Source, error) {
	st, errno := m.k.stat(fd)
	if errno != 0 {
		return aclmap.Source{}, fmt.Errorf("linuxfs: fstat: %w", errno)
	}
	if err := m.sameDevice(st); err != nil {
		return aclmap.Source{}, err
	}
	src, err := m.ReadACL(fd, st.mode&syscall.S_IFMT == syscall.S_IFDIR, buf)
	if err != nil {
		return aclmap.Source{}, err
	}
	src.Mode, src.UID, src.GID = st.mode&0o7777, st.uid, st.gid
	return src, nil
}

// sameDevice refuses an object of another device, for a file system without
// ACLs only. Where there are ACLs the attribute tells, and one file system
// can show more than one device, as btrfs does for its subvolumes.
func (m *Mount) sameDevice(st status) error {
	if m.none && st.dev != m.dev {
		return fmt.Errorf("%w: the mount keeps no ACLs and is device %d:%d, and the object is on device %d:%d",
			ErrOtherFileSystem, major(m.dev), minor(m.dev), major(st.dev), minor(st.dev))
	}
	return nil
}

// major and minor split a device number as the kernel does.
func major(dev uint64) uint64 { return dev>>32&0xfffff000 | dev>>8&0xfff }
func minor(dev uint64) uint64 { return dev>>12&0xffffff00 | dev&0xff }

// ReadACL is Read without the fstat, for a caller that has the mode, the
// owner and the group of fd already and sets Mode, UID and GID of the Source
// itself. On a file system without ACLs nothing shows an object of another
// file system, so the caller checks that its device is the Mount's.
func (m *Mount) ReadACL(fd int, isDir bool, buf []byte) (aclmap.Source, error) {
	src := aclmap.Source{System: m.sys, IsDir: isDir}
	if m.none {
		return src, nil
	}
	var err error
	if src.ACL, buf, err = m.value(fd, m.acl, buf); err != nil {
		return aclmap.Source{}, err
	}
	if m.sys.Model == aclmap.POSIXACL && isDir {
		if src.DefaultACL, _, err = m.value(fd, posixDefault, buf); err != nil {
			return aclmap.Source{}, err
		}
	}
	return src, nil
}

// value reads one attribute into buf, or into new memory when buf is too
// small. It returns the value and the part of buf that is still free. An
// attribute that is not there is an empty value: the file has only its mode.
// EOPNOTSUPP shows another file system, since this mount knows the attribute.
func (m *Mount) value(fd int, a attr, buf []byte) (value, rest []byte, err error) {
	if len(buf) == 0 {
		buf = make([]byte, 1024)
	}
	// The value can grow between the size probe and the read, or go away.
	for range 8 {
		n, errno := m.k.get(fd, a, buf)
		if errno == syscall.ERANGE {
			if n, errno = m.k.get(fd, a, nil); errno == 0 {
				buf = make([]byte, n+n/4+64)
				continue
			}
		}
		switch errno {
		case 0:
			return buf[:n:n], buf[n:], nil
		case syscall.ENODATA:
			return nil, buf, nil
		case syscall.ERANGE:
		case syscall.EOPNOTSUPP:
			return nil, nil, fmt.Errorf("%w: it does not answer to %s", ErrOtherFileSystem, attrNames[a])
		default:
			return nil, nil, fmt.Errorf("linuxfs: reading %s: %w", attrNames[a], errno)
		}
	}
	return nil, nil, fmt.Errorf("linuxfs: reading %s: the value keeps changing", attrNames[a])
}

// Write writes the result of a translation to the open file or directory fd,
// which must be on this mount. A result that is not for what this mount
// keeps is refused with aclmap.ErrUnsupported, and one for a file on a
// directory, or the reverse, with aclmap.ErrInvalid. The ACL is written even
// when it is trivial, since a new file may have inherited one. The special
// bits become those of Result.Mode, or the error matches [ErrModeNotKept].
//
// When Write fails after it has begun, it closes fd to everyone but its
// owner, so that it is never more open than the result says; the error says
// how fd was left, and whether the closing failed too. On an SMB mount one
// call sets the whole descriptor, so there fd has the old one or the new one.
//
// Write does not change the owner or the group, except through
// system.cifs_ntsd on an SMB mount. Elsewhere a program calls fchown first:
// changing the owner afterwards can clear bits Write has just written.
func (m *Mount) Write(fd int, res *aclmap.Result) error { return m.write(fd, res, false) }

// WriteEntries is Write for a program that may not set the owner of what it
// writes on an SMB server, or does not mean to. On an SMB mount it writes
// through system.cifs_acl, which every kernel has, and the object keeps its
// owner and group: that owner can then read and change the ACL, and entries
// for OWNER RIGHTS apply to it. On every other mount WriteEntries is Write.
func (m *Mount) WriteEntries(fd int, res *aclmap.Result) error { return m.write(fd, res, true) }

// descriptorAfter says what is known of the descriptor of an object on an
// SMB mount after the call that sets it failed. A refusal changed nothing.
// Any other error can stand for an answer lost after the server stored it.
func descriptorAfter(errno syscall.Errno) string {
	switch errno {
	case syscall.EACCES, syscall.EPERM, syscall.EINVAL, syscall.ERANGE, syscall.E2BIG, syscall.EROFS,
		syscall.ENOSPC, syscall.EDQUOT, syscall.ENOMEM, syscall.EOPNOTSUPP, syscall.EBADF:
		return "the object has the descriptor it had"
	}
	return "whether the server stored the descriptor is not known: this is no refusal, and an answer can be lost after the server has acted"
}

func (m *Mount) write(fd int, res *aclmap.Result, entriesOnly bool) error {
	if err := m.takes(res); err != nil {
		return err
	}
	st, errno := m.k.stat(fd)
	if errno != 0 {
		return fmt.Errorf("linuxfs: fstat: %w", errno)
	}
	return m.writeAs(fd, st, res, entriesOnly)
}

// takes refuses a result that is not for what this mount keeps.
func (m *Mount) takes(res *aclmap.Result) error {
	if res.System.Model != m.sys.Model || res.System.ACLFlags != m.sys.ACLFlags || res.System.POSIXBacked != m.sys.POSIXBacked {
		return fmt.Errorf("linuxfs: %w: the result is for %v, and this is a %v (%v)", aclmap.ErrUnsupported, res.System, m, m.sys)
	}
	if m.none && (!res.Trivial || len(res.DefaultACL) > 0) {
		return fmt.Errorf("linuxfs: %w: the file system keeps no ACLs, and the result needs one", aclmap.ErrUnsupported)
	}
	return nil
}

// writeAs is write after takes and the fstat: st is what fd shows now.
func (m *Mount) writeAs(fd int, st status, res *aclmap.Result, entriesOnly bool) error {
	if err := m.sameDevice(st); err != nil {
		return err
	}
	mode := st.mode
	if isDir := mode&syscall.S_IFMT == syscall.S_IFDIR; isDir != res.IsDir {
		if isDir {
			return fmt.Errorf("linuxfs: %w: the result was made for a file (Source.IsDir was not set), and this is a directory", aclmap.ErrInvalid)
		}
		return fmt.Errorf("linuxfs: %w: the result was made for a directory, and this is not one", aclmap.ErrInvalid)
	}
	special := res.Mode & 0o7000
	if m.none {
		if errno := m.k.chmod(fd, res.Mode); errno != 0 {
			return fmt.Errorf("linuxfs: fchmod: %w; the object has the mode it had", errno)
		}
		// The mode is all there is here, so every bit of it is looked at.
		st, errno := m.k.stat(fd)
		if errno != 0 {
			// Whether the mode took is not known, so the object is closed.
			return m.shut(fd, res, fmt.Errorf("linuxfs: fstat: %w", errno))
		}
		switch got := st.mode & 0o7777; {
		case got == res.Mode&0o7777:
			return nil
		case got&0o777 == res.Mode&0o777:
			return m.shut(fd, res, notKept(res.Mode, got))
		default:
			// Nothing closes it either: an fchmod is what did not take.
			return fmt.Errorf("%w: the result has %04o and after the fchmod the object shows %04o. Modes on this file system are made by its mount and not kept per file, so the object is as open as the mount makes it", ErrModeNotKept, res.Mode&0o7777, got)
		}
	}
	if m.sys.Model == aclmap.SecurityDescriptor {
		// A descriptor has no mode: what a mount shows as one is its own doing.
		a := m.acl
		if entriesOnly {
			a = cifsACL
		}
		switch errno := m.k.set(fd, a, res.ACL); errno {
		case 0:
			return nil
		case syscall.EOPNOTSUPP:
			if a != m.acl {
				// WriteEntries, and the mount was never asked about this
				// attribute: the answer says nothing of where the object is.
				return fmt.Errorf("linuxfs: writing %s: %w; the object has the descriptor it had", attrNames[a], errno)
			}
			// The mount knows it, so the object is on another file system.
			return fmt.Errorf("%w: writing %s: %w; the object has what it had", ErrOtherFileSystem, attrNames[a], errno)
		case syscall.EACCES, syscall.EPERM:
			if a == cifsNTSD {
				return fmt.Errorf("linuxfs: writing %s: %w; the object has the descriptor it had. This attribute sets the owner and the group too, which a server lets few accounts do; WriteEntries sets the entries alone", attrNames[a], errno)
			}
			fallthrough
		default:
			return fmt.Errorf("linuxfs: writing %s: %w; %s", attrNames[a], errno, descriptorAfter(errno))
		}
	}
	if mode&0o7000 != special {
		// Only the owner's bits go along with the special ones. The group
		// bits of Mode are the mask, which can be more than the owning group
		// gets, and would give it that much until the ACL is written.
		if errno := m.k.chmod(fd, special|res.Mode&0o700); errno != 0 {
			return fmt.Errorf("linuxfs: fchmod: %w; the object has the mode and the ACL it had", errno)
		}
	}
	blob := res.ACL
	if m.sys.Model == aclmap.POSIXACL && len(blob) == 0 {
		blob = modeACLs[res.Mode&0o777][:]
	}
	if errno := m.k.set(fd, m.acl, blob); errno != 0 {
		if errno == syscall.EOPNOTSUPP {
			return m.shut(fd, res, fmt.Errorf("%w: writing %s: %w", ErrOtherFileSystem, attrNames[m.acl], errno))
		}
		return m.shut(fd, res, fmt.Errorf("linuxfs: writing %s: %w", attrNames[m.acl], errno))
	}
	if m.sys.Model == aclmap.POSIXACL && res.IsDir {
		if len(res.DefaultACL) > 0 {
			if errno := m.k.set(fd, posixDefault, res.DefaultACL); errno != 0 {
				return m.shut(fd, res, fmt.Errorf("linuxfs: writing %s: %w", attrNames[posixDefault], errno))
			}
		} else if errno := m.k.remove(fd, posixDefault); errno != 0 && errno != syscall.ENODATA {
			// One the directory inherited when it was made has to go.
			return m.shut(fd, res, fmt.Errorf("linuxfs: removing %s: %w", attrNames[posixDefault], errno))
		}
	}
	if err := m.kept(fd, res); err != nil {
		return m.shut(fd, res, err)
	}
	return nil
}

// kept looks whether the object has the special bits of the result, if the
// result has any: setting them can fail without an error, clearing cannot.
func (m *Mount) kept(fd int, res *aclmap.Result) error {
	special := res.Mode & 0o7000
	if special == 0 {
		return nil
	}
	st, errno := m.k.stat(fd)
	if errno != 0 {
		return fmt.Errorf("linuxfs: fstat: %w", errno)
	}
	if st.mode&0o7000 != special {
		return notKept(res.Mode, st.mode)
	}
	return nil
}

// notKept is the error for special bits that did not stay: want is the mode
// of the result and got the mode the object shows.
func notKept(want, got uint32) error {
	want &= 0o7000
	gone := want &^ got
	var names []string
	for _, b := range []struct {
		bit  uint32
		name string
	}{{0o4000, "set-user-id"}, {0o2000, "set-group-id"}, {0o1000, "sticky"}} {
		if gone&b.bit != 0 {
			names = append(names, b.name)
		}
	}
	why := ""
	if gone&0o2000 != 0 {
		// The one case Linux has of a bit that goes without an error.
		why = ". Linux drops the set-group-id bit when the caller is not in the group of the object and lacks CAP_FSETID"
	}
	return fmt.Errorf("%w: of the special bits of the result (%04o) the object did not keep %s (%04o)%s", ErrModeNotKept, want, strings.Join(names, " and "), gone, why)
}

// shut closes the object to everyone but its owner after a write that
// failed, and returns the error of that write with a word on how the object
// was left. It calls the object closed only when it has seen it so.
func (m *Mount) shut(fd int, res *aclmap.Result, cause error) error {
	const closed = "the object is left closed to everyone but its owner"
	var refused syscall.Errno
	if m.sys.Model == aclmap.NFS4ACL {
		// An fchmod is not enough here: some servers keep the entries for
		// named users and groups through it. An ACL of one entry leaves
		// nobody else, and nothing for a directory to hand down.
		if refused = m.k.set(fd, m.acl, ownerOnly(res.Mode, res.IsDir, m.acl == nfs4DACL)); refused == 0 {
			return fmt.Errorf("%w; %s", cause, closed)
		}
	}
	// On another file system a mode of the owner's bits opens nothing, and
	// may close nothing either: an ACL kept there may be out of its reach.
	elsewhere := errors.Is(cause, ErrOtherFileSystem)
	if errno := m.k.chmod(fd, res.Mode&0o7700); errno != 0 {
		if elsewhere {
			return fmt.Errorf("%w; and setting its mode to the bits of its owner failed too: fchmod: %w", cause, errno)
		}
		return fmt.Errorf("%w; and closing the object to everyone but its owner failed too: fchmod: %w", cause, errno)
	}
	// What is created in a directory inherits its default ACL, whichever
	// one it has by now, so that is closed as well.
	withDefault := func(err error) error { return err }
	if m.sys.Model == aclmap.POSIXACL && res.IsDir && !m.none && !elsewhere {
		if errno := m.k.set(fd, posixDefault, modeACLs[res.Mode&0o700][:]); errno != 0 {
			withDefault = func(err error) error {
				return fmt.Errorf("%w, and its default ACL could not be closed as well (%w): what is created in the directory gets the default ACL the directory still has, if it has one", err, errno)
			}
		}
	}
	// An fchmod may change nothing and return no error, so the mode is checked.
	st, errno := m.k.stat(fd)
	switch {
	case errno != 0:
		return withDefault(fmt.Errorf("%w; an fchmod to the bits of its owner returned no error, and how it left the object could not be looked at: fstat: %w", cause, errno))
	case st.mode&0o077 != 0:
		const still = "an fchmod to the bits of its owner returned no error and the object still shows %04o. Modes on this file system are made by its mount and not kept per file, so the object is as open as the mount makes it"
		if errors.Is(cause, ErrModeNotKept) {
			return withDefault(fmt.Errorf("%w; "+still, cause, st.mode&0o7777))
		}
		return withDefault(fmt.Errorf("%w; %w: "+still, cause, ErrModeNotKept, st.mode&0o7777))
	}
	if elsewhere {
		return fmt.Errorf("%w; its mode was set to the bits of its owner, and what that closes on the file system it is on cannot be known from here", cause)
	}
	if refused != 0 {
		// The mode is all that could be set. What it did to the old entries
		// is the server's doing, and what a directory hands down stays.
		handsDown := ""
		if res.IsDir {
			handsDown = ". Whatever the directory hands down to new objects, from before this write or from the result, is not taken away: no call that is left here does that"
		}
		if !m.sys.POSIXBacked {
			return fmt.Errorf("%w; the server refused an ACL for the owner alone as well (%w), and the mode of the object was set to the owner's bits. That closes it to everyone else unless the server keeps entries for named users and groups through a chmod, as some do%s", cause, refused, handsDown)
		}
		if res.IsDir {
			return fmt.Errorf("%w; the server refused an ACL for the owner alone as well (%w), and the mode of the directory was set to the owner's bits. That closes the directory itself to everyone else%s", cause, refused, handsDown)
		}
	}
	return withDefault(fmt.Errorf("%w; %s", cause, closed))
}

// ownerOnly returns the NFSv4 ACL that gives the owner what the owner's
// bits of mode say, and nobody else anything.
func ownerOnly(mode uint32, isDir, flagged bool) []byte {
	mask := nfs4acl.ReadAttributes | nfs4acl.WriteAttributes | nfs4acl.ReadACL | nfs4acl.WriteACL | nfs4acl.Synchronize
	if mode&0o400 != 0 {
		mask |= nfs4acl.ReadData
	}
	if mode&0o200 != 0 {
		mask |= nfs4acl.WriteData | nfs4acl.AppendData
		if isDir {
			mask |= nfs4acl.DeleteChild
		}
	}
	if mode&0o100 != 0 {
		mask |= nfs4acl.Execute
	}
	var b []byte
	if flagged {
		b = binary.BigEndian.AppendUint32(b, 0) // the ACL flags of the dacl attribute
	}
	b = binary.BigEndian.AppendUint32(b, 1) // one entry
	b = binary.BigEndian.AppendUint32(b, nfs4acl.Allow)
	b = binary.BigEndian.AppendUint32(b, 0) // no flags
	b = binary.BigEndian.AppendUint32(b, mask)
	b = binary.BigEndian.AppendUint32(b, uint32(len(nfs4acl.Owner)))
	b = append(b, nfs4acl.Owner...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// String says what kind of mount this is and what it keeps, for a log line:
// "NFS mount with NFSv4 ACLs in system.nfs4_acl".
func (m *Mount) String() string {
	kind := "file system"
	switch m.fsType {
	case fsNFS:
		kind = "NFS mount"
	case fsCIFS, fsSMB2:
		kind = "SMB mount"
	}
	if m.none {
		return kind + " without ACLs"
	}
	what := "POSIX ACLs"
	switch {
	case m.sys.Model == aclmap.SecurityDescriptor:
		what = "security descriptors"
	case m.sys.Model == aclmap.NFS4ACL && m.sys.ACLFlags:
		what = "NFSv4.1 ACLs"
	case m.sys.Model == aclmap.NFS4ACL:
		what = "NFSv4 ACLs"
	}
	s := kind + " with " + what + " in " + attrNames[m.acl]
	if m.sys.POSIXBacked {
		s += ", kept as POSIX ACLs by the server"
	}
	return s
}

// posixModeACL is the length of a POSIX ACL that says what a mode says: a
// header and the entries for the owner, the owning group and everyone else.
const posixModeACL = 4 + 3*8

// appendModeACL appends that ACL. Writing it sets the permission bits of the
// file and removes any ACL it has.
func appendModeACL(dst []byte, mode uint32) []byte {
	dst = binary.LittleEndian.AppendUint32(dst, 2)
	for i, tag := range [...]uint16{0x01, 0x04, 0x20} {
		dst = binary.LittleEndian.AppendUint16(dst, tag)
		dst = binary.LittleEndian.AppendUint16(dst, uint16(mode>>(6-3*i))&7)
		dst = binary.LittleEndian.AppendUint32(dst, 0xffffffff)
	}
	return dst
}

// modeACLs holds that ACL for every mode, so writing one allocates nothing.
var modeACLs [0o1000][posixModeACL]byte

// The real thing.

var attrPtrs [numAttrs]*byte

func init() {
	for a, name := range attrNames {
		attrPtrs[a], _ = syscall.BytePtrFromString(name)
	}
	for mode := range modeACLs {
		appendModeACL(modeACLs[mode][:0], uint32(mode))
	}
}

var linux = kernel{
	fsType: func(fd int) (uint32, syscall.Errno) {
		var st syscall.Statfs_t
		for {
			err := syscall.Fstatfs(fd, &st)
			if err == nil {
				return uint32(st.Type), 0
			}
			if errno := errnoOf(err); errno != syscall.EINTR {
				return 0, errno
			}
		}
	},
	get: func(fd int, a attr, buf []byte) (int, syscall.Errno) {
		var p unsafe.Pointer
		if len(buf) > 0 {
			p = unsafe.Pointer(&buf[0])
		}
		for {
			n, _, errno := syscall.Syscall6(syscall.SYS_FGETXATTR, uintptr(fd), uintptr(unsafe.Pointer(attrPtrs[a])), uintptr(p), uintptr(len(buf)), 0, 0)
			if errno != syscall.EINTR {
				return int(n), errno
			}
		}
	},
	set: func(fd int, a attr, value []byte) syscall.Errno {
		var p unsafe.Pointer
		if len(value) > 0 {
			p = unsafe.Pointer(&value[0])
		}
		for {
			_, _, errno := syscall.Syscall6(syscall.SYS_FSETXATTR, uintptr(fd), uintptr(unsafe.Pointer(attrPtrs[a])), uintptr(p), uintptr(len(value)), 0, 0)
			if errno != syscall.EINTR {
				return errno
			}
		}
	},
	remove: func(fd int, a attr) syscall.Errno {
		for {
			_, _, errno := syscall.Syscall(syscall.SYS_FREMOVEXATTR, uintptr(fd), uintptr(unsafe.Pointer(attrPtrs[a])), 0)
			if errno != syscall.EINTR {
				return errno
			}
		}
	},
	stat: func(fd int) (status, syscall.Errno) {
		var st syscall.Stat_t
		for {
			err := syscall.Fstat(fd, &st)
			if err == nil {
				return status{mode: st.Mode, uid: st.Uid, gid: st.Gid, dev: uint64(st.Dev)}, 0
			}
			if errno := errnoOf(err); errno != syscall.EINTR {
				return status{}, errno
			}
		}
	},
	chmod: func(fd int, mode uint32) syscall.Errno {
		for {
			err := syscall.Fchmod(fd, mode)
			if err == nil {
				return 0
			}
			if errno := errnoOf(err); errno != syscall.EINTR {
				return errno
			}
		}
	},
	chown: func(fd int, uid, gid int) syscall.Errno {
		for {
			err := syscall.Fchown(fd, uid, gid)
			if err == nil {
				return 0
			}
			if errno := errnoOf(err); errno != syscall.EINTR {
				return errno
			}
		}
	},
}

func errnoOf(err error) syscall.Errno {
	if errno, ok := err.(syscall.Errno); ok {
		return errno
	}
	return syscall.EIO
}
