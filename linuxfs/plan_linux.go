//go:build linux

package linuxfs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"github.com/bete7512/aclmap"
)

// ErrNotFileOrDir is what a [Plan] returns for a symbolic link, a pipe, a
// socket or a device. A symbolic link has no permissions of its own on
// Linux, so a program that walks a tree can leave this error aside for links.
var ErrNotFileOrDir = errors.New("linuxfs: neither a file nor a directory")

// ErrOwner is what a [Plan] returns when the copy cannot have the owner and
// group its permissions are for: the change of owner failed, or the SMB mount
// takes a descriptor's entries only. The copy's permissions were not changed.
var ErrOwner = errors.New("linuxfs: the copy cannot be given the owner its permissions are for")

// Plan is the plan of one copy job: what the source keeps, what the
// destination keeps, and who is who. [NewPlan] makes it once. After that
// every file and every directory takes one call, by path, from any number of
// goroutines. A Plan opens nothing for reading or writing and follows no
// symbolic link at the end of a path.
type Plan struct {
	k *kernel
	// tr is nil where the destination is no file system.
	tr      *aclmap.Translator
	from    aclmap.System
	hasFrom bool
	// mounts has one Mount per file system the plan has come to and per end.
	mounts sync.Map // of mountKey to *Mount
	bufs   sync.Pool
}

type mountKey struct {
	dev uint64
	to  bool
}

// A longer ACL than this buffer costs two more calls and an allocation.
const planBuffer = 16 << 10

// NewPlan makes the plan of a copy. cfg is what [aclmap.New] takes: From
// names what the source keeps, To what the destination keeps, and Resolver
// says who is who. The first time the plan comes to a file system, it asks
// whether that one has the ACL attribute of the system named for its end,
// and the call fails with aclmap.ErrUnsupported if not; one without ACLs
// goes as aclmap.POSIX. One end can be aclmap.AnySystem, a bucket: as To the
// plan only reads, and as From it only applies sources that name their system.
func NewPlan(cfg aclmap.Config) (*Plan, error) {
	if err := syscall.Access("/proc/self/fd", 0); err != nil {
		return nil, fmt.Errorf("linuxfs: a Plan reaches the files it is given through /proc/self/fd, and that is not there: %w", err)
	}
	return newPlan(&linuxByPath, cfg)
}

func newPlan(k *kernel, cfg aclmap.Config) (*Plan, error) {
	p := &Plan{k: k, from: cfg.From, hasFrom: cfg.From != aclmap.AnySystem}
	p.bufs.New = func() any {
		b := make([]byte, planBuffer)
		return &b
	}
	if cfg.To != aclmap.AnySystem {
		tr, err := aclmap.New(cfg)
		if err != nil {
			return nil, err
		}
		p.tr = tr
		return p, nil
	}
	if !p.hasFrom {
		return nil, fmt.Errorf("linuxfs: %w: a plan from aclmap.AnySystem to aclmap.AnySystem has no file system at either end", aclmap.ErrUnsupported)
	}
	// What a translator would not take as a source is not one here.
	sys := cfg.From
	if _, err := aclmap.New(aclmap.Config{From: sys, To: sys}); err != nil {
		return nil, err
	}
	return p, nil
}

// Read reads the permissions of the file or directory at path, which is at
// the source of the plan: its ACL as the source keeps it, and its mode, owner
// and group. Nothing is translated yet. The Source goes to Apply as it is.
func (p *Plan) Read(path string) (aclmap.Source, error) {
	fd, err := openPath(path)
	if err != nil {
		return aclmap.Source{}, err
	}
	defer syscall.Close(fd)
	buf := p.bufs.Get().(*[]byte)
	defer p.bufs.Put(buf)
	src, err := p.readFD(fd, *buf)
	if err != nil {
		return aclmap.Source{}, fmt.Errorf("%s: %w", path, err)
	}
	// The caller keeps the Source; the buffer goes on to the next file.
	src.ACL, src.DefaultACL = bytes.Clone(src.ACL), bytes.Clone(src.DefaultACL)
	return src, nil
}

// Apply gives the file or directory at path, at the destination of the plan,
// the permissions of src: it translates them and writes the result. The ACL
// says "the owner" and means the one the result names, so the copy gets that
// owner and group first, or Apply fails with [ErrOwner] and writes no ACL.
//
// When the permissions cannot be carried over without giving somebody more
// than the source gave, Apply fails and path keeps what it had. When the
// write itself fails half way, the copy is left closed to everyone but its
// owner, as [Mount.Write] says. So a copy is best created for its owner
// alone and given its permissions last, a directory after its contents.
func (p *Plan) Apply(ctx context.Context, path string, src aclmap.Source) (aclmap.Result, error) {
	fd, err := openPath(path)
	if err != nil {
		return aclmap.Result{}, err
	}
	defer syscall.Close(fd)
	res, err := p.applyFD(ctx, fd, src)
	if err != nil {
		err = fmt.Errorf("%s: %w", path, err)
	}
	return res, err
}

// Copy carries the permissions of srcPath over to dstPath: the ACL, the
// mode, the owner and the group. It is Read and then Apply. Both paths are
// there already, and both are files or both directories. No data is copied.
func (p *Plan) Copy(ctx context.Context, srcPath, dstPath string) (aclmap.Result, error) {
	in, err := openPath(srcPath)
	if err != nil {
		return aclmap.Result{}, err
	}
	defer syscall.Close(in)
	buf := p.bufs.Get().(*[]byte)
	defer p.bufs.Put(buf)
	src, err := p.readFD(in, *buf)
	if err != nil {
		return aclmap.Result{}, fmt.Errorf("%s: %w", srcPath, err)
	}
	out, err := openPath(dstPath)
	if err != nil {
		return aclmap.Result{}, err
	}
	defer syscall.Close(out)
	res, err := p.applyFD(ctx, out, src)
	if err != nil {
		err = fmt.Errorf("%s: %w", dstPath, err)
	}
	return res, err
}

// readFD is Read for what fd stands for. The Source points into buf.
func (p *Plan) readFD(fd int, buf []byte) (aclmap.Source, error) {
	if !p.hasFrom {
		return aclmap.Source{}, fmt.Errorf("linuxfs: %w: the source of this plan is aclmap.AnySystem, which is no file system to read. Its objects bring their ACLs along, and package objmeta reads them", aclmap.ErrUnsupported)
	}
	st, errno := p.k.stat(fd)
	if errno != 0 {
		return aclmap.Source{}, fmt.Errorf("linuxfs: fstat: %w", errno)
	}
	if err := fileOrDir(st); err != nil {
		return aclmap.Source{}, err
	}
	from, err := p.mount(fd, st.dev, false)
	if err != nil {
		return aclmap.Source{}, err
	}
	src, err := from.ReadACL(fd, st.mode&syscall.S_IFMT == syscall.S_IFDIR, buf)
	if err != nil {
		return aclmap.Source{}, err
	}
	src.Mode, src.UID, src.GID = st.mode&0o7777, st.uid, st.gid
	return src, nil
}

// applyFD is Apply for what fd stands for. After a change of owner it looks
// at fd a second time: a change of owner can clear bits of the mode.
func (p *Plan) applyFD(ctx context.Context, fd int, src aclmap.Source) (aclmap.Result, error) {
	if p.tr == nil {
		return aclmap.Result{}, fmt.Errorf("linuxfs: %w: the destination of this plan is aclmap.AnySystem, which is no file system to write. What Read returned goes into the metadata of the object as it is, and package objmeta writes it", aclmap.ErrUnsupported)
	}
	res, err := p.tr.Translate(ctx, src)
	if err != nil {
		return aclmap.Result{}, err
	}
	st, errno := p.k.stat(fd)
	if errno != 0 {
		return aclmap.Result{}, fmt.Errorf("linuxfs: fstat: %w", errno)
	}
	if err := fileOrDir(st); err != nil {
		return aclmap.Result{}, err
	}
	if isDir := st.mode&syscall.S_IFMT == syscall.S_IFDIR; isDir != res.IsDir {
		if isDir {
			return aclmap.Result{}, fmt.Errorf("linuxfs: %w: the source is a file, and this is a directory", aclmap.ErrInvalid)
		}
		return aclmap.Result{}, fmt.Errorf("linuxfs: %w: the source is a directory, and this is a file", aclmap.ErrInvalid)
	}
	to, err := p.mount(fd, st.dev, true)
	if err != nil {
		return aclmap.Result{}, err
	}
	if err := to.takes(&res); err != nil {
		return aclmap.Result{}, err
	}
	// Owner and group come before the ACL: changing them afterwards can clear
	// bits just written. A result for SMB names neither: its descriptor does.
	if res.HasOwner && res.UID != st.uid || res.HasGroup && res.GID != st.gid {
		uid, gid := -1, -1 // -1 leaves it as it is
		if res.HasOwner {
			uid = int(res.UID)
		}
		if res.HasGroup {
			gid = int(res.GID)
		}
		if errno := p.k.chown(fd, uid, gid); errno != 0 {
			return aclmap.Result{}, fmt.Errorf("%w: it belongs to %d:%d, and the change to %d:%d failed: %w", ErrOwner, st.uid, st.gid, uid, gid, errno)
		}
		if st, errno = p.k.stat(fd); errno != 0 {
			return aclmap.Result{}, fmt.Errorf("linuxfs: fstat: %w; the copy has the owner of the source and the permissions it had", errno)
		}
	}
	if err := to.writeAs(fd, st, &res, false); err != nil {
		return aclmap.Result{}, err
	}
	return res, nil
}

func fileOrDir(st status) error {
	var what string
	switch st.mode & syscall.S_IFMT {
	case syscall.S_IFREG, syscall.S_IFDIR:
		return nil
	case syscall.S_IFLNK:
		what = "a symbolic link"
	case syscall.S_IFIFO:
		what = "a pipe"
	case syscall.S_IFSOCK:
		what = "a socket"
	case syscall.S_IFCHR, syscall.S_IFBLK:
		what = "a device"
	default:
		what = fmt.Sprintf("of a kind the plan does not know (mode %#o)", st.mode)
	}
	return fmt.Errorf("%w: it is %s", ErrNotFileOrDir, what)
}

// mount returns the Mount for the file system that holds fd and shows the
// device dev, at the end that to says. Only its first object is asked.
func (p *Plan) mount(fd int, dev uint64, to bool) (*Mount, error) {
	key := mountKey{dev: dev, to: to}
	if m, ok := p.mounts.Load(key); ok {
		return m.(*Mount), nil
	}
	sys, end := p.from, "source"
	if to {
		sys, end = p.tr.To(), "destination"
	}
	m, err := named(p.k, fd, sys)
	if err != nil {
		return nil, fmt.Errorf("%w (the plan names %v as its %s)", err, sys, end)
	}
	if to && m.sys.Model == aclmap.SecurityDescriptor && m.acl != cifsNTSD {
		// A kernel before Linux 5.6. The copy would keep the owner the
		// mount gives it and get the entries of another owner's file.
		return nil, fmt.Errorf("%w: the destination is a %v, and %s takes the entries of a descriptor and leaves the owner and the group of the file as they are. Mount.WriteEntries writes there for a program that means to", ErrOwner, m, attrNames[m.acl])
	}
	have, _ := p.mounts.LoadOrStore(key, m)
	return have.(*Mount), nil
}

// named returns the Mount for the file system of fd, if it keeps what sys says.
func named(k *kernel, fd int, sys aclmap.System) (*Mount, error) {
	if sys.Model != aclmap.POSIXACL {
		return declare(k, fd, sys)
	}
	// aclmap.POSIX is also the name of a file system without ACLs, which
	// Declare would refuse. Probe tells the two apart.
	m, err := probe(k, fd)
	switch {
	case errors.Is(err, ErrDeclare):
		return nil, fmt.Errorf("linuxfs: %w: this is an NFSv4 mount, and its ACLs are not POSIX ACLs. Name it aclmap.NFSv4 or aclmap.NFSv41 if its server keeps NFSv4 ACLs, and aclmap.LinuxNFSServer if it keeps POSIX ACLs, as the Linux NFS server does", aclmap.ErrUnsupported)
	case err != nil:
		return nil, err
	case m.sys.Model != aclmap.POSIXACL:
		return nil, fmt.Errorf("linuxfs: %w: this is a %v", aclmap.ErrUnsupported, m)
	}
	m.sys = sys
	return m, nil
}

// oPath is O_PATH, which package syscall does not have. It is the same
// number on every architecture Go runs Linux on.
const oPath = 0x200000

// atEmptyPath is AT_EMPTY_PATH: the call is about the descriptor itself.
const atEmptyPath = 0x1000

// openPath holds on to the object at path without opening it: O_PATH. Later
// calls are about that object whatever happens to the name, nothing waits for
// a pipe or a lease, no device is touched and the caller needs no permission
// on the object. A symbolic link at the end is not followed: fstat shows it.
func openPath(path string) (int, error) {
	for {
		fd, err := syscall.Open(path, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err == nil {
			return fd, nil
		}
		if err != syscall.EINTR {
			return -1, &os.PathError{Op: "open", Path: path, Err: err}
		}
	}
}

// procName writes the name under which the kernel shows what fd stands for,
// with the NUL that ends it, into b. The attribute calls do not take an
// O_PATH descriptor and take this name, which leads to that object only.
func procName(b *[40]byte, fd int) *byte {
	n := copy(b[:], "/proc/self/fd/")
	n += len(strconv.AppendInt(b[n:n], int64(fd), 10))
	b[n] = 0
	return &b[0]
}

// linuxByPath is the system calls of a [Plan], for descriptors that openPath
// made: the attributes and the mode go by the name procName gives.
var linuxByPath = kernel{
	fsType: func(fd int) (uint32, syscall.Errno) { return linux.fsType(fd) },
	stat:   func(fd int) (status, syscall.Errno) { return linux.stat(fd) },
	get: func(fd int, a attr, buf []byte) (int, syscall.Errno) {
		var b [40]byte
		name := procName(&b, fd)
		var p unsafe.Pointer
		if len(buf) > 0 {
			p = unsafe.Pointer(&buf[0])
		}
		for {
			n, _, errno := syscall.Syscall6(syscall.SYS_GETXATTR, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(attrPtrs[a])), uintptr(p), uintptr(len(buf)), 0, 0)
			if errno != syscall.EINTR {
				return int(n), errno
			}
		}
	},
	set: func(fd int, a attr, value []byte) syscall.Errno {
		var b [40]byte
		name := procName(&b, fd)
		var p unsafe.Pointer
		if len(value) > 0 {
			p = unsafe.Pointer(&value[0])
		}
		for {
			_, _, errno := syscall.Syscall6(syscall.SYS_SETXATTR, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(attrPtrs[a])), uintptr(p), uintptr(len(value)), 0, 0)
			if errno != syscall.EINTR {
				return errno
			}
		}
	},
	remove: func(fd int, a attr) syscall.Errno {
		var b [40]byte
		name := procName(&b, fd)
		for {
			_, _, errno := syscall.Syscall(syscall.SYS_REMOVEXATTR, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(attrPtrs[a])), 0)
			if errno != syscall.EINTR {
				return errno
			}
		}
	},
	chmod: func(fd int, mode uint32) syscall.Errno {
		var b [40]byte
		name := procName(&b, fd)
		for {
			// The name is absolute, so the directory argument (0) is ignored.
			_, _, errno := syscall.Syscall(syscall.SYS_FCHMODAT, 0, uintptr(unsafe.Pointer(name)), uintptr(mode))
			if errno != syscall.EINTR {
				return errno
			}
		}
	},
	chown: func(fd int, uid, gid int) syscall.Errno {
		var empty [1]byte
		for {
			_, _, errno := syscall.Syscall6(syscall.SYS_FCHOWNAT, uintptr(fd), uintptr(unsafe.Pointer(&empty[0])), uintptr(uid), uintptr(gid), atEmptyPath, 0)
			if errno != syscall.EINTR {
				return errno
			}
		}
	},
}
