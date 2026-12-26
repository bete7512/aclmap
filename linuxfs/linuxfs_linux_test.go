//go:build linux

package linuxfs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
)

// fakeFile is one open file of a fake mount.
type fakeFile struct {
	mode, uid, gid uint32
	attrs          map[attr][]byte
	// dev is the device the file is on: 0 for the mount itself.
	dev uint64
	// knows, where it is set, is what the file system of this file
	// answers to, for a file that another file system holds.
	knows []attr
}

// fakeMount stands in for the kernel: a file system type, the attributes it
// knows, and the files by descriptor.
type fakeMount struct {
	fsType uint32
	knows  []attr
	files  map[int]*fakeFile
	fail   map[attr]syscall.Errno // per attribute, on get
	noSet  map[attr]syscall.Errno // per attribute, on set
	// refuse is asked about every value that is set, where it is there.
	refuse func(a attr, value []byte) syscall.Errno
	// noChmod is what fchmod fails with.
	noChmod syscall.Errno
	// noChown is what fchown fails with.
	noChown syscall.Errno
	// fixedMode makes the mount behave as FAT does: an fchmod of the
	// permission bits returns no error and changes nothing, and one that
	// asks for a special bit fails with EPERM.
	fixedMode bool
	// quietMode makes it behave as FAT does with the mount option quiet,
	// and as NTFS-3G does unless it is told otherwise: every fchmod
	// returns no error and changes nothing.
	quietMode bool
	// notInGroup makes the mount behave as Linux does for a caller that is
	// not in the group of the object and has no CAP_FSETID: the
	// set-group-id bit goes, and no call says so.
	notInGroup bool
	// gone is asked before every get, with the size of the buffer, and
	// the attribute is removed when it says so: somebody else at work.
	gone  func(a attr, size int) bool
	calls []string
}

// known is what the file system that holds fd answers to.
func (f *fakeMount) known(fd int) []attr {
	if file := f.files[fd]; file != nil && file.knows != nil {
		return file.knows
	}
	return f.knows
}

func (f *fakeMount) kernel() *kernel {
	return &kernel{
		fsType: func(fd int) (uint32, syscall.Errno) { return f.fsType, 0 },
		get: func(fd int, a attr, buf []byte) (int, syscall.Errno) {
			f.calls = append(f.calls, "get "+attrNames[a])
			if errno := f.fail[a]; errno != 0 {
				return 0, errno
			}
			if !slices.Contains(f.known(fd), a) {
				return 0, syscall.EOPNOTSUPP
			}
			if f.gone != nil && f.gone(a, len(buf)) {
				delete(f.files[fd].attrs, a)
			}
			v, ok := f.files[fd].attrs[a]
			switch {
			case !ok:
				return 0, syscall.ENODATA
			case len(buf) == 0:
				return len(v), 0
			case len(buf) < len(v):
				return 0, syscall.ERANGE
			}
			return copy(buf, v), 0
		},
		set: func(fd int, a attr, value []byte) syscall.Errno {
			f.calls = append(f.calls, "set "+attrNames[a])
			if errno := f.noSet[a]; errno != 0 {
				return errno
			}
			if !slices.Contains(f.known(fd), a) {
				return syscall.EOPNOTSUPP
			}
			if f.refuse != nil {
				if errno := f.refuse(a, value); errno != 0 {
					return errno
				}
			}
			f.files[fd].attrs[a] = bytes.Clone(value)
			if f.notInGroup && a != posixDefault {
				f.files[fd].mode &^= 0o2000
			}
			return 0
		},
		remove: func(fd int, a attr) syscall.Errno {
			f.calls = append(f.calls, "remove "+attrNames[a])
			if _, ok := f.files[fd].attrs[a]; !ok {
				return syscall.ENODATA
			}
			delete(f.files[fd].attrs, a)
			return 0
		},
		stat: func(fd int) (status, syscall.Errno) {
			f.calls = append(f.calls, "stat")
			file := f.files[fd]
			return status{mode: file.mode, uid: file.uid, gid: file.gid, dev: file.dev}, 0
		},
		chmod: func(fd int, mode uint32) syscall.Errno {
			f.calls = append(f.calls, fmt.Sprintf("chmod %04o", mode))
			if f.noChmod != 0 {
				return f.noChmod
			}
			if f.quietMode {
				return 0
			}
			if f.fixedMode {
				if mode&0o7000 != 0 {
					return syscall.EPERM
				}
				return 0
			}
			if f.notInGroup {
				mode &^= 0o2000
			}
			f.files[fd].mode = f.files[fd].mode&^0o7777 | mode
			return 0
		},
		chown: func(fd int, uid, gid int) syscall.Errno {
			f.calls = append(f.calls, fmt.Sprintf("chown %d:%d", uid, gid))
			if f.noChown != 0 {
				return f.noChown
			}
			file := f.files[fd]
			if uid >= 0 {
				file.uid = uint32(uid)
			}
			if gid >= 0 {
				file.gid = uint32(gid)
			}
			// As Linux does: a change of owner takes the set-user-id bit
			// of a file away, and the set-group-id bit of one that its
			// group may execute.
			if file.mode&syscall.S_IFMT != syscall.S_IFDIR {
				file.mode &^= 0o4000
				if file.mode&0o010 != 0 {
					file.mode &^= 0o2000
				}
			}
			return 0
		},
	}
}

func newFake(fsType uint32, knows ...attr) *fakeMount {
	return &fakeMount{
		fsType: fsType,
		knows:  knows,
		files: map[int]*fakeFile{
			3: {mode: syscall.S_IFDIR | 0o755, uid: 1000, gid: 100, attrs: map[attr][]byte{}},
			4: {mode: syscall.S_IFREG | 0o640, uid: 1000, gid: 100, attrs: map[attr][]byte{}},
		},
	}
}

func TestProbe(t *testing.T) {
	backed41 := aclmap.System{Model: aclmap.NFS4ACL, ACLFlags: true, POSIXBacked: true}
	cases := []struct {
		name string
		fake *fakeMount
		// declared is what the caller says the mount is, where Probe
		// would not know. The zero value means Probe is asked.
		declared aclmap.System
		want     aclmap.System
		attr     string
		says     string
	}{
		{"local", newFake(0xef53, posixAccess, posixDefault), aclmap.System{}, aclmap.POSIX, "system.posix_acl_access", "file system with POSIX ACLs in system.posix_acl_access"},
		{"local without ACLs", newFake(0x4d44), aclmap.System{}, aclmap.POSIX, "", "file system without ACLs"},
		{"nfs 4.1", newFake(fsNFS, nfs4DACL, nfs4ACL), aclmap.NFSv41, aclmap.NFSv41, "system.nfs4_dacl", "NFS mount with NFSv4.1 ACLs in system.nfs4_dacl"},
		{"nfs 4", newFake(fsNFS, nfs4ACL), aclmap.NFSv4, aclmap.NFSv4, "system.nfs4_acl", "NFS mount with NFSv4 ACLs in system.nfs4_acl"},
		{"nfs 4, server keeps POSIX ACLs", newFake(fsNFS, nfs4ACL), aclmap.LinuxNFSServer, aclmap.LinuxNFSServer, "system.nfs4_acl", "NFS mount with NFSv4 ACLs in system.nfs4_acl, kept as POSIX ACLs by the server"},
		{"nfs 3", newFake(fsNFS, posixAccess, posixDefault), aclmap.System{}, aclmap.POSIX, "system.posix_acl_access", "NFS mount with POSIX ACLs in system.posix_acl_access"},
		{"nfs without ACLs", newFake(fsNFS), aclmap.System{}, aclmap.POSIX, "", "NFS mount without ACLs"},
		{"cifs", newFake(fsCIFS, cifsNTSD), aclmap.System{}, aclmap.SMB, "system.cifs_ntsd", "SMB mount with security descriptors in system.cifs_ntsd"},
		{"smb2", newFake(fsSMB2, cifsNTSD), aclmap.System{}, aclmap.SMB, "system.cifs_ntsd", "SMB mount with security descriptors in system.cifs_ntsd"},
		{"cifs before Linux 5.6", newFake(fsSMB2, cifsACL), aclmap.System{}, aclmap.SMB, "system.cifs_acl", "SMB mount with security descriptors in system.cifs_acl"},
		{"nfs 4.1, server keeps POSIX ACLs", newFake(fsNFS, nfs4DACL, nfs4ACL), backed41, backed41, "system.nfs4_dacl", "NFS mount with NFSv4.1 ACLs in system.nfs4_dacl, kept as POSIX ACLs by the server"},
		{"nfs 4.1 taken in the older form", newFake(fsNFS, nfs4DACL, nfs4ACL), aclmap.NFSv4, aclmap.NFSv4, "system.nfs4_acl", "NFS mount with NFSv4 ACLs in system.nfs4_acl"},
		{"cifs before Linux 5.6, declared", newFake(fsSMB2, cifsACL), aclmap.SMB, aclmap.SMB, "system.cifs_acl", "SMB mount with security descriptors in system.cifs_acl"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var m *Mount
			var err error
			if c.declared == (aclmap.System{}) {
				m, err = probe(c.fake.kernel(), 3)
			} else {
				m, err = declare(c.fake.kernel(), 3, c.declared)
			}
			if err != nil {
				t.Fatal(err)
			}
			if m.System() != c.want || m.Attribute() != c.attr || m.HasACLs() != (c.attr != "") {
				t.Errorf("got %v, attribute %q, has ACLs %v", m.System(), m.Attribute(), m.HasACLs())
			}
			if m.String() != c.says {
				t.Errorf("it says %q, want %q", m.String(), c.says)
			}
			// A system that aclmap takes as either end.
			tr, err := aclmap.New(aclmap.Config{From: m.System(), To: m.System()})
			if err != nil {
				t.Fatal(err)
			}
			// What is read from the mount is what the translator made
			// for it takes, and what comes out is what Write takes.
			if m.HasACLs() && c.want.Model != aclmap.SecurityDescriptor {
				posix, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: m.System()})
				if err != nil {
					t.Fatal(err)
				}
				res, err := posix.Translate(context.Background(), aclmap.Source{Mode: 0o640, UID: 1000, GID: 100})
				if err != nil {
					t.Fatal(err)
				}
				if err := m.Write(4, &res); err != nil {
					t.Errorf("Write refuses the result made for its own system: %v", err)
				}
				src, err := m.Read(4, nil)
				if err != nil || src.System != c.want {
					t.Fatalf("Read: %v, %+v", err, src)
				}
				if _, err := tr.Translate(context.Background(), src); err != nil {
					t.Errorf("the translator from %v refuses what was read there: %v", tr.From(), err)
				}
			}
		})
	}

	// An NFSv4 mount looks the same whatever its server keeps, and taking
	// the one kind for the other gives people more than they had. Probe
	// does not choose.
	for name, f := range map[string]*fakeMount{
		"nfs 4":   newFake(fsNFS, nfs4ACL),
		"nfs 4.1": newFake(fsNFS, nfs4DACL, nfs4ACL),
	} {
		t.Run(name+" is not for Probe to decide", func(t *testing.T) {
			m, err := probe(f.kernel(), 3)
			if m != nil || !errors.Is(err, ErrDeclare) {
				t.Fatalf("%v, %v", m, err)
			}
			if errors.Is(err, aclmap.ErrUnsupported) {
				t.Errorf("the error says the mount is not supported: %v", err)
			}
			// The error names what to declare.
			for _, word := range []string{"aclmap.NFSv4", "aclmap.LinuxNFSServer", "Declare"} {
				if !strings.Contains(err.Error(), word) {
					t.Errorf("the error does not mention %s: %v", word, err)
				}
			}
			// And one question was enough to see it.
			if n := len(f.calls); n > 2 {
				t.Errorf("%d questions: %v", n, f.calls)
			}
		})
	}

	// The modes of an SMB mount are made by the client from its mount
	// options. A mount that shows no descriptor has nothing to go by, and
	// is not read as a file system of modes.
	for name, f := range map[string]*fakeMount{
		"cifs without the attribute": newFake(fsCIFS),
		"smb3 without the attribute": newFake(fsSMB2),
	} {
		t.Run(name, func(t *testing.T) {
			m, err := probe(f.kernel(), 3)
			if m != nil || !errors.Is(err, aclmap.ErrUnsupported) || errors.Is(err, ErrDeclare) {
				t.Fatalf("%v, %v", m, err)
			}
			if !strings.Contains(err.Error(), "system.cifs_ntsd") {
				t.Errorf("the error does not say what is missing: %v", err)
			}
			// Declared as what it is, it is refused for the same reason,
			// and declared as a POSIX file system it has no such ACLs.
			for _, sys := range []aclmap.System{aclmap.SMB, aclmap.POSIX} {
				if m, err := declare(f.kernel(), 3, sys); m != nil || !errors.Is(err, aclmap.ErrUnsupported) {
					t.Errorf("declared as %v: %v, %v", sys, m, err)
				}
			}
		})
	}

	t.Run("a file that may not be read still shows what the mount keeps", func(t *testing.T) {
		f := newFake(fsNFS, nfs4ACL)
		f.fail = map[attr]syscall.Errno{nfs4DACL: syscall.EOPNOTSUPP, nfs4ACL: syscall.EACCES}
		if m, err := probe(f.kernel(), 3); m != nil || !errors.Is(err, ErrDeclare) {
			t.Errorf("%v, %v", m, err)
		}
		m, err := declare(f.kernel(), 3, aclmap.NFSv4)
		if err != nil || m.Attribute() != "system.nfs4_acl" {
			t.Errorf("%v, %v", m, err)
		}
		local := newFake(0xef53, posixAccess)
		local.fail = map[attr]syscall.Errno{posixAccess: syscall.EACCES}
		if m, err = probe(local.kernel(), 3); err != nil || m.Attribute() != "system.posix_acl_access" {
			t.Errorf("%v, %v", m, err)
		}
	})
	t.Run("a failing file system is an error", func(t *testing.T) {
		f := newFake(fsNFS, nfs4ACL)
		f.fail = map[attr]syscall.Errno{nfs4DACL: syscall.ESTALE}
		if _, err := probe(f.kernel(), 3); !errors.Is(err, syscall.ESTALE) {
			t.Errorf("got %v", err)
		}
	})
}

func TestFakeNFS4(t *testing.T) {
	f := newFake(fsNFS, nfs4ACL)
	acl := bytes.Repeat([]byte{0, 0, 0, 1}, 20)
	f.files[4].attrs[nfs4ACL] = acl
	m, err := declare(f.kernel(), 3, aclmap.LinuxNFSServer)
	if err != nil {
		t.Fatal(err)
	}

	f.calls = nil
	src, err := m.Read(4, make([]byte, BufferSize))
	if err != nil {
		t.Fatal(err)
	}
	want := aclmap.Source{System: aclmap.LinuxNFSServer, ACL: acl, Mode: 0o640, UID: 1000, GID: 100}
	if src.System != want.System || !bytes.Equal(src.ACL, acl) || src.Mode != 0o640 || src.UID != 1000 || src.GID != 100 || src.IsDir || src.DefaultACL != nil {
		t.Errorf("got %+v", src)
	}
	if got := f.calls; !slices.Equal(got, []string{"stat", "get system.nfs4_acl"}) {
		t.Errorf("calls: %v", got)
	}

	// A directory has no second attribute to read here.
	f.calls = nil
	f.files[3].attrs[nfs4ACL] = acl
	if src, err = m.ReadACL(3, true, nil); err != nil || !src.IsDir || !bytes.Equal(src.ACL, acl) {
		t.Errorf("%+v, %v", src, err)
	}
	if got := f.calls; !slices.Equal(got, []string{"get system.nfs4_acl"}) {
		t.Errorf("calls: %v", got)
	}

	// Writing: the ACL alone, or the special bits first.
	f.calls = nil
	res := aclmap.Result{System: aclmap.LinuxNFSServer, ACL: []byte{0, 0, 0, 0}, Mode: 0o640}
	if err := m.Write(4, &res); err != nil {
		t.Fatal(err)
	}
	res.Mode, res.IsDir = 0o2750, true
	if err := m.Write(3, &res); err != nil {
		t.Fatal(err)
	}
	// The directory gets a look afterwards, since the result has a special
	// bit and a file system can drop one without saying so.
	if got := f.calls; !slices.Equal(got, []string{"stat", "set system.nfs4_acl", "stat", "chmod 2700", "set system.nfs4_acl", "stat"}) {
		t.Errorf("calls: %v", got)
	}
	// The call for the special bits carries the owner's bits and no others.
	// The rest comes with the ACL, which this stand-in does not work out.
	if f.files[3].mode&0o7777 != 0o2700 {
		t.Errorf("mode %o", f.files[3].mode)
	}

	// A result for another kind of mount is refused, and nothing is
	// written. That goes for a result made for a server that keeps NFSv4
	// ACLs too: its entries would give more on this one than they say.
	f.calls = nil
	for _, wrong := range []aclmap.Result{
		{System: aclmap.POSIX, Mode: 0o640, Trivial: true},
		{System: aclmap.NFSv4, ACL: []byte{0, 0, 0, 0}},
		{System: aclmap.NFSv41, ACL: []byte{0, 0, 0, 0, 0, 0, 0, 0}},
		{System: aclmap.SMB, ACL: []byte{1}},
		{ACL: []byte{0, 0, 0, 0}},
	} {
		if err := m.Write(4, &wrong); !errors.Is(err, aclmap.ErrUnsupported) {
			t.Errorf("%v result: %v", wrong.System, err)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("calls: %v", f.calls)
	}
	// And the other way round.
	native, err := declare(f.kernel(), 3, aclmap.NFSv4)
	if err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := native.Write(4, &res); !errors.Is(err, aclmap.ErrUnsupported) || len(f.calls) != 0 {
		t.Errorf("a result for the Linux NFS server on a mount that was not said to be one: %v, calls %v", err, f.calls)
	}
}

func TestFakeCIFS(t *testing.T) {
	f := newFake(fsSMB2, cifsNTSD)
	sd := bytes.Repeat([]byte{1, 0, 4, 0x80}, 30)
	f.files[4].attrs[cifsNTSD] = sd
	m, err := probe(f.kernel(), 3)
	if err != nil {
		t.Fatal(err)
	}
	src, err := m.Read(4, nil)
	if err != nil || src.System != aclmap.SMB || !bytes.Equal(src.ACL, sd) {
		t.Fatalf("%+v, %v", src, err)
	}
	f.calls = nil
	res := aclmap.Result{System: aclmap.SMB, ACL: sd[:20]}
	if err := m.Write(4, &res); err != nil {
		t.Fatal(err)
	}
	// The descriptor is one write. A descriptor has no mode, and what the
	// mount shows as one is left alone.
	f.files[4].mode = syscall.S_IFREG | 0o4755
	if err := m.Write(4, &res); err != nil {
		t.Fatal(err)
	}
	if got := f.calls; !slices.Equal(got, []string{"stat", "set system.cifs_ntsd", "stat", "set system.cifs_ntsd"}) {
		t.Errorf("calls: %v", got)
	}
	if !bytes.Equal(f.files[4].attrs[cifsNTSD], sd[:20]) {
		t.Error("the descriptor was not written")
	}
}

func TestFakeNoACLs(t *testing.T) {
	f := newFake(0x4d44) // vfat
	m, err := probe(f.kernel(), 3)
	if err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	src, err := m.Read(4, nil)
	if err != nil || src.System != aclmap.POSIX || src.ACL != nil || src.Mode != 0o640 {
		t.Fatalf("%+v, %v", src, err)
	}
	if got := f.calls; !slices.Equal(got, []string{"stat"}) {
		t.Errorf("calls: %v", got)
	}
	f.calls = nil
	if err := m.Write(4, &aclmap.Result{System: aclmap.POSIX, Mode: 0o600, Trivial: true}); err != nil {
		t.Fatal(err)
	}
	// The mode is all that is written here, so it is looked at afterwards.
	if f.files[4].mode&0o777 != 0o600 || !slices.Equal(f.calls, []string{"stat", "chmod 0600", "stat"}) {
		t.Errorf("mode %o, calls %v", f.files[4].mode, f.calls)
	}
	f.calls = nil
	needsACL := aclmap.Result{System: aclmap.POSIX, ACL: []byte{2, 0, 0, 0}, Mode: 0o670}
	if err := m.Write(4, &needsACL); !errors.Is(err, aclmap.ErrUnsupported) || len(f.calls) != 0 {
		t.Errorf("%v, calls %v", err, f.calls)
	}
	// A default ACL is an ACL too, whatever the result says of the access
	// ACL beside it. The translator makes no such result; a caller can.
	_, def := encode(t, "user::rwx,group::r-x,other::---,default:user::rwx,default:group::r-x,default:other::r-x")
	handsDown := aclmap.Result{System: aclmap.POSIX, IsDir: true, Mode: 0o750, Trivial: true, DefaultACL: def}
	if err := m.Write(3, &handsDown); !errors.Is(err, aclmap.ErrUnsupported) || len(f.calls) != 0 {
		t.Errorf("a trivial result with a default ACL: %v, calls %v", err, f.calls)
	}
}

// TestWriteWhereTheModeDoesNotTake: rule L4 on a file system that keeps no
// ACLs and no mode per file either. FAT takes an fchmod of the permission
// bits without an error and goes on showing the mode its mount options make.
// Write looks, and says so: the error matches ErrModeNotKept and does not
// call the object closed, since nothing closes it. (Write returned nil, and
// a copy was counted as lossless with 0755 where the result said 0600.)
func TestWriteWhereTheModeDoesNotTake(t *testing.T) {
	for _, mode := range []uint32{0o600, 0o640, 0o700, 0o000, 0o777} {
		f := newFake(0x4d44) // vfat
		f.fixedMode = true
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		f.files[4].mode = syscall.S_IFREG | 0o755
		f.calls = nil
		err = m.Write(4, &aclmap.Result{System: aclmap.POSIX, Mode: mode, Trivial: true})
		if !errors.Is(err, ErrModeNotKept) {
			t.Errorf("a result with mode %04o on a mount that shows 0755 for everything: %v", mode, err)
			continue
		}
		if strings.Contains(err.Error(), "closed") || !strings.Contains(err.Error(), "as open as the mount makes it") {
			t.Errorf("mode %04o: the error does not say how the object was left, or says more than is so: %v", mode, err)
		}
		// One try and one look: a second fchmod would not take either.
		if want := []string{"stat", fmt.Sprintf("chmod %04o", mode), "stat"}; !slices.Equal(f.calls, want) {
			t.Errorf("mode %04o: calls %v, want %v", mode, f.calls, want)
		}
	}
	// The mode the mount shows happens to be the one of the result.
	f := newFake(0x4d44)
	f.fixedMode = true
	m, err := probe(f.kernel(), 3)
	if err != nil {
		t.Fatal(err)
	}
	f.files[4].mode = syscall.S_IFREG | 0o755
	if err := m.Write(4, &aclmap.Result{System: aclmap.POSIX, Mode: 0o755, Trivial: true}); err != nil {
		t.Errorf("a result with the mode the mount shows: %v", err)
	}
	// A special bit is refused outright there, and nothing was changed.
	err = m.Write(4, &aclmap.Result{System: aclmap.POSIX, Mode: 0o2755, Trivial: true})
	if !errors.Is(err, syscall.EPERM) || !strings.Contains(err.Error(), "the object has the mode it had") {
		t.Errorf("a result with the set-group-id bit: %v", err)
	}
}

func TestFakeBuffers(t *testing.T) {
	f := newFake(0xef53, posixAccess, posixDefault)
	access := bytes.Repeat([]byte{7}, 3000)
	def := bytes.Repeat([]byte{9}, 5000)
	f.files[3].attrs[posixAccess] = access
	f.files[3].attrs[posixDefault] = def
	m, err := probe(f.kernel(), 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 1024, 3000, 3001, 7999, 8000, BufferSize} {
		buf := make([]byte, size)
		src, err := m.Read(3, buf)
		if err != nil {
			t.Fatalf("buffer of %d: %v", size, err)
		}
		if !src.IsDir || !bytes.Equal(src.ACL, access) || !bytes.Equal(src.DefaultACL, def) {
			t.Errorf("buffer of %d: got %d and %d bytes", size, len(src.ACL), len(src.DefaultACL))
		}
		// The two values do not overlap, and appending to one cannot
		// reach the other.
		_ = append(src.ACL, 1, 2, 3)
		if !bytes.Equal(src.DefaultACL, def) {
			t.Errorf("buffer of %d: the default ACL was overwritten", size)
		}
	}

	f.fail = map[attr]syscall.Errno{posixAccess: syscall.EACCES}
	if _, err := m.Read(3, nil); !errors.Is(err, syscall.EACCES) {
		t.Errorf("got %v", err)
	}
}

func TestModeACL(t *testing.T) {
	for mode := uint32(0); mode < 0o10000; mode++ {
		a := posixacl.FromMode(mode)
		want, err := posixacl.Append(nil, &a)
		if err != nil {
			t.Fatal(err)
		}
		if got := appendModeACL(nil, mode); !bytes.Equal(got, want) || len(got) != posixModeACL {
			t.Fatalf("mode %04o: % x, want % x", mode, got, want)
		}
	}
}

// The tests below use the file system the test runs on.

// liveDir returns a directory on a file system that keeps POSIX ACLs, with
// the mount it is on, or skips the test.
func liveDir(t *testing.T) (string, *Mount) {
	t.Helper()
	dir := t.TempDir()
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	m, err := Probe(int(d.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if !m.HasACLs() || m.System() != aclmap.POSIX {
		t.Skipf("%s is on a file system with %v", dir, m)
	}
	return dir, m
}

func encode(t *testing.T, text string) (access, def []byte) {
	t.Helper()
	a, d, err := posixacl.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	if access, err = posixacl.Append(nil, &a); err != nil {
		t.Fatal(err)
	}
	if len(d.Entries) > 0 {
		if def, err = posixacl.Append(nil, &d); err != nil {
			t.Fatal(err)
		}
	}
	return access, def
}

func TestLiveFile(t *testing.T) {
	dir, m := liveDir(t)
	f, err := os.Create(filepath.Join(dir, "file"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())
	buf := make([]byte, BufferSize)

	// A new file has only its mode.
	src, err := m.Read(fd, buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(src.ACL) != 0 || src.IsDir || src.UID != uint32(os.Getuid()) {
		t.Fatalf("a new file: %+v", src)
	}

	// An ACL goes in and comes back, and the mode follows it.
	uid := uint32(os.Getuid())
	access, _ := encode(t, "user::rw-,user:"+itoa(uid+1)+":r--,group::r--,group:"+itoa(uid+2)+":rw-,mask::rw-,other::---")
	res := aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o660}
	if err := m.Write(fd, &res); err != nil {
		t.Fatal(err)
	}
	if src, err = m.Read(fd, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(src.ACL, access) || src.Mode != 0o660 {
		t.Fatalf("read back % x, mode %04o", src.ACL, src.Mode)
	}

	// A result made for another system is refused, and the file keeps what
	// it has (rule L7). So is one that names no system.
	for _, wrong := range []aclmap.Result{
		{System: aclmap.NFSv4, ACL: []byte{0, 0, 0, 0}, Mode: 0o777},
		{System: aclmap.NFSv41, ACL: []byte{0, 0, 0, 0, 0, 0, 0, 0}, Mode: 0o777},
		{System: aclmap.LinuxNFSServer, ACL: []byte{0, 0, 0, 0}, Mode: 0o777},
		{System: aclmap.SMB, ACL: []byte{1}},
		{System: aclmap.AnySystem, ACL: access, Mode: 0o777},
		{ACL: access, Mode: 0o777},
		{Mode: 0o777, Trivial: true},
	} {
		if err := m.Write(fd, &wrong); !errors.Is(err, aclmap.ErrUnsupported) {
			t.Errorf("a result for %v on a file system with POSIX ACLs: %v", wrong.System, err)
		}
	}
	if src, err = m.Read(fd, buf); err != nil || !bytes.Equal(src.ACL, access) || src.Mode != 0o660 {
		t.Fatalf("after the refusals: % x, mode %04o, %v", src.ACL, src.Mode, err)
	}

	// Reading a file whose ACL is known costs no allocation.
	if n := testing.AllocsPerRun(100, func() {
		if _, err := m.Read(fd, buf); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Errorf("Read allocates %v times", n)
	}
	if n := testing.AllocsPerRun(100, func() {
		if err := m.Write(fd, &res); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Errorf("Write allocates %v times", n)
	}

	// A result that is only a mode takes the ACL away.
	for _, trivial := range []aclmap.Result{
		{System: aclmap.POSIX, Mode: 0o640, Trivial: true},
		{System: aclmap.POSIX, Mode: 0o604, Trivial: true, ACL: appendModeACL(nil, 0o604)},
	} {
		if err := m.Write(fd, &res); err != nil {
			t.Fatal(err)
		}
		if err := m.Write(fd, &trivial); err != nil {
			t.Fatal(err)
		}
		if src, err = m.Read(fd, buf); err != nil {
			t.Fatal(err)
		}
		if len(src.ACL) != 0 || src.Mode != trivial.Mode {
			t.Errorf("after a mode-only result: ACL of %d bytes, mode %04o", len(src.ACL), src.Mode)
		}
	}
}

func TestLiveDirectory(t *testing.T) {
	dir, m := liveDir(t)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(sub)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	fd := int(d.Fd())
	uid := uint32(os.Getuid())

	access, def := encode(t, "user::rwx,group::r-x,group:"+itoa(uid+2)+":rwx,mask::rwx,other::---,"+
		"default:user::rwx,default:user:"+itoa(uid+1)+":r-x,default:group::r-x,default:mask::r-x,default:other::---")
	res := aclmap.Result{System: aclmap.POSIX, ACL: access, DefaultACL: def, Mode: 0o770, IsDir: true}
	if err := m.Write(fd, &res); err != nil {
		t.Fatal(err)
	}
	src, err := m.Read(fd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !src.IsDir || !bytes.Equal(src.ACL, access) || !bytes.Equal(src.DefaultACL, def) || src.Mode != 0o770 {
		t.Fatalf("read back %+v", src)
	}

	// What is created below inherits the default ACL. A result without an
	// ACL, written to such a file, leaves it with its mode alone.
	child, err := os.OpenFile(filepath.Join(sub, "child"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	got, err := m.Read(int(child.Fd()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.ACL) == 0 {
		t.Fatal("the new file inherited nothing")
	}
	if err := m.Write(int(child.Fd()), &aclmap.Result{System: aclmap.POSIX, Mode: 0o600, Trivial: true}); err != nil {
		t.Fatal(err)
	}
	if got, err = m.Read(int(child.Fd()), nil); err != nil || len(got.ACL) != 0 || got.Mode != 0o600 {
		t.Errorf("after the mode-only result: %+v, %v", got, err)
	}

	// The same for a new directory, which inherited a default ACL too.
	if err := os.Mkdir(filepath.Join(sub, "deeper"), 0o777); err != nil {
		t.Fatal(err)
	}
	deeper, err := os.Open(filepath.Join(sub, "deeper"))
	if err != nil {
		t.Fatal(err)
	}
	defer deeper.Close()
	if got, err = m.Read(int(deeper.Fd()), nil); err != nil || len(got.DefaultACL) == 0 {
		t.Fatalf("the new directory inherited no default ACL: %+v, %v", got, err)
	}
	if err := m.Write(int(deeper.Fd()), &aclmap.Result{System: aclmap.POSIX, Mode: 0o2750, Trivial: true, IsDir: true}); err != nil {
		t.Fatal(err)
	}
	if got, err = m.Read(int(deeper.Fd()), nil); err != nil || len(got.ACL) != 0 || len(got.DefaultACL) != 0 {
		t.Errorf("after the mode-only result: %+v, %v", got, err)
	}
	// The set-group-id bit may be refused to a user outside the group.
	if got.Mode&0o777 != 0o750 {
		t.Errorf("mode %04o", got.Mode)
	}
}

// TestLiveStickyDirectory carries a shared directory with the sticky bit,
// through the translator, to a directory that was made without it. The copy
// must come out sticky: without the bit everyone who may write there could
// remove everybody else's files.
func TestLiveStickyDirectory(t *testing.T) {
	dir, m := liveDir(t)
	uid := uint32(os.Getuid())
	from, to := filepath.Join(dir, "shared"), filepath.Join(dir, "copy")
	for _, p := range []string{from, to} {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Mkdir takes the bit away where the umask does not; chmod sets it.
	if err := os.Chmod(from, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.Open(to)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	for _, withACL := range []bool{false, true} {
		if withACL {
			access, _ := encode(t, "user::rwx,group::rwx,group:"+itoa(uid+2)+":rwx,mask::rwx,other::rwx")
			if err := m.Write(int(src.Fd()), &aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o1777, IsDir: true}); err != nil {
				t.Fatal(err)
			}
		}
		got, err := m.Read(int(src.Fd()), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got.Mode != 0o1777 || !got.IsDir || (len(got.ACL) > 0) != withACL {
			t.Fatalf("the source reads as %+v", got)
		}
		tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: m.System()})
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), got)
		if err != nil {
			t.Fatal(err)
		}
		if res.Mode != 0o1777 {
			t.Fatalf("the result has mode %04o", res.Mode)
		}
		if err := os.Chmod(to, 0o700); err != nil {
			t.Fatal(err)
		}
		if !res.IsDir {
			t.Fatal("the result of a directory does not say that it is one")
		}
		if err := m.Write(int(dst.Fd()), &res); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(to)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode()&os.ModeSticky == 0 || st.Mode().Perm() != 0o777 {
			t.Errorf("with an ACL %v: the copy has mode %v", withACL, st.Mode())
		}
		back, err := m.Read(int(dst.Fd()), nil)
		if err != nil || !bytes.Equal(back.ACL, got.ACL) || back.Mode != 0o1777 {
			t.Errorf("with an ACL %v: the copy reads as %+v, %v", withACL, back, err)
		}
	}
}

func itoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for ; n > 0; n /= 10 {
		i--
		b[i] = byte('0' + n%10)
	}
	return string(b[i:])
}

// TestWriteAndTheKindOfObject: a result made for a file is not written to a
// directory, nor the other way round, and nothing is changed.
func TestWriteAndTheKindOfObject(t *testing.T) {
	access, def := encode(t, "user::rwx,group::---,other::---,default:user::rwx,default:group::---,default:other::---")
	for _, sys := range []struct {
		name  string
		fake  *fakeMount
		mount aclmap.System
		file  aclmap.Result
		dir   aclmap.Result
	}{
		{"posix", newFake(0xef53, posixAccess, posixDefault), aclmap.POSIX,
			aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o700},
			aclmap.Result{System: aclmap.POSIX, ACL: access, DefaultACL: def, Mode: 0o700, IsDir: true}},
		{"no ACLs", newFake(0x4d44), aclmap.System{},
			aclmap.Result{System: aclmap.POSIX, Mode: 0o700, Trivial: true},
			aclmap.Result{System: aclmap.POSIX, Mode: 0o700, Trivial: true, IsDir: true}},
		{"nfs4", newFake(fsNFS, nfs4ACL), aclmap.NFSv4,
			aclmap.Result{System: aclmap.NFSv4, ACL: []byte{0, 0, 0, 0}, Mode: 0o700},
			aclmap.Result{System: aclmap.NFSv4, ACL: []byte{0, 0, 0, 0}, Mode: 0o700, IsDir: true}},
		{"smb", newFake(fsSMB2, cifsNTSD), aclmap.SMB,
			aclmap.Result{System: aclmap.SMB, ACL: []byte{1, 0, 4, 0x80}},
			aclmap.Result{System: aclmap.SMB, ACL: []byte{1, 0, 4, 0x80}, IsDir: true}},
	} {
		t.Run(sys.name, func(t *testing.T) {
			var m *Mount
			var err error
			if sys.mount == (aclmap.System{}) {
				m, err = probe(sys.fake.kernel(), 3)
			} else {
				m, err = declare(sys.fake.kernel(), 3, sys.mount)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := [2]uint32{sys.fake.files[3].mode, sys.fake.files[4].mode}
			sys.fake.calls = nil
			// 3 is a directory and 4 a file.
			if err := m.Write(3, &sys.file); !errors.Is(err, aclmap.ErrInvalid) {
				t.Errorf("a result for a file, written to a directory: %v", err)
			}
			if err := m.Write(4, &sys.dir); !errors.Is(err, aclmap.ErrInvalid) {
				t.Errorf("a result for a directory, written to a file: %v", err)
			}
			if !slices.Equal(sys.fake.calls, []string{"stat", "stat"}) {
				t.Errorf("calls: %v", sys.fake.calls)
			}
			if len(sys.fake.files[3].attrs)+len(sys.fake.files[4].attrs) != 0 || before != [2]uint32{sys.fake.files[3].mode, sys.fake.files[4].mode} {
				t.Errorf("something was written")
			}
			// The right way round they are written.
			if err := m.Write(4, &sys.file); err != nil {
				t.Error(err)
			}
			if err := m.Write(3, &sys.dir); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestWriteAndTheSpecialBits: after Write the object has the set-user-id,
// set-group-id and sticky bits of the result, no more and no less, or Write
// has failed.
func TestWriteAndTheSpecialBits(t *testing.T) {
	access, _ := encode(t, "user::rwx,group::r-x,group:2001:rwx,mask::rwx,other::---")
	mounts := []struct {
		name string
		fake func() *fakeMount
		sys  aclmap.System
		acl  []byte
	}{
		{"posix", func() *fakeMount { return newFake(0xef53, posixAccess, posixDefault) }, aclmap.POSIX, access},
		{"nfs4", func() *fakeMount { return newFake(fsNFS, nfs4ACL) }, aclmap.LinuxNFSServer, []byte{0, 0, 0, 0}},
	}
	cases := []struct {
		name     string
		had      uint32 // the mode of the object before
		isDir    bool
		result   uint32 // Result.Mode
		wantMode uint32 // the special bits and the owner's bits afterwards
		chmod    string // the fchmod that is made before the ACL, if any
		looks    bool   // whether the object is looked at once more
	}{
		{"nothing special on either side", 0o644, false, 0o750, 0, "", false},
		{"a file that was set-user-id", 0o4755, false, 0o750, 0o0700, "chmod 0700", false},
		{"a file that was set-group-id and sticky", 0o3755, false, 0o640, 0o0600, "chmod 0600", false},
		{"a directory made in one that gives its group", 0o2755, true, 0o770, 0o0700, "chmod 0700", false},
		{"a sticky directory, as it is to be", 0o1777, true, 0o1770, 0o1000, "", true},
		{"a directory that is to give its group", 0o755, true, 0o2770, 0o2700, "chmod 2700", true},
		{"one that does already", 0o2700, true, 0o2770, 0o2000, "", true},
		{"all three, with the policy", 0o600, false, 0o7750, 0o7700, "chmod 7700", true},
		{"sticky for set-group-id", 0o1777, true, 0o2770, 0o2700, "chmod 2700", true},
	}
	for _, mt := range mounts {
		for _, c := range cases {
			t.Run(mt.name+"/"+c.name, func(t *testing.T) {
				f := mt.fake()
				m, err := declare(f.kernel(), 3, mt.sys)
				if err != nil {
					t.Fatal(err)
				}
				fd, kind := 4, uint32(syscall.S_IFREG)
				if c.isDir {
					fd, kind = 3, syscall.S_IFDIR
				}
				f.files[fd].mode = kind | c.had
				f.calls = nil
				res := aclmap.Result{System: mt.sys, ACL: mt.acl, Mode: c.result, IsDir: c.isDir}
				if err := m.Write(fd, &res); err != nil {
					t.Fatal(err)
				}
				want := []string{"stat"}
				if c.chmod != "" {
					want = append(want, c.chmod)
				}
				want = append(want, "set "+m.Attribute())
				if mt.sys.Model == aclmap.POSIXACL && c.isDir {
					want = append(want, "remove system.posix_acl_default")
				}
				if c.looks {
					want = append(want, "stat")
				}
				if !slices.Equal(f.calls, want) {
					t.Errorf("calls %v, want %v", f.calls, want)
				}
				if got := f.files[fd].mode & 0o7000; got != c.result&0o7000 {
					t.Errorf("the object has the special bits %04o, and the result %04o", got, c.result&0o7000)
				}
				// Where a call sets the mode, the group and everyone
				// else get nothing by it: their bits come with the ACL.
				if c.chmod != "" && f.files[fd].mode&0o7777 != c.wantMode {
					t.Errorf("mode %04o after the calls, want %04o", f.files[fd].mode&0o7777, c.wantMode)
				}
			})
		}

		// Linux drops the set-group-id bit for a caller that is not in the
		// group of the object, on fchmod and when an ACL is set, and
		// returns no error. The entries for what is created in the
		// directory were written for that group, so this is not a
		// success.
		for _, had := range []uint32{0o755, 0o2755} {
			t.Run(fmt.Sprintf("%s/the bit does not stay, from %04o", mt.name, had), func(t *testing.T) {
				f := mt.fake()
				f.notInGroup = true
				m, err := declare(f.kernel(), 3, mt.sys)
				if err != nil {
					t.Fatal(err)
				}
				f.files[3].mode = syscall.S_IFDIR | had
				res := aclmap.Result{System: mt.sys, ACL: mt.acl, Mode: 0o2770, IsDir: true}
				err = m.Write(3, &res)
				if !errors.Is(err, ErrModeNotKept) {
					t.Fatalf("got %v", err)
				}
				closed(t, f, m, 3, 0o700, true)
			})
		}
	}

	// A file system without ACLs: the mode is all there is, and it is
	// looked at in the same way.
	t.Run("no ACLs", func(t *testing.T) {
		f := newFake(0x4d44)
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		res := aclmap.Result{System: aclmap.POSIX, Mode: 0o2775, Trivial: true, IsDir: true}
		if err := m.Write(3, &res); err != nil || f.files[3].mode&0o7777 != 0o2775 {
			t.Errorf("%v, mode %04o", err, f.files[3].mode&0o7777)
		}
		if !slices.Equal(f.calls[len(f.calls)-3:], []string{"stat", "chmod 2775", "stat"}) {
			t.Errorf("calls: %v", f.calls)
		}
		f.notInGroup = true
		if err := m.Write(3, &res); !errors.Is(err, ErrModeNotKept) {
			t.Errorf("got %v", err)
		}
	})
}

// closed fails the test unless the object fd is closed to everyone but its
// owner, who has the bits owner.
func closed(t *testing.T, f *fakeMount, m *Mount, fd int, owner uint32, isDir bool) {
	t.Helper()
	file := f.files[fd]
	if m.sys.Model == aclmap.NFS4ACL {
		var a nfs4acl.ACL
		var err error
		if m.acl == nfs4DACL {
			err = nfs4acl.DecodeFlagged(&a, file.attrs[m.acl])
		} else {
			err = nfs4acl.Decode(&a, file.attrs[m.acl])
		}
		if err != nil {
			t.Fatalf("the ACL that was left does not decode: %v", err)
		}
		if len(a.ACEs) != 1 || a.ACEs[0].Who != nfs4acl.Owner || a.ACEs[0].Type != nfs4acl.Allow || a.ACEs[0].Flags != 0 {
			t.Fatalf("the object was left with %+v", a)
		}
		mask := a.ACEs[0].Mask
		always := nfs4acl.ReadAttributes | nfs4acl.WriteAttributes | nfs4acl.ReadACL | nfs4acl.WriteACL | nfs4acl.Synchronize
		var got uint32
		if mask&nfs4acl.ReadData != 0 {
			got |= 0o400
		}
		if mask&nfs4acl.WriteData != 0 && mask&nfs4acl.AppendData != 0 && (!isDir || mask&nfs4acl.DeleteChild != 0) {
			got |= 0o200
		}
		if mask&nfs4acl.Execute != 0 {
			got |= 0o100
		}
		rest := mask &^ (always | nfs4acl.ReadData | nfs4acl.WriteData | nfs4acl.AppendData | nfs4acl.DeleteChild | nfs4acl.Execute)
		if got != owner || mask&always != always || rest != 0 || (!isDir && mask&nfs4acl.DeleteChild != 0) {
			t.Errorf("the owner was left with %#x, which is mode %04o; want %04o", mask, got, owner)
		}
		return
	}
	if got := file.mode & 0o777; got != owner {
		t.Errorf("the object was left with mode %04o, want %04o", got, owner)
	}
}

// TestWriteFailsClosed: when Write fails after it has begun, the object is
// closed to everyone but its owner, whatever it was before and whether or
// not the result has special bits.
func TestWriteFailsClosed(t *testing.T) {
	access, def := encode(t, "user::rwx,group::---,group:2001:rwx,mask::rwx,other::---,default:user::rwx,default:group::rwx,default:other::r-x")
	posix := func() *fakeMount { return newFake(0xef53, posixAccess, posixDefault) }

	t.Run("posix", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			had   uint32
			res   aclmap.Result
			fails attr // the attribute that cannot be set; numAttrs: the default ACL cannot be removed
			errno syscall.Errno
			owner uint32
		}{
			{"the ACL of an open file", 0o666, aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o670}, posixAccess, syscall.EDQUOT, 0o600},
			{"the mode of a file without an ACL", 0o666, aclmap.Result{System: aclmap.POSIX, Mode: 0o640, Trivial: true}, posixAccess, syscall.EIO, 0o600},
			{"the ACL of a sticky directory", 0o755, aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o1770, IsDir: true}, posixAccess, syscall.EDQUOT, 0o700},
			{"the default ACL", 0o777, aclmap.Result{System: aclmap.POSIX, ACL: access, DefaultACL: def, Mode: 0o770, IsDir: true}, posixDefault, syscall.ENOSPC, 0o700},
			{"removing the default ACL", 0o777, aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o570, IsDir: true}, numAttrs, syscall.EPERM, 0o500},
		} {
			t.Run(c.name, func(t *testing.T) {
				f := posix()
				m, err := probe(f.kernel(), 3)
				if err != nil {
					t.Fatal(err)
				}
				fd, kind := 4, uint32(syscall.S_IFREG)
				if c.res.IsDir {
					fd, kind = 3, syscall.S_IFDIR
				}
				f.files[fd].mode = kind | c.had
				if c.fails == numAttrs {
					k := f.kernel()
					k.remove = func(int, attr) syscall.Errno { return c.errno }
					m.k = k
					f.files[fd].attrs[posixDefault] = def
				} else {
					f.noSet = map[attr]syscall.Errno{c.fails: c.errno}
				}
				err = m.Write(fd, &c.res)
				if !errors.Is(err, c.errno) {
					t.Fatalf("got %v, want %v", err, c.errno)
				}
				if !strings.Contains(err.Error(), "closed to everyone but its owner") {
					t.Errorf("the error does not say how the object was left: %v", err)
				}
				closed(t, f, m, fd, c.owner, c.res.IsDir)
				if got := f.files[fd].mode & 0o7000; got != c.res.Mode&0o7000 {
					t.Errorf("special bits %04o", got)
				}
				if !c.res.IsDir {
					if _, has := f.files[fd].attrs[posixDefault]; has {
						t.Error("a file was given a default ACL")
					}
					return
				}
				// What is created in the directory afterwards is closed
				// too: the default ACL is one for the owner alone, or
				// the error says that it is not. (The directory kept the
				// default ACL it had, and no text said so.)
				got, isSet := f.files[fd].attrs[posixDefault]
				want := modeACLs[c.owner][:]
				switch {
				case c.fails == posixDefault:
					// The attribute cannot be set at all here.
					if !strings.Contains(err.Error(), "its default ACL could not be closed as well") {
						t.Errorf("the default ACL could not be closed, and the error does not say so: %v", err)
					}
				case !isSet || !bytes.Equal(got, want):
					t.Errorf("the default ACL of the directory is %x, want one for the owner alone, %x: %v", got, want, err)
				case strings.Contains(err.Error(), "default ACL"):
					t.Errorf("the default ACL was closed, and the error says otherwise: %v", err)
				}
			})
		}
	})

	// On an NFSv4 mount an fchmod makes the server rewrite the ACL, and
	// some servers keep the named entries while they do. The object gets
	// an ACL of one entry, for the owner.
	for _, sys := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer} {
		t.Run(sys.String(), func(t *testing.T) {
			for i, isDir := range []bool{false, true, false, true, false} {
				mode := []uint32{0o560, 0o560, 0o760, 0o360, 0o060}[i]
				f := newFake(fsNFS, nfs4DACL, nfs4ACL)
				m, err := declare(f.kernel(), 3, sys)
				if err != nil {
					t.Fatal(err)
				}
				// The server knows the roles and no other name.
				f.refuse = func(a attr, value []byte) syscall.Errno {
					var acl nfs4acl.ACL
					var err error
					if a == nfs4DACL {
						err = nfs4acl.DecodeFlagged(&acl, value)
					} else {
						err = nfs4acl.Decode(&acl, value)
					}
					if err != nil {
						return syscall.EINVAL
					}
					for _, e := range acl.ACEs {
						if !nfs4acl.IsSpecial(e.Who) {
							return syscall.EINVAL
						}
					}
					return 0
				}
				acl, err := nfs4acl.Parse("A::OWNER@:rwatTcCy\nA:g:nobody-knows@example.com:rwatcy\nA::EVERYONE@:rtcy")
				if err != nil {
					t.Fatal(err)
				}
				acl.HasFlags = sys.ACLFlags
				raw, err := nfs4acl.Append(nil, &acl)
				if err != nil {
					t.Fatal(err)
				}
				fd := 4
				if isDir {
					fd = 3
				}
				// What the object had: entries its directory handed down.
				had, _ := nfs4acl.Parse("A::OWNER@:rwatTcCy\nA::EVERYONE@:rwatcy")
				had.HasFlags = sys.ACLFlags
				f.files[fd].attrs[m.acl], _ = nfs4acl.Append(nil, &had)
				f.calls = nil
				res := aclmap.Result{System: sys, ACL: raw, Mode: mode, IsDir: isDir}
				err = m.Write(fd, &res)
				if !errors.Is(err, syscall.EINVAL) || !strings.Contains(err.Error(), "closed to everyone but its owner") {
					t.Fatalf("got %v", err)
				}
				closed(t, f, m, fd, mode&0o700, isDir)
				if want := []string{"stat", "set " + m.Attribute(), "set " + m.Attribute()}; !slices.Equal(f.calls, want) {
					t.Errorf("calls %v, want %v", f.calls, want)
				}
			}
		})
	}

	// A server that answers "not supported" to an ACL it cannot keep, and
	// takes one for the owner alone: the object is closed with that, and
	// not with an fchmod that may leave entries behind. (For this answer
	// the fchmod was all that was tried.)
	t.Run("a server that does not support the ACL gets one for the owner", func(t *testing.T) {
		for _, sys := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer} {
			f := newFake(fsNFS, nfs4DACL, nfs4ACL)
			m, err := declare(f.kernel(), 3, sys)
			if err != nil {
				t.Fatal(err)
			}
			f.refuse = func(a attr, value []byte) syscall.Errno {
				var acl nfs4acl.ACL
				if a == nfs4DACL {
					err = nfs4acl.DecodeFlagged(&acl, value)
				} else {
					err = nfs4acl.Decode(&acl, value)
				}
				if err != nil || len(acl.ACEs) != 1 {
					return syscall.EOPNOTSUPP
				}
				return 0
			}
			acl, _ := nfs4acl.Parse("A::OWNER@:rwatTcCy\nA:g:eng@example.com:rwatcy\nA::EVERYONE@:rtcy")
			acl.HasFlags = sys.ACLFlags
			raw, _ := nfs4acl.Append(nil, &acl)
			had, _ := nfs4acl.Parse("A::OWNER@:rwatTcCy\nA::EVERYONE@:rwatcy")
			had.HasFlags = sys.ACLFlags
			f.files[4].attrs[m.acl], _ = nfs4acl.Append(nil, &had)
			f.calls = nil
			err = m.Write(4, &aclmap.Result{System: sys, ACL: raw, Mode: 0o664})
			if !errors.Is(err, syscall.EOPNOTSUPP) || !strings.Contains(err.Error(), "closed to everyone but its owner") || strings.Contains(err.Error(), "cannot be known") {
				t.Fatalf("%v: got %v", sys, err)
			}
			closed(t, f, m, 4, 0o600, false)
			if want := []string{"stat", "set " + m.Attribute(), "set " + m.Attribute()}; !slices.Equal(f.calls, want) {
				t.Errorf("%v: calls %v, want %v", sys, f.calls, want)
			}
		}
	})

	t.Run("a server that takes no ACL at all gets the mode", func(t *testing.T) {
		f := newFake(fsNFS, nfs4ACL)
		m, err := declare(f.kernel(), 3, aclmap.NFSv4)
		if err != nil {
			t.Fatal(err)
		}
		f.noSet = map[attr]syscall.Errno{nfs4ACL: syscall.EIO}
		f.files[4].mode = syscall.S_IFREG | 0o666
		f.calls = nil
		res := aclmap.Result{System: aclmap.NFSv4, ACL: []byte{0, 0, 0, 0}, Mode: 0o640}
		if err := m.Write(4, &res); !errors.Is(err, syscall.EIO) {
			t.Fatalf("got %v", err)
		}
		if f.files[4].mode&0o7777 != 0o600 {
			t.Errorf("mode %04o", f.files[4].mode&0o7777)
		}
		// The last call is the look at what the fchmod did.
		if want := []string{"stat", "set system.nfs4_acl", "set system.nfs4_acl", "chmod 0600", "stat"}; !slices.Equal(f.calls, want) {
			t.Errorf("calls %v, want %v", f.calls, want)
		}
	})

	t.Run("when the closing fails too, the error says so", func(t *testing.T) {
		f := posix()
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		f.noSet = map[attr]syscall.Errno{posixAccess: syscall.EDQUOT}
		f.noChmod = syscall.EROFS
		res := aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o670}
		err = m.Write(4, &res)
		if !errors.Is(err, syscall.EDQUOT) || !errors.Is(err, syscall.EROFS) {
			t.Fatalf("got %v", err)
		}
		if strings.Contains(err.Error(), "is left closed") || !strings.Contains(err.Error(), "failed too") {
			t.Errorf("the error says the wrong thing about how the object was left: %v", err)
		}
	})

	t.Run("nothing has begun when the mode cannot be set", func(t *testing.T) {
		f := posix()
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		f.noChmod = syscall.EPERM
		f.files[4].mode = syscall.S_IFREG | 0o4755
		f.calls = nil
		res := aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o670}
		err = m.Write(4, &res)
		if !errors.Is(err, syscall.EPERM) {
			t.Fatalf("got %v", err)
		}
		if want := []string{"stat", "chmod 0600"}; !slices.Equal(f.calls, want) || len(f.files[4].attrs) != 0 {
			t.Errorf("calls %v, want %v", f.calls, want)
		}
		// Nothing was changed, and the error says that and no more. (An
		// error that called the object closed here went unnoticed.)
		if strings.Contains(err.Error(), "closed") || !strings.Contains(err.Error(), "the object has the mode and the ACL it had") || f.files[4].mode&0o7777 != 0o4755 {
			t.Errorf("the error says the wrong thing about how the object was left: %v (mode %04o)", err, f.files[4].mode&0o7777)
		}
	})

	// A security descriptor has no fallback: there is no mode to close the
	// object with, and the error says what the object has.
	t.Run("smb", func(t *testing.T) {
		f := newFake(fsSMB2, cifsNTSD)
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		old := []byte{1, 0, 4, 0x80, 9}
		f.files[4].attrs[cifsNTSD] = old
		f.noSet = map[attr]syscall.Errno{cifsNTSD: syscall.EACCES}
		f.calls = nil
		res := aclmap.Result{System: aclmap.SMB, ACL: []byte{1, 0, 4, 0x80}}
		err = m.Write(4, &res)
		if !errors.Is(err, syscall.EACCES) || !strings.Contains(err.Error(), "the descriptor it had") {
			t.Fatalf("got %v", err)
		}
		if want := []string{"stat", "set system.cifs_ntsd"}; !slices.Equal(f.calls, want) || !bytes.Equal(f.files[4].attrs[cifsNTSD], old) {
			t.Errorf("calls %v, want %v", f.calls, want)
		}
	})
}

// The same on the file system the test runs on.
func TestLiveWriteFailsClosed(t *testing.T) {
	dir, m := liveDir(t)
	path := filepath.Join(dir, "open")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// An ACL the kernel refuses: two entries for the owner.
	bad := []byte{2, 0, 0, 0, 1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff}
	res := aclmap.Result{System: aclmap.POSIX, ACL: bad, Mode: 0o640}
	if err := m.Write(int(f.Fd()), &res); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("got %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("after the failed write the file has mode %v", st.Mode())
	}
}

// TestLiveSpecialBits: a file that was set-user-id and a directory made in
// one that gives its group, written with results that carry neither bit.
func TestLiveSpecialBits(t *testing.T) {
	dir, m := liveDir(t)
	tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: m.System()})
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())

	path := filepath.Join(dir, "was-setuid")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// A set-user-id source under the default policy: the bit stays behind.
	res, err := tr.Translate(context.Background(), aclmap.Source{Mode: 0o4755, UID: uid, GID: gid})
	if err != nil || res.Mode != 0o755 {
		t.Fatalf("mode %04o, %v", res.Mode, err)
	}
	if err := m.Write(int(f.Fd()), &res); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode() != 0o755 {
		t.Errorf("the result has no set-user-id bit, and the file has mode %v", st.Mode())
	}

	// The process has to be in a second group to make a directory that
	// gives a group away.
	groups, _ := os.Getgroups()
	project := -1
	for _, g := range groups {
		if g != os.Getgid() && g != 0 {
			project = g
			break
		}
	}
	if project < 0 {
		t.Skip("the user running the test is in one group only")
	}
	parent := filepath.Join(dir, "parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(parent, -1, project); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o770|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(parent, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(sub); st.Mode()&os.ModeSetgid == 0 {
		t.Skipf("a directory made in a set-group-id directory has mode %v here", st.Mode())
	}
	d, err := os.Open(sub)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// The source of this directory did not give its group.
	res, err = tr.Translate(context.Background(), aclmap.Source{Mode: 0o750, IsDir: true, UID: uid, GID: gid})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Write(int(d.Fd()), &res); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(sub); st.Mode().Perm() != 0o750 || st.Mode()&os.ModeSetgid != 0 {
		t.Errorf("the result has mode %04o, and the directory has %v", res.Mode, st.Mode())
	}
	// One that did: the bit is set, and what is made inside gets the group.
	res, err = tr.Translate(context.Background(), aclmap.Source{Mode: 0o2770, IsDir: true, UID: uid, GID: uint32(project)})
	if err != nil || res.Mode != 0o2770 {
		t.Fatalf("mode %04o, %v", res.Mode, err)
	}
	if err := m.Write(int(d.Fd()), &res); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(sub, "new")
	if err := os.WriteFile(inside, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(inside, &st); err != nil || st.Gid != uint32(project) {
		t.Errorf("a file made in the directory has gid %d, want %d (%v)", st.Gid, project, err)
	}
}

// TestLiveKind: a result made for a file, as when Source.IsDir was left
// unset, is not written to a directory.
func TestLiveKind(t *testing.T) {
	dir, m := liveDir(t)
	if out, err := exec.Command("setfacl", "-d", "-m", "u::rwx,g::rwx,o::rwx", dir).CombinedOutput(); err != nil {
		t.Skipf("setfacl: %v %s", err, out)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(sub)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	before, err := m.Read(int(d.Fd()), nil)
	if err != nil || len(before.DefaultACL) == 0 {
		t.Fatalf("%+v, %v", before, err)
	}
	access, _ := encode(t, "user::rwx,group::---,other::---")
	res := aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o700}
	if err := m.Write(int(d.Fd()), &res); !errors.Is(err, aclmap.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	after, err := m.Read(int(d.Fd()), nil)
	if err != nil || after.Mode != before.Mode || !bytes.Equal(after.ACL, before.ACL) || !bytes.Equal(after.DefaultACL, before.DefaultACL) {
		t.Errorf("the directory was changed: %+v, %v", after, err)
	}
}

// The same on a real file system: after both steps the mode shows the mask
// in its group bits, and the owning group still gets what its own entry says.
func TestLiveStickyWithMask(t *testing.T) {
	dir, m := liveDir(t)
	uid := uint32(os.Getuid())
	to := filepath.Join(dir, "shared")
	if err := os.Mkdir(to, 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(to)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	access, _ := encode(t, "user::rwx,group::---,group:"+itoa(uid+2)+":rwx,mask::rwx,other::---")
	res := aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o1770, IsDir: true}
	if err := m.Write(int(d.Fd()), &res); err != nil {
		t.Fatal(err)
	}
	got, err := m.Read(int(d.Fd()), nil)
	if err != nil || got.Mode != 0o1770 || !bytes.Equal(got.ACL, access) {
		t.Errorf("reads back as mode %04o, ACL %x, %v", got.Mode, got.ACL, err)
	}
}

// TestDeclare: the caller says what a mount keeps, and is believed as far as
// the mount has the attribute for it.
func TestDeclare(t *testing.T) {
	nfs := newFake(fsNFS, nfs4ACL)
	numeric := aclmap.NFSv4
	numeric.NumericIDs = true
	m, err := declare(nfs.kernel(), 3, numeric)
	if err != nil || m.System() != numeric {
		t.Fatalf("%v, %v", m, err)
	}
	// One question about ACLs.
	nfs.calls = nil
	if _, err := declare(nfs.kernel(), 3, aclmap.LinuxNFSServer); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nfs.calls, []string{"get system.nfs4_acl"}) {
		t.Errorf("calls: %v", nfs.calls)
	}

	refused := []struct {
		name string
		fake *fakeMount
		sys  aclmap.System
	}{
		{"the newer attribute on a mount without it", newFake(fsNFS, nfs4ACL), aclmap.NFSv41},
		{"NFSv4 on an NFSv3 mount", newFake(fsNFS, posixAccess), aclmap.NFSv4},
		{"POSIX on an NFSv4 mount", newFake(fsNFS, nfs4ACL), aclmap.POSIX},
		{"SMB on a local file system", newFake(0xef53, posixAccess), aclmap.SMB},
		{"POSIX on a file system without ACLs", newFake(0x4d44), aclmap.POSIX},
		{"no system", newFake(0xef53, posixAccess), aclmap.System{}},
		{"any system", newFake(0xef53, posixAccess), aclmap.AnySystem},
		{"an unknown model", newFake(0xef53, posixAccess), aclmap.System{Model: 9}},
	}
	for _, c := range refused {
		if m, err := declare(c.fake.kernel(), 3, c.sys); !errors.Is(err, aclmap.ErrUnsupported) {
			t.Errorf("%s: %v, %v", c.name, m, err)
		}
	}

	// What aclmap.New does not take as an end of a copy is not a mount
	// either: a translator could never be made for it. Nothing is asked of
	// the kernel.
	for _, sys := range []aclmap.System{
		{Model: aclmap.POSIXACL, NumericIDs: true},
		{Model: aclmap.POSIXACL, POSIXBacked: true},
		{Model: aclmap.NFS4ACL, UnixSIDs: true},
		{Model: aclmap.SecurityDescriptor, ACLFlags: true},
		{Model: aclmap.SecurityDescriptor, NumericIDs: true},
	} {
		f := newFake(fsNFS, posixAccess, nfs4ACL, nfs4DACL, cifsNTSD)
		_, wantErr := aclmap.New(aclmap.Config{From: sys, To: sys})
		if wantErr == nil {
			t.Fatalf("New takes %+v", sys)
		}
		m, err := declare(f.kernel(), 3, sys)
		if m != nil || err == nil || !strings.Contains(err.Error(), wantErr.Error()) || len(f.calls) != 0 {
			t.Errorf("%+v: %v, %v, calls %v", sys, m, err, f.calls)
		}
		for _, sentinel := range []error{aclmap.ErrInvalid, aclmap.ErrUnsupported} {
			if errors.Is(wantErr, sentinel) != errors.Is(err, sentinel) {
				t.Errorf("%+v: New fails with %v and Declare with %v", sys, wantErr, err)
			}
		}
	}

	// A file system that fails is an error of its own.
	broken := newFake(fsNFS, nfs4ACL)
	broken.fail = map[attr]syscall.Errno{nfs4ACL: syscall.ESTALE}
	if _, err := declare(broken.kernel(), 3, aclmap.NFSv4); !errors.Is(err, syscall.ESTALE) || errors.Is(err, aclmap.ErrUnsupported) {
		t.Errorf("got %v", err)
	}
}

// TestWriteEntries: rule L12. On an SMB mount WriteEntries goes through the
// attribute that sets the entries alone, whatever attribute the mount reads
// from, and on every other mount it is Write.
func TestWriteEntries(t *testing.T) {
	res := aclmap.Result{System: aclmap.SMB, ACL: []byte{1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}
	for _, c := range []struct {
		name  string
		knows []attr
	}{
		{"a mount with system.cifs_ntsd", []attr{cifsNTSD, cifsACL}},
		{"a mount of a kernel before Linux 5.6", []attr{cifsACL}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(fsSMB2, c.knows...)
			m, err := probe(f.kernel(), 3)
			if err != nil {
				t.Fatal(err)
			}
			f.calls = nil
			if err := m.WriteEntries(4, &res); err != nil {
				t.Fatal(err)
			}
			if want := []string{"stat", "set system.cifs_acl"}; !slices.Equal(f.calls, want) {
				t.Errorf("calls %v, want %v", f.calls, want)
			}
			if !bytes.Equal(f.files[4].attrs[cifsACL], res.ACL) || f.files[4].attrs[cifsNTSD] != nil {
				t.Errorf("the entries went to the wrong attribute: %v", f.files[4].attrs)
			}
			if f.files[4].uid != 1000 || f.files[4].gid != 100 {
				t.Errorf("the owner changed: %d:%d", f.files[4].uid, f.files[4].gid)
			}
		})
	}

	// Write on the same mount sets the whole descriptor, and where the
	// server refuses that, the error says which call sets the entries.
	t.Run("the error of Write names it", func(t *testing.T) {
		f := newFake(fsSMB2, cifsNTSD, cifsACL)
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		for _, errno := range []syscall.Errno{syscall.EACCES, syscall.EPERM} {
			f.noSet = map[attr]syscall.Errno{cifsNTSD: errno}
			err = m.Write(4, &res)
			if !errors.Is(err, errno) || !strings.Contains(err.Error(), "WriteEntries") || !strings.Contains(err.Error(), "the descriptor it had") {
				t.Errorf("Write, %v: %v", errno, err)
			}
			// The entries alone still go through.
			if err := m.WriteEntries(4, &res); err != nil {
				t.Errorf("WriteEntries after %v: %v", errno, err)
			}
		}
		// A refusal of the entries says nothing of an owner.
		f.noSet = map[attr]syscall.Errno{cifsACL: syscall.EACCES}
		err = m.WriteEntries(4, &res)
		if !errors.Is(err, syscall.EACCES) || strings.Contains(err.Error(), "WriteEntries") || !strings.Contains(err.Error(), "the descriptor it had") {
			t.Errorf("WriteEntries refused: %v", err)
		}
	})

	// What the error says of the object after a failure is what is known
	// of it. A refusal changed nothing. An error that is no refusal can be
	// an answer that was lost after the server had stored the descriptor.
	t.Run("an error that is no refusal", func(t *testing.T) {
		f := newFake(fsSMB2, cifsNTSD, cifsACL)
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		for _, errno := range []syscall.Errno{syscall.EIO, syscall.EAGAIN, syscall.EHOSTDOWN, syscall.EINTR} {
			f.noSet = map[attr]syscall.Errno{cifsNTSD: errno, cifsACL: errno}
			for name, err := range map[string]error{"Write": m.Write(4, &res), "WriteEntries": m.WriteEntries(4, &res)} {
				if !errors.Is(err, errno) || strings.Contains(err.Error(), "it had") || !strings.Contains(err.Error(), "is not known") {
					t.Errorf("%s, %v: %v", name, errno, err)
				}
			}
		}
	})

	// A mount that was asked about system.cifs_ntsd was never asked about
	// the other attribute. If it does not know that one, the object is
	// not thereby on another file system.
	t.Run("an attribute the mount was not asked about", func(t *testing.T) {
		f := newFake(fsSMB2, cifsNTSD, cifsACL)
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		f.noSet = map[attr]syscall.Errno{cifsACL: syscall.EOPNOTSUPP}
		err = m.WriteEntries(4, &res)
		if !errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, ErrOtherFileSystem) {
			t.Errorf("WriteEntries: %v", err)
		}
		// Where it is the attribute of the mount, the answer does mean
		// another file system, for both calls.
		f = newFake(fsSMB2, cifsACL)
		if m, err = probe(f.kernel(), 3); err != nil {
			t.Fatal(err)
		}
		f.noSet = map[attr]syscall.Errno{cifsACL: syscall.EOPNOTSUPP}
		for name, err := range map[string]error{"Write": m.Write(4, &res), "WriteEntries": m.WriteEntries(4, &res)} {
			if !errors.Is(err, ErrOtherFileSystem) {
				t.Errorf("%s on a mount with system.cifs_acl alone: %v", name, err)
			}
		}
	})

	// Elsewhere there is nothing to leave out. WriteEntries makes the calls
	// Write makes and leaves the object as Write leaves it, whatever the
	// result is and whatever fails on the way.
	access, def := encode(t, "user::rwx,group::r-x,other::---,default:user::rwx,default:group::r-x,default:other::---")
	local := func() *fakeMount { return newFake(0xef53, posixAccess, posixDefault) }
	nfs := func() *fakeMount { return newFake(fsNFS, nfs4ACL) }
	plain := func() *fakeMount { return newFake(0x4d44) }
	posixFile := aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o750}
	posixDir := aclmap.Result{System: aclmap.POSIX, ACL: access, DefaultACL: def, Mode: 0o750, IsDir: true}
	nfsFile := aclmap.Result{System: aclmap.NFSv4, ACL: []byte{0, 0, 0, 0}, Mode: 0o640}
	for _, c := range []struct {
		name string
		fake func() *fakeMount
		sys  aclmap.System // what the mount is declared as; the zero value asks Probe
		fd   int
		res  aclmap.Result
		fail func(f *fakeMount)
	}{
		{"POSIX, a mode", local, aclmap.System{}, 4, aclmap.Result{System: aclmap.POSIX, Mode: 0o640, Trivial: true}, nil},
		{"POSIX, an ACL", local, aclmap.System{}, 4, posixFile, nil},
		{"POSIX, a special bit", local, aclmap.System{}, 4, aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o2750}, nil},
		{"POSIX, a directory with a default ACL", local, aclmap.System{}, 3, posixDir, nil},
		{"POSIX, a directory without one", local, aclmap.System{}, 3, aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o750, IsDir: true}, nil},
		{"POSIX, a result for a directory on a file", local, aclmap.System{}, 4, posixDir, nil},
		{"POSIX, a result for a file on a directory", local, aclmap.System{}, 3, posixFile, nil},
		{"POSIX, a result for another system", local, aclmap.System{}, 4, res, nil},
		{"POSIX, the ACL fails", local, aclmap.System{}, 4, posixFile, func(f *fakeMount) { f.noSet = map[attr]syscall.Errno{posixAccess: syscall.EIO} }},
		{"POSIX, the default ACL fails", local, aclmap.System{}, 3, posixDir, func(f *fakeMount) { f.noSet = map[attr]syscall.Errno{posixDefault: syscall.EDQUOT} }},
		{"POSIX, the fchmod fails", local, aclmap.System{}, 4, aclmap.Result{System: aclmap.POSIX, ACL: access, Mode: 0o2750}, func(f *fakeMount) { f.noChmod = syscall.EPERM }},
		{"POSIX, everything fails", local, aclmap.System{}, 4, posixFile, func(f *fakeMount) {
			f.noSet = map[attr]syscall.Errno{posixAccess: syscall.EIO}
			f.noChmod = syscall.EROFS
		}},
		{"NFSv4", nfs, aclmap.NFSv4, 4, nfsFile, nil},
		{"NFSv4, a special bit", nfs, aclmap.NFSv4, 4, aclmap.Result{System: aclmap.NFSv4, ACL: []byte{0, 0, 0, 0}, Mode: 0o4750}, nil},
		{"NFSv4, the ACL fails", nfs, aclmap.NFSv4, 4, nfsFile, func(f *fakeMount) { f.noSet = map[attr]syscall.Errno{nfs4ACL: syscall.EIO} }},
		{"no ACLs", plain, aclmap.System{}, 4, aclmap.Result{System: aclmap.POSIX, Mode: 0o640, Trivial: true}, nil},
		{"no ACLs, a result that needs one", plain, aclmap.System{}, 4, posixFile, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			type outcome struct {
				calls []string
				err   string
				mode  uint32
				attrs map[attr][]byte
			}
			run := func(write func(m *Mount, fd int, res *aclmap.Result) error) outcome {
				f := c.fake()
				var m *Mount
				var err error
				if c.sys == (aclmap.System{}) {
					m, err = probe(f.kernel(), 3)
				} else {
					m, err = declare(f.kernel(), 3, c.sys)
				}
				if err != nil {
					t.Fatal(err)
				}
				f.files[c.fd].mode |= 0o666 // open, so that a closing shows
				if c.fail != nil {
					c.fail(f)
				}
				f.calls = nil
				res := c.res
				o := outcome{}
				if err := write(m, c.fd, &res); err != nil {
					o.err = err.Error()
				}
				o.calls, o.mode, o.attrs = f.calls, f.files[c.fd].mode, f.files[c.fd].attrs
				return o
			}
			a := run(func(m *Mount, fd int, res *aclmap.Result) error { return m.Write(fd, res) })
			b := run(func(m *Mount, fd int, res *aclmap.Result) error { return m.WriteEntries(fd, res) })
			if len(a.calls) == 0 && a.err == "" {
				t.Fatal("Write did nothing and said nothing")
			}
			if !reflect.DeepEqual(a, b) {
				t.Errorf("Write and WriteEntries differ:\n%+v\n%+v", a, b)
			}
		})
	}
}

// A server that stands behind the fake mount for the test below. The fake
// keeps a mode and attributes side by side; a real file system keeps them in
// step, and what an fchmod does to an ACL is what the last resort of Write
// relies on.
type server int

const (
	// As Linux does for POSIX ACLs: setting the access ACL sets the
	// permission bits, and an fchmod rewrites the entries of the owner,
	// of the mask (of the group where there is no mask) and of the
	// others.
	serverPOSIX server = iota
	// No attributes: a mode is all there is.
	serverModes
	// An NFSv4 server that makes a new ACL from the mode on an fchmod.
	serverNFS4
	// An NFSv4 server that keeps the entries for named users and groups
	// through an fchmod, as some do.
	serverNFS4KeepsNames
	// An NFSv4 server that keeps POSIX ACLs, as the Linux NFS server
	// does: an fchmod rewrites the access ACL and leaves the default ACL,
	// which it shows as the entries a directory hands down.
	serverNFS4OverPOSIX
	// An SMB server: a descriptor, and a mode that is the mount's own.
	serverSMB
)

// injected is a fake kernel whose calls fail where the test says, with the
// server behind it.
type injected struct {
	f     *fakeMount
	srv   server
	acl   attr // the attribute of the mount
	at    map[int]bool
	errno syscall.Errno
	n     int
	log   []string
	// changes counts the calls that changed the object.
	changes int
}

func (j *injected) fails(what string) bool {
	j.n++
	if j.at[j.n] {
		j.log = append(j.log, what+" = "+j.errno.Error())
		return true
	}
	j.log = append(j.log, what)
	return false
}

func (j *injected) kernel() *kernel {
	k := j.f.kernel()
	return &kernel{
		fsType: k.fsType,
		get:    k.get,
		stat: func(fd int) (status, syscall.Errno) {
			if j.fails("stat") {
				return status{}, j.errno
			}
			return k.stat(fd)
		},
		set: func(fd int, a attr, value []byte) syscall.Errno {
			if j.fails("set " + attrNames[a]) {
				return j.errno
			}
			if errno := k.set(fd, a, value); errno != 0 {
				return errno
			}
			j.changes++
			if j.srv == serverPOSIX && a == posixAccess {
				var acl posixacl.ACL
				if posixacl.Decode(&acl, value) != nil {
					return syscall.EINVAL
				}
				file := j.f.files[fd]
				file.mode = file.mode&^0o777 | modeOfACL(&acl)
			}
			return 0
		},
		remove: func(fd int, a attr) syscall.Errno {
			if j.fails("remove " + attrNames[a]) {
				return j.errno
			}
			errno := k.remove(fd, a)
			if errno == 0 {
				j.changes++
			}
			return errno
		},
		chmod: func(fd int, mode uint32) syscall.Errno {
			if j.fails(fmt.Sprintf("chmod %04o", mode)) {
				return j.errno
			}
			if errno := k.chmod(fd, mode); errno != 0 {
				return errno
			}
			j.changes++
			file := j.f.files[fd]
			switch j.srv {
			case serverPOSIX:
				if raw, ok := file.attrs[posixAccess]; ok {
					var acl posixacl.ACL
					if posixacl.Decode(&acl, raw) != nil {
						return syscall.EIO
					}
					chmodACL(&acl, mode)
					file.attrs[posixAccess], _ = posixacl.Append(nil, &acl)
				}
			case serverNFS4, serverNFS4KeepsNames, serverNFS4OverPOSIX:
				var old, acl nfs4acl.ACL
				if raw, ok := file.attrs[j.acl]; ok && j.srv != serverNFS4 {
					if j.decode(&old, raw) != nil {
						return syscall.EIO
					}
				}
				for i, who := range []string{nfs4acl.Owner, nfs4acl.Group, nfs4acl.Everyone} {
					var mask uint32
					bits := mode >> (6 - 3*i) & 7
					if bits&4 != 0 {
						mask |= nfs4acl.ReadData
					}
					if bits&2 != 0 {
						mask |= nfs4acl.WriteData | nfs4acl.AppendData
					}
					if bits&1 != 0 {
						mask |= nfs4acl.Execute
					}
					if mask != 0 || i == 0 {
						acl.ACEs = append(acl.ACEs, nfs4acl.ACE{Type: nfs4acl.Allow, Mask: mask | nfs4acl.ReadAttributes | nfs4acl.ReadACL | nfs4acl.Synchronize, Who: who})
					}
				}
				for _, e := range old.ACEs {
					switch {
					case j.srv == serverNFS4KeepsNames && !nfs4acl.IsSpecial(e.Who):
						acl.ACEs = append(acl.ACEs, e)
					case j.srv == serverNFS4OverPOSIX && e.Flags&(nfs4acl.FileInherit|nfs4acl.DirectoryInherit) != 0:
						// The default ACL: it applies to new objects alone.
						e.Flags |= nfs4acl.InheritOnly
						acl.ACEs = append(acl.ACEs, e)
					}
				}
				acl.HasFlags = j.acl == nfs4DACL
				file.attrs[j.acl], _ = nfs4acl.Append(nil, &acl)
			}
			return 0
		},
	}
}

func (j *injected) decode(a *nfs4acl.ACL, raw []byte) error {
	if j.acl == nfs4DACL {
		return nfs4acl.DecodeFlagged(a, raw)
	}
	return nfs4acl.Decode(a, raw)
}

// showsMode finds the mode an error says the object shows.
var showsMode = regexp.MustCompile(`shows ([0-7]{4})`)

// modeOfACL returns the permission bits Linux shows for an access ACL: the
// owner's entry, the mask or without one the group's entry, and the others'.
func modeOfACL(a *posixacl.ACL) uint32 {
	var owner, group, mask, other uint32
	hasMask := false
	for _, e := range a.Entries {
		switch e.Tag {
		case posixacl.UserObj:
			owner = uint32(e.Perm)
		case posixacl.GroupObj:
			group = uint32(e.Perm)
		case posixacl.Mask:
			mask, hasMask = uint32(e.Perm), true
		case posixacl.Other:
			other = uint32(e.Perm)
		}
	}
	if hasMask {
		group = mask
	}
	return owner<<6 | group<<3 | other
}

// chmodACL does to an access ACL what an fchmod does on Linux.
func chmodACL(a *posixacl.ACL, mode uint32) {
	hasMask := slices.ContainsFunc(a.Entries, func(e posixacl.Entry) bool { return e.Tag == posixacl.Mask })
	for i := range a.Entries {
		switch e := &a.Entries[i]; {
		case e.Tag == posixacl.UserObj:
			e.Perm = posixacl.Perm(mode >> 6 & 7)
		case e.Tag == posixacl.Mask, e.Tag == posixacl.GroupObj && !hasMask:
			e.Perm = posixacl.Perm(mode >> 3 & 7)
		case e.Tag == posixacl.Other:
			e.Perm = posixacl.Perm(mode & 7)
		}
	}
}

// state is everything about an object that says who gets at it.
type state struct {
	mode        uint32
	access, def []byte
	hasDef      bool
}

func (j *injected) state(fd int) state {
	file := j.f.files[fd]
	s := state{mode: file.mode & 0o7777, access: bytes.Clone(file.attrs[j.acl])}
	if j.srv == serverPOSIX {
		s.access = bytes.Clone(file.attrs[posixAccess])
		s.def, s.hasDef = file.attrs[posixDefault]
		s.def = bytes.Clone(s.def)
	}
	return s
}

func (s state) same(o state) bool {
	return s.mode == o.mode && bytes.Equal(s.access, o.access) && bytes.Equal(s.def, o.def) && s.hasDef == o.hasDef
}

// closed says whether nobody but the owner gets at the object, and for a
// directory with POSIX ACLs whether what is made in it will be so too. It
// returns a word on why not.
func (j *injected) closed(fd int) string {
	file := j.f.files[fd]
	switch j.srv {
	case serverPOSIX, serverModes:
		// With POSIX ACLs the group bits are the mask, which caps every
		// entry but the owner's and the others'.
		if file.mode&0o077 != 0 {
			return fmt.Sprintf("mode %04o", file.mode&0o7777)
		}
		if def, ok := file.attrs[posixDefault]; ok {
			var acl posixacl.ACL
			if posixacl.Decode(&acl, def) != nil {
				return "a default ACL that does not decode"
			}
			for _, e := range acl.Entries {
				if e.Tag != posixacl.UserObj && e.Perm != 0 {
					return "a default ACL that hands down " + posixacl.Format(nil, &acl)
				}
			}
		}
	case serverNFS4, serverNFS4KeepsNames, serverNFS4OverPOSIX:
		var acl nfs4acl.ACL
		if j.decode(&acl, file.attrs[j.acl]) != nil {
			return "an ACL that does not decode"
		}
		for _, e := range acl.ACEs {
			if e.Type == nfs4acl.Allow && e.Who != nfs4acl.Owner && e.Mask&^(nfs4acl.ReadAttributes|nfs4acl.ReadACL|nfs4acl.Synchronize) != 0 {
				if e.Flags&nfs4acl.InheritOnly != 0 {
					return "an entry that hands down to " + e.Who
				}
				return "an entry for " + e.Who
			}
		}
	case serverSMB:
		return "a descriptor, which nothing here closes"
	}
	return ""
}

// TestWriteFailsAtEveryCall: rule L4, taken as far as it goes. Every call
// Write makes is made to fail, alone and together with every later one, for
// each kind of mount, of object and of result, and after each run the object
// is looked at.
//
//   - A Write that fails after it changed the object leaves it closed to
//     everyone but its owner, or its error says in so many words why it
//     could not.
//   - An error never says more than is so: not "closed" of an object that is
//     open, and not that the object has what it had when it has not.
//   - A Write that fails before it changed anything has changed nothing.
//   - The error always holds the errno that caused it.
//   - A mode the error says the object shows is the mode it has, and when
//     the last resort itself failed the error says that and nothing else.
//
// (A look at the mode that failed after an fchmod on a file system without
// ACLs returned its error and left the object as the fchmod had made it; a
// test of an independent reviewer found that, and no test here did. A later
// one found the error calling an object closed on a file system whose fchmod
// does nothing, and a directory on a Linux NFS server called closed that
// still handed its old entries down: the last kind of mount in the list and
// the server behind "a Linux NFS server" are for those.)
func TestWriteFailsAtEveryCall(t *testing.T) {
	access, def := encode(t, "user::rwx,group::r-x,group:2001:rwx,mask::rwx,other::r-x,default:user::rwx,default:group::rwx,default:group:2001:rwx,default:mask::rwx,default:other::r-x")
	wide, _ := encode(t, "user::rw-,user:1001:rw-,group::---,mask::rw-,other::---")
	inherited, _ := encode(t, "user::rwx,user:1001:rwx,group::rwx,mask::rwx,other::rwx")
	nfs := func(sys aclmap.System, text string) []byte {
		t.Helper()
		acl, err := nfs4acl.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		acl.HasFlags = sys.ACLFlags
		raw, err := nfs4acl.Append(nil, &acl)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	type kind struct {
		name     string
		srv      server
		fsType   uint32
		knows    []attr
		declared aclmap.System
		quiet    bool // every fchmod returns no error and does nothing
	}
	type object struct {
		name   string
		isDir  bool
		mode   uint32
		hasACL bool // it has what its directory handed down
	}
	type goal struct {
		name string
		res  aclmap.Result
	}
	objects := []object{
		{"a file as it was made", false, 0o600, false},
		{"a file open to everybody", false, 0o666, false},
		{"a file with what its directory handed down", false, 0o660, true},
		{"a file with all three bits", false, 0o7777, false},
		{"a directory as it was made", true, 0o700, false},
		{"a directory open to everybody", true, 0o777, false},
		{"a directory with what its directory handed down", true, 0o2770, true},
		{"a sticky directory open to everybody", true, 0o1777, false},
	}
	total, failed, said := 0, 0, map[string]int{}
	for _, k := range []kind{
		{"POSIX ACLs", serverPOSIX, 0xef53, []attr{posixAccess, posixDefault}, aclmap.System{}, false},
		{"no ACLs", serverModes, 0x4d44, nil, aclmap.System{}, false},
		{"NFSv4", serverNFS4, fsNFS, []attr{nfs4ACL}, aclmap.NFSv4, false},
		{"NFSv4.1", serverNFS4, fsNFS, []attr{nfs4DACL, nfs4ACL}, aclmap.NFSv41, false},
		{"NFSv4, a server that keeps names", serverNFS4KeepsNames, fsNFS, []attr{nfs4ACL}, aclmap.NFSv4, false},
		{"NFSv4.1, a server that keeps names", serverNFS4KeepsNames, fsNFS, []attr{nfs4DACL, nfs4ACL}, aclmap.NFSv41, false},
		{"a Linux NFS server", serverNFS4OverPOSIX, fsNFS, []attr{nfs4ACL}, aclmap.LinuxNFSServer, false},
		{"SMB", serverSMB, fsSMB2, []attr{cifsNTSD}, aclmap.System{}, false},
		{"no ACLs, and modes that the mount makes", serverModes, 0x4d44, nil, aclmap.System{}, true},
	} {
		// mount makes a fresh fake and a Mount on it.
		mount := func() (*injected, *Mount) {
			t.Helper()
			f := newFake(k.fsType, k.knows...)
			f.quietMode = k.quiet
			j := &injected{f: f, srv: k.srv, at: map[int]bool{}}
			var m *Mount
			var err error
			if k.declared == (aclmap.System{}) {
				m, err = probe(f.kernel(), 3)
			} else {
				m, err = declare(f.kernel(), 3, k.declared)
			}
			if err != nil {
				t.Fatal(err)
			}
			j.acl = m.acl
			m.k = j.kernel()
			return j, m
		}
		_, m0 := mount()
		sys := m0.System()
		var goals []goal
		switch k.srv {
		case serverPOSIX:
			goals = []goal{
				{"a mode", aclmap.Result{System: sys, Mode: 0o640, Trivial: true}},
				{"a mode for the others alone", aclmap.Result{System: sys, Mode: 0o604, Trivial: true}},
				{"an ACL", aclmap.Result{System: sys, ACL: wide, Mode: 0o660}},
				{"an ACL and a default ACL", aclmap.Result{System: sys, ACL: access, DefaultACL: def, Mode: 0o775}},
				{"an ACL and the set-group-id bit", aclmap.Result{System: sys, ACL: access, Mode: 0o2775}},
				{"a mode and the set-user-id bit", aclmap.Result{System: sys, Mode: 0o4750, Trivial: true}},
				{"a mode without a bit for the owner", aclmap.Result{System: sys, Mode: 0o044, Trivial: true}},
				{"a sticky mode", aclmap.Result{System: sys, Mode: 0o1777, Trivial: true}},
			}
		case serverModes:
			goals = []goal{
				{"a mode", aclmap.Result{System: sys, Mode: 0o640, Trivial: true}},
				{"a mode for the others alone", aclmap.Result{System: sys, Mode: 0o604, Trivial: true}},
				{"a mode and the set-group-id bit", aclmap.Result{System: sys, Mode: 0o2750, Trivial: true}},
				{"both bits of a directory", aclmap.Result{System: sys, Mode: 0o3775, Trivial: true}},
				{"a mode without a bit for the owner", aclmap.Result{System: sys, Mode: 0o044, Trivial: true}},
				{"a mode without any bit", aclmap.Result{System: sys, Mode: 0, Trivial: true}},
				{"a mode for the owner and the set-user-id bit", aclmap.Result{System: sys, Mode: 0o4700, Trivial: true}},
			}
		case serverNFS4, serverNFS4KeepsNames, serverNFS4OverPOSIX:
			goals = []goal{
				{"an ACL of the three roles", aclmap.Result{System: sys, ACL: nfs(sys, "A::OWNER@:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:rtcy"), Mode: 0o644, Trivial: true}},
				{"an ACL with names", aclmap.Result{System: sys, ACL: nfs(sys, "A::OWNER@:rwatTcCy\nA:g:eng@example.com:rwatcy\nA::alice@example.com:rtcy\nA::EVERYONE@:rtcy"), Mode: 0o664}},
				{"an ACL and the set-group-id bit", aclmap.Result{System: sys, ACL: nfs(sys, "A::OWNER@:rwaxtTcCy\nA::GROUP@:rwaxtcy"), Mode: 0o2770, Trivial: true}},
				{"an ACL without a bit for the owner", aclmap.Result{System: sys, ACL: nfs(sys, "A::EVERYONE@:rtcy"), Mode: 0o044}},
			}
		case serverSMB:
			goals = []goal{{"a descriptor", aclmap.Result{System: sys, ACL: bytes.Repeat([]byte{1}, 20)}}}
		}
		for _, o := range objects {
			for _, g := range goals {
				for _, errno := range []syscall.Errno{syscall.EIO, syscall.EOPNOTSUPP, syscall.EPERM, syscall.EDQUOT} {
					for _, notInGroup := range []bool{false, true} {
						// Every set of calls to fail: each call alone, then
						// each with every set of later ones.
						todo := [][]int{nil}
						for len(todo) > 0 {
							at := todo[0]
							todo = todo[1:]
							j, m := mount()
							j.errno = errno
							j.f.notInGroup = notInGroup
							for _, n := range at {
								j.at[n] = true
							}
							fd := 4
							if o.isDir {
								fd = 3
							}
							file := j.f.files[fd]
							file.mode = file.mode&^0o7777 | o.mode
							if o.hasACL {
								switch k.srv {
								case serverPOSIX:
									file.attrs[posixAccess] = bytes.Clone(inherited)
									if o.isDir {
										file.attrs[posixDefault] = bytes.Clone(inherited)
									}
								case serverNFS4, serverNFS4KeepsNames, serverNFS4OverPOSIX:
									text := "A::OWNER@:rwaxtTcCy\nA::bob@example.com:rwaxtcy\nA:g:all@example.com:rwaxtcy\nA::EVERYONE@:rwaxtcy"
									if o.isDir {
										// And what it hands down in its turn.
										text += "\nA:fdi:carol@example.com:rwaxtcy\nA:fdi:EVERYONE@:rwaxtcy"
									}
									file.attrs[m.acl] = nfs(sys, text)
								}
							}
							if k.srv == serverSMB {
								file.attrs[cifsNTSD] = bytes.Repeat([]byte{7}, 30)
							}
							res := g.res
							res.IsDir = o.isDir
							if !o.isDir {
								res.DefaultACL = nil
							}
							before := j.state(fd)
							err := m.Write(fd, &res)
							after := j.state(fd)
							total++
							label := fmt.Sprintf("%s: %s <- %s, calls %v", k.name, o.name, g.name, j.log)
							// Later calls to fail as well.
							last := 0
							if len(at) > 0 {
								last = at[len(at)-1]
							}
							for n := last + 1; n <= j.n; n++ {
								todo = append(todo, append(slices.Clone(at), n))
							}
							if err == nil {
								if strings.Contains(strings.Join(j.log, ","), " = ") {
									t.Errorf("a call failed and Write did not: %s", label)
								}
								continue
							}
							failed++
							text := err.Error()
							if !errors.Is(err, errno) && !errors.Is(err, ErrModeNotKept) && !errors.Is(err, aclmap.ErrUnsupported) && !errors.Is(err, aclmap.ErrInvalid) {
								t.Errorf("the error does not hold its cause: %s: %v", label, err)
							}
							open := j.closed(fd)
							saysClosed := strings.Contains(text, "the object is left closed to everyone but its owner")
							saysHad := strings.Contains(text, "the object has the mode it had") || strings.Contains(text, "the object has the mode and the ACL it had") ||
								strings.Contains(text, "the object has the descriptor it had") || strings.Contains(text, "the object has what it had")
							// What the error may say when it could not close
							// the object, each with what it means.
							whyNot := ""
							for _, phrase := range []string{
								"failed too",                      // the last resort failed as well
								"unless the server keeps entries", // an fchmod on a server that keeps NFSv4 ACLs
								"could not be closed as well",     // the default ACL of a directory
								"hands down to new objects, from before this write or from the result, is not taken away", // a directory, where the mode was all that could be set
								"as open as the mount makes it", // a file system that keeps no mode per file
								"cannot be known from here",     // an object of another file system
								"could not be looked at",        // the look after the closing fchmod failed
							} {
								if strings.Contains(text, phrase) {
									whyNot = phrase
								}
							}
							// The last call of all was the closing fchmod, and
							// it failed: nothing else may be said of how the
							// object was left.
							if last := j.log[len(j.log)-1]; j.changes > 0 && strings.HasPrefix(last, "chmod ") && strings.Contains(last, " = ") && whyNot != "failed too" {
								t.Errorf("the closing fchmod failed, and the error does not say so: %s: %v", label, err)
							}
							if m := showsMode.FindStringSubmatch(text); m != nil && m[1] != fmt.Sprintf("%04o", after.mode) {
								t.Errorf("the error says the object shows %s, and it has %04o: %s: %v", m[1], after.mode, label, err)
							}
							switch {
							case saysClosed && saysHad:
								t.Errorf("the error says two things: %s: %v", label, err)
							case saysClosed && open != "" && whyNot != "could not be closed as well":
								t.Errorf("the error says closed, and the object has %s: %s: %v", open, label, err)
							case saysHad && !after.same(before):
								t.Errorf("the error says the object has what it had, and it has not: %s: %v", label, err)
							case j.changes == 0 && !after.same(before):
								t.Errorf("changed, and no call changed anything: %s", label)
							case j.changes > 0 && open != "" && whyNot == "":
								t.Errorf("NOT CLOSED after the object was changed (%s), and the error does not say so: %s: %v", open, label, err)
							case j.changes > 0 && !saysClosed && whyNot == "":
								t.Errorf("the error does not say how the object was left: %s: %v", label, err)
							}
							switch {
							case saysClosed && whyNot == "":
								said["closed"]++
							case saysHad:
								said["as it was"]++
							case whyNot != "":
								said[whyNot]++
							default:
								said["nothing was changed, and nothing is said"]++
							}
						}
					}
				}
			}
		}
	}
	if total < 10000 || failed < 8000 {
		t.Errorf("%d runs of Write, %d failed: too few to mean much", total, failed)
	}
	t.Logf("%d runs of Write, %d failed; what the errors said: %v", total, failed, said)
}

// TestForeignACLToRealFile takes an ACL as an NFSv4 mount and a cifs mount
// would hand it over, which here is a model of such a mount, and carries it
// all the way into a real file: read, translated, written, and then read
// back by the kernel and by getfacl.
func TestForeignACLToRealFile(t *testing.T) {
	dir, to := liveDir(t)
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	ids, err := idmap.NewTable([]idmap.Entry{
		{Kind: aclmap.KindUser, ID: uid, Name: "alice@example.com", SID: "S-1-5-21-1-2-3-1000"},
		{Kind: aclmap.KindUser, ID: uid + 1, Name: "bob@example.com", SID: "S-1-5-21-1-2-3-1001"},
		{Kind: aclmap.KindGroup, ID: gid, Name: "staff@example.com", SID: "S-1-5-21-1-2-3-513"},
		{Kind: aclmap.KindGroup, ID: gid + 1, Name: "eng@example.com", SID: "S-1-5-21-1-2-3-2001"},
		{Kind: aclmap.KindGroup, ID: gid + 2, Name: "qa@example.com", SID: "S-1-5-21-1-2-3-2002"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to.System(), Resolver: ids})
	if err != nil {
		t.Fatal(err)
	}
	text := func(s string) string {
		r := strings.NewReplacer("UID1", itoa(uid+1), "GID1", itoa(gid+1), "GID2", itoa(gid+2))
		return r.Replace(s)
	}

	t.Run("from an NFSv4 mount", func(t *testing.T) {
		acl, err := nfs4acl.Parse(`
			A::OWNER@:rwatTcCy
			D:g:qa@example.com:wa
			A:g:eng@example.com:rwatcy
			A::bob@example.com:rtcy
			A::GROUP@:rtcy
			A::EVERYONE@:tcy
		`)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := nfs4acl.Append(nil, &acl)
		if err != nil {
			t.Fatal(err)
		}
		fake := newFake(fsNFS, nfs4ACL)
		fake.files[4] = &fakeFile{mode: syscall.S_IFREG | 0o640, uid: uid, gid: gid, attrs: map[attr][]byte{nfs4ACL: raw}}
		from, err := declare(fake.kernel(), 3, aclmap.NFSv4)
		if err != nil {
			t.Fatal(err)
		}
		got, level := carry(t, tr, from, to, 4, filepath.Join(dir, "from-nfs4"))
		// eng loses writing, which a member of qa must not get. qa itself
		// has a deny and nothing else, and nobody gives it reading.
		want := text("user::rw-\nuser:UID1:r--\ngroup::r--\ngroup:GID1:r--\ngroup:GID2:---\nmask::r--\nother::---")
		if got != want || level != aclmap.Conservative {
			t.Errorf("level %v, the file has:\n%s\nwant:\n%s", level, got, want)
		}
	})

	t.Run("from a cifs mount", func(t *testing.T) {
		sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-513)(A;;0x1301bf;;;S-1-5-21-1-2-3-2001)")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ntsd.Append(nil, &sd)
		if err != nil {
			t.Fatal(err)
		}
		fake := newFake(fsSMB2, cifsNTSD)
		fake.files[4] = &fakeFile{mode: syscall.S_IFREG | 0o755, attrs: map[attr][]byte{cifsNTSD: raw}}
		from, err := probe(fake.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		got, level := carry(t, tr, from, to, 4, filepath.Join(dir, "from-cifs"))
		want := text("user::rwx\ngroup::r-x\ngroup:GID1:rwx\nmask::rwx\nother::---")
		if got != want || level != aclmap.Equivalent {
			t.Errorf("level %v, the file has:\n%s\nwant:\n%s", level, got, want)
		}
	})
}

// carry reads the ACL of srcFD on the mount from, translates it and writes it
// to a new file at path on the mount to. It returns the ACL the kernel then
// shows for the file, as text, and the level of the translation.
func carry(t *testing.T, tr *aclmap.Translator, from, to *Mount, srcFD int, path string) (string, aclmap.Level) {
	t.Helper()
	src, err := from.Read(srcFD, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.Translate(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := to.Write(int(out.Fd()), &res); err != nil {
		t.Fatal(err)
	}

	back, err := to.Read(int(out.Fd()), nil)
	if err != nil {
		t.Fatal(err)
	}
	var acl posixacl.ACL
	if err := posixacl.Decode(&acl, back.ACL); err != nil {
		t.Fatal(err)
	}
	if acl.Mode() != back.Mode&0o777 {
		t.Errorf("mode %04o does not go with the ACL, which makes %04o", back.Mode, acl.Mode())
	}
	got := strings.TrimSpace(acl.String())
	if tool, err := exec.LookPath("getfacl"); err == nil {
		said, err := exec.Command(tool, "--omit-header", "--numeric", "--absolute-names", path).Output()
		if err != nil {
			t.Fatalf("getfacl: %v", err)
		}
		if strings.TrimSpace(string(said)) != got {
			t.Errorf("getfacl says:\n%s\nthe attribute says:\n%s", said, got)
		}
	}
	return got, res.Level
}

// TestObjectOfAnotherFileSystem: a walk that goes down a tree comes to
// objects of another file system where one is mounted below it. Such an
// object does not answer to the ACL attribute of the mount. (That answer was
// read as "this file has no ACL", and the mode went across alone: for a file
// with a POSIX ACL a mode whose group bits are the mask.)
func TestObjectOfAnotherFileSystem(t *testing.T) {
	access, def := encode(t, "user::rw-,group::---,group:2001:rw-,mask::rw-,other::---,default:user::rwx,default:group::---,default:other::---")
	for _, c := range []struct {
		name     string
		fake     *fakeMount
		declared aclmap.System
		// elsewhere is what the file system of the stray objects knows.
		elsewhere []attr
	}{
		{"a local file system, and below it one without ACLs", newFake(0xef53, posixAccess, posixDefault), aclmap.System{}, []attr{}},
		{"a local file system, and below it an NFSv4 mount", newFake(0xef53, posixAccess, posixDefault), aclmap.System{}, []attr{nfs4ACL}},
		{"NFSv3, and below it a file system without ACLs", newFake(fsNFS, posixAccess, posixDefault), aclmap.System{}, []attr{}},
		{"an NFSv4 mount, and below it a local file system", newFake(fsNFS, nfs4ACL), aclmap.NFSv4, []attr{posixAccess, posixDefault}},
		{"an NFSv4.1 mount, and below it a local file system", newFake(fsNFS, nfs4DACL, nfs4ACL), aclmap.NFSv41, []attr{posixAccess, posixDefault}},
		{"a Linux NFS server, and below it a local file system", newFake(fsNFS, nfs4ACL), aclmap.LinuxNFSServer, []attr{posixAccess, posixDefault}},
		{"an SMB mount, and below it a local file system", newFake(fsSMB2, cifsNTSD), aclmap.System{}, []attr{posixAccess, posixDefault}},
		{"an SMB mount of an older kernel, and below it one without ACLs", newFake(fsSMB2, cifsACL), aclmap.System{}, []attr{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := c.fake
			var m *Mount
			var err error
			if c.declared == (aclmap.System{}) {
				m, err = probe(f.kernel(), 3)
			} else {
				m, err = declare(f.kernel(), 3, c.declared)
			}
			if err != nil {
				t.Fatal(err)
			}
			// A file and a directory of the other file system, with the
			// mode a POSIX ACL shows: the group bits are the mask.
			f.files[5] = &fakeFile{mode: syscall.S_IFREG | 0o660, uid: 1000, gid: 100, dev: 77, knows: c.elsewhere, attrs: map[attr][]byte{}}
			f.files[6] = &fakeFile{mode: syscall.S_IFDIR | 0o770, uid: 1000, gid: 100, dev: 77, knows: c.elsewhere, attrs: map[attr][]byte{}}
			if slices.Contains(c.elsewhere, posixAccess) {
				f.files[5].attrs[posixAccess] = access
				f.files[6].attrs[posixAccess], f.files[6].attrs[posixDefault] = access, def
			}
			for _, fd := range []int{5, 6} {
				src, err := m.Read(fd, nil)
				if !errors.Is(err, ErrOtherFileSystem) || src.Mode != 0 || src.ACL != nil {
					t.Errorf("Read of fd %d: %+v, %v", fd, src, err)
				}
				src, err = m.ReadACL(fd, fd == 6, make([]byte, BufferSize))
				if !errors.Is(err, ErrOtherFileSystem) || src.ACL != nil {
					t.Errorf("ReadACL of fd %d: %+v, %v", fd, src, err)
				}
			}
			// The objects of the mount itself are read as before.
			if _, err := m.Read(4, nil); err != nil {
				t.Errorf("a file of the mount: %v", err)
			}
			// Writing there fails as well, with the same error. (On an
			// SMB mount it was an error that matched nothing.)
			had := f.files[5].mode
			res := aclmap.Result{System: m.System(), ACL: []byte{0, 0, 0, 0}, Mode: 0o664}
			if m.sys.Model == aclmap.POSIXACL {
				res.ACL = nil
				res.Trivial = true
			}
			err = m.Write(5, &res)
			if !errors.Is(err, ErrOtherFileSystem) {
				t.Fatalf("Write: %v", err)
			}
			// No such error calls the object closed: what a mode closes
			// on a file system the Mount was not made for is not known.
			// (It said "left closed to everyone but its owner".)
			if strings.Contains(err.Error(), "closed") {
				t.Errorf("Write says more than it can know: %v", err)
			}
			if m.sys.Model == aclmap.SecurityDescriptor {
				// A descriptor has no mode to fall back on: nothing
				// was changed, and the error says so.
				if f.files[5].mode != had || !strings.Contains(err.Error(), "the object has what it had") {
					t.Errorf("after Write the object has mode %04o, and had %04o: %v", f.files[5].mode&0o7777, had&0o7777, err)
				}
				return
			}
			// Elsewhere the mode is set to the owner's bits, which opens
			// nothing on any file system.
			if got := f.files[5].mode & 0o7777; got != 0o600 || !strings.Contains(err.Error(), "cannot be known from here") {
				t.Errorf("after Write the object has mode %04o, and had %04o: %v", got, had&0o7777, err)
			}
			// And no default ACL is written to a place that is not ours.
			res.IsDir = true
			res.Mode = 0o775
			if err = m.Write(6, &res); !errors.Is(err, ErrOtherFileSystem) || strings.Contains(err.Error(), "closed") {
				t.Errorf("Write to the directory: %v", err)
			}
			if m.sys.Model == aclmap.POSIXACL && !slices.Contains(c.elsewhere, posixAccess) {
				if _, has := f.files[6].attrs[posixDefault]; has {
					t.Error("a default ACL was written to an object of another file system")
				}
			}
		})
	}
}

// TestObjectOfAnotherDevice: a file system without ACLs has no attribute an
// object could fail to answer to. There the device tells: the mode of an
// object of another file system may be the mask of an ACL, and a mode
// written to it may open entries that cannot be seen from here.
func TestObjectOfAnotherDevice(t *testing.T) {
	f := newFake(0x4d44) // vfat
	for _, file := range f.files {
		file.dev = 8<<8 | 1 // 8:1
	}
	m, err := probe(f.kernel(), 3)
	if err != nil || m.HasACLs() {
		t.Fatal(m, err)
	}
	access, _ := encode(t, "user::rw-,group::---,group:2001:rw-,mask::rw-,other::---")
	f.files[5] = &fakeFile{mode: syscall.S_IFREG | 0o660, uid: 1000, gid: 100, dev: 8<<8 | 2, knows: []attr{posixAccess, posixDefault}, attrs: map[attr][]byte{posixAccess: access}}

	f.calls = nil
	src, err := m.Read(5, nil)
	if !errors.Is(err, ErrOtherFileSystem) || src.Mode != 0 || !strings.Contains(err.Error(), "8:1") || !strings.Contains(err.Error(), "8:2") {
		t.Errorf("Read: %+v, %v", src, err)
	}
	res := aclmap.Result{System: aclmap.POSIX, Mode: 0o664, Trivial: true}
	if err := m.Write(5, &res); !errors.Is(err, ErrOtherFileSystem) {
		t.Errorf("Write: %v", err)
	}
	// Nothing was asked of the object but what it is, and nothing changed.
	if !slices.Equal(f.calls, []string{"stat", "stat"}) || f.files[5].mode&0o7777 != 0o660 {
		t.Errorf("calls %v, mode %04o", f.calls, f.files[5].mode&0o7777)
	}
	// An object of the mount, on its device.
	if src, err := m.Read(4, nil); err != nil || src.Mode != 0o640 {
		t.Errorf("%+v, %v", src, err)
	}
	if err := m.Write(4, &res); err != nil || f.files[4].mode&0o7777 != 0o664 {
		t.Errorf("%v, mode %04o", err, f.files[4].mode&0o7777)
	}
}

// TestLiveOtherFileSystem: the same on the running kernel, with a file of
// /proc, which keeps no ACLs and is a device of its own.
func TestLiveOtherFileSystem(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	m, err := Probe(int(dir.Fd()))
	if err != nil {
		t.Skip(err)
	}
	stray, err := os.Open("/proc/self/status")
	if err != nil {
		t.Skip(err)
	}
	defer stray.Close()
	src, err := m.Read(int(stray.Fd()), nil)
	if !errors.Is(err, ErrOtherFileSystem) {
		t.Errorf("a file of /proc read through a %v: %+v, %v", m, src, err)
	}
	t.Logf("%v: %v", m, err)
	// A file of the mount itself.
	own, err := os.CreateTemp(dir.Name(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if _, err := m.Read(int(own.Fd()), nil); err != nil {
		t.Errorf("a file of the mount: %v", err)
	}
}

// TestNoACLsAndABitThatDoesNotStay: Write on a file system without ACLs sets
// the mode and looks whether the special bits stayed. When one did not, the
// object is closed like any other that Write could not finish: the mode of
// the result was written on the understanding that the bit is there. (It was
// left with the permission bits of the result.)
func TestNoACLsAndABitThatDoesNotStay(t *testing.T) {
	f := newFake(0x4d44)
	m, err := probe(f.kernel(), 3)
	if err != nil {
		t.Fatal(err)
	}
	f.notInGroup = true
	f.calls = nil
	res := aclmap.Result{System: aclmap.POSIX, IsDir: true, Mode: 0o2775, Trivial: true}
	err = m.Write(3, &res)
	if !errors.Is(err, ErrModeNotKept) || !strings.Contains(err.Error(), "closed to everyone but its owner") {
		t.Fatalf("got %v", err)
	}
	if got := f.files[3].mode & 0o7777; got != 0o700 {
		t.Errorf("the directory is left with mode %04o, want 0700", got)
	}
	// The last call is the look at what the closing fchmod did.
	if want := []string{"stat", "chmod 2775", "stat", "chmod 2700", "stat"}; !slices.Equal(f.calls, want) {
		t.Errorf("calls %v, want %v", f.calls, want)
	}
	// A mode that cannot be set at all changes nothing, and the error
	// says so.
	f = newFake(0x4d44)
	if m, err = probe(f.kernel(), 3); err != nil {
		t.Fatal(err)
	}
	f.noChmod = syscall.EPERM
	err = m.Write(4, &aclmap.Result{System: aclmap.POSIX, Mode: 0o664, Trivial: true})
	if !errors.Is(err, syscall.EPERM) || strings.Contains(err.Error(), "closed") || !strings.Contains(err.Error(), "the mode it had") || f.files[4].mode&0o7777 != 0o640 {
		t.Errorf("%v, mode %04o", err, f.files[4].mode&0o7777)
	}
}

// keepsNames is a server that keeps NFSv4 ACLs, takes none from this client
// and keeps the entries for named users and groups through a chmod, as some
// do: it rewrites the entries of the three roles for the new mode and leaves
// the others.
func keepsNames(f *fakeMount, a attr) *kernel {
	k := f.kernel()
	chmod := k.chmod
	k.set = func(fd int, _ attr, value []byte) syscall.Errno {
		f.calls = append(f.calls, "set "+attrNames[a])
		return syscall.EACCES
	}
	k.chmod = func(fd int, mode uint32) syscall.Errno {
		if errno := chmod(fd, mode); errno != 0 {
			return errno
		}
		var acl, kept nfs4acl.ACL
		if err := nfs4acl.Decode(&acl, f.files[fd].attrs[a]); err != nil {
			return syscall.EIO
		}
		for _, e := range acl.ACEs {
			if !nfs4acl.IsSpecial(e.Who) {
				kept.ACEs = append(kept.ACEs, e)
			}
		}
		f.files[fd].attrs[a], _ = nfs4acl.Append(nil, &kept)
		return 0
	}
	return k
}

// TestLastResortOnNFS4: when a server refuses the ACL and the ACL of one
// entry that would close the object, the mode is what is left. On a server
// that keeps NFSv4 ACLs that may not close it, and the error must not say
// that it did. (It said "left closed to everyone but its owner" while bob's
// entry was still there.) A server that keeps POSIX ACLs is closed by a
// mode: Linux does not read an ACL whose mask is empty.
func TestLastResortOnNFS4(t *testing.T) {
	had, err := nfs4acl.Parse("A::OWNER@:rwatTcCy\nA::bob@example.com:rwatcy\nA::EVERYONE@:rtcy")
	if err != nil {
		t.Fatal(err)
	}
	for _, sys := range []aclmap.System{aclmap.NFSv4, aclmap.LinuxNFSServer} {
		f := newFake(fsNFS, nfs4ACL)
		m, err := declare(f.kernel(), 3, sys)
		if err != nil {
			t.Fatal(err)
		}
		m.k = keepsNames(f, nfs4ACL)
		f.files[4].mode = syscall.S_IFREG | 0o664
		f.files[4].attrs[nfs4ACL], _ = nfs4acl.Append(nil, &had)
		f.calls = nil
		res := aclmap.Result{System: sys, ACL: []byte{0, 0, 0, 0}, Mode: 0o640}
		err = m.Write(4, &res)
		if !errors.Is(err, syscall.EACCES) {
			t.Fatalf("%v: got %v", sys, err)
		}
		if want := []string{"stat", "set system.nfs4_acl", "set system.nfs4_acl", "chmod 0600", "stat"}; !slices.Equal(f.calls, want) || f.files[4].mode&0o7777 != 0o600 {
			t.Errorf("%v: calls %v, mode %04o", sys, f.calls, f.files[4].mode&0o7777)
		}
		var left nfs4acl.ACL
		if err := nfs4acl.Decode(&left, f.files[4].attrs[nfs4ACL]); err != nil || len(left.ACEs) != 1 || left.ACEs[0].Who != "bob@example.com" {
			t.Fatalf("%v: the model server left %+v, %v", sys, left, err)
		}
		says := strings.Contains(err.Error(), "is left closed to everyone but its owner")
		if sys.POSIXBacked {
			if !says {
				t.Errorf("%v: %v", sys, err)
			}
			continue
		}
		// bob still has his entry, and the error says that this can be.
		if says || !strings.Contains(err.Error(), "unless the server keeps entries for named users and groups") || !strings.Contains(err.Error(), "mode of the object was set to the owner's bits") {
			t.Errorf("%v: the error says the object is closed, and an entry for bob is still on it: %v", sys, err)
		}
	}
}

// TestReadWhileTheACLGoesAway: Read asks for the size of a value that did
// not fit its buffer. An ACL that is removed just then is an object without
// an ACL, and no error.
func TestReadWhileTheACLGoesAway(t *testing.T) {
	for _, after := range []int{1, 2} {
		f := newFake(0xef53, posixAccess, posixDefault)
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		f.files[4].attrs[posixAccess] = bytes.Repeat([]byte{7}, 3000)
		calls := 0
		f.gone = func(a attr, size int) bool {
			calls++
			return calls > after
		}
		src, err := m.Read(4, make([]byte, 100))
		if err != nil || len(src.ACL) != 0 || src.Mode != 0o640 {
			t.Errorf("removed after call %d: %d bytes, %v", after, len(src.ACL), err)
		}
	}
	// One that grows between the two calls, after its size was asked for
	// and before it is read, is read on the next try: the third call is
	// the read into the buffer made for the size of the second.
	f := newFake(0xef53, posixAccess, posixDefault)
	m, err := probe(f.kernel(), 3)
	if err != nil {
		t.Fatal(err)
	}
	f.files[4].attrs[posixAccess] = bytes.Repeat([]byte{7}, 3000)
	calls := 0
	f.gone = func(a attr, size int) bool {
		if calls++; calls == 3 {
			f.files[4].attrs[posixAccess] = bytes.Repeat([]byte{9}, 9000)
		}
		return false
	}
	if src, err := m.Read(4, make([]byte, 100)); err != nil || len(src.ACL) != 9000 || src.ACL[0] != 9 {
		t.Errorf("grown meanwhile: %d bytes, %v", len(src.ACL), err)
	}
	if calls != 5 {
		t.Errorf("grown meanwhile: %d calls, want 5: two that found the buffer too small, two that asked for the size, one that read", calls)
	}

	// One that grows every time it is asked for ends the read with an
	// error after a bounded number of tries. It does not go on for ever.
	f = newFake(0xef53, posixAccess, posixDefault)
	if m, err = probe(f.kernel(), 3); err != nil {
		t.Fatal(err)
	}
	size := 3000
	f.files[4].attrs[posixAccess] = bytes.Repeat([]byte{7}, size)
	calls = 0
	f.gone = func(a attr, _ int) bool {
		calls++
		size += size/2 + 100
		f.files[4].attrs[posixAccess] = bytes.Repeat([]byte{7}, size)
		return false
	}
	if src, err := m.Read(4, make([]byte, 100)); err == nil || !strings.Contains(err.Error(), "keeps changing") {
		t.Errorf("growing for ever: %d bytes, %v", len(src.ACL), err)
	}
	if calls == 0 || calls > 32 {
		t.Errorf("growing for ever: %d calls", calls)
	}
}

// TestWriteWhereAnFchmodDoesNothing: rule L4, "no error calls an object
// closed that may not be", on the file system that sentence is hardest for.
// FAT mounted with the option quiet, and NTFS-3G unless it is told otherwise,
// take every fchmod without an error and change nothing. The last resort of
// Write is an fchmod, so Write looks at the mode after it and says what it
// saw. (It said "the object is left closed to everyone but its owner" of a
// directory that showed 0775, and of a file that showed 0644 after the look
// at its mode had failed; an independent reviewer found both.)
func TestWriteWhereAnFchmodDoesNothing(t *testing.T) {
	quiet := func(shows uint32, isDir bool) (*fakeMount, *Mount, int) {
		t.Helper()
		f := newFake(0x4d44) // vfat
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		f.quietMode = true
		fd := 4
		if isDir {
			fd = 3
		}
		f.files[fd].mode = f.files[fd].mode&^0o7777 | shows
		f.calls = nil
		return f, m, fd
	}
	for _, c := range []struct {
		name          string
		isDir         bool
		result, shows uint32
	}{
		{"a directory that gives its group", true, 0o2775, 0o775},
		{"a sticky directory", true, 0o1777, 0o777},
		{"a set-user-id file", false, 0o4755, 0o755},
		{"a file with all three bits", false, 0o7751, 0o751},
	} {
		f, m, fd := quiet(c.shows, c.isDir)
		err := m.Write(fd, &aclmap.Result{System: aclmap.POSIX, IsDir: c.isDir, Mode: c.result, Trivial: true})
		if !errors.Is(err, ErrModeNotKept) {
			t.Errorf("%s: got %v", c.name, err)
			continue
		}
		text := err.Error()
		if strings.Contains(text, "closed to everyone") || !strings.Contains(text, fmt.Sprintf("still shows %04o", c.shows)) || !strings.Contains(text, "as open as the mount makes it") {
			t.Errorf("%s, on a mount that shows %04o: %v", c.name, c.shows, err)
		}
		if got := f.files[fd].mode & 0o7777; got != c.shows {
			t.Fatalf("%s: the stand-in changed the mode to %04o", c.name, got)
		}
		want := []string{"stat", fmt.Sprintf("chmod %04o", c.result), "stat", fmt.Sprintf("chmod %04o", c.result&0o7700), "stat"}
		if !slices.Equal(f.calls, want) {
			t.Errorf("%s: calls %v, want %v", c.name, f.calls, want)
		}
	}

	// The mount happens to show a mode that is closed: then closed is what
	// the object is, and the error may say so.
	f, m, fd := quiet(0o700, false)
	err := m.Write(fd, &aclmap.Result{System: aclmap.POSIX, Mode: 0o4700, Trivial: true})
	if !errors.Is(err, ErrModeNotKept) || !strings.Contains(err.Error(), "left closed to everyone but its owner") || f.files[fd].mode&0o7777 != 0o700 {
		t.Errorf("a set-user-id file on a mount that shows 0700: %v", err)
	}

	// The look after the first fchmod fails. What the fchmod did is not
	// known then, and the one that follows does nothing here either.
	for _, c := range []struct {
		name   string
		fails  []int // which calls, counted from 1
		wants  []string
		refuse []string
	}{
		{"the first look fails", []int{3},
			[]string{"still shows 0644", "as open as the mount makes it"}, []string{"closed to everyone"}},
		{"both looks fail", []int{3, 5},
			[]string{"could not be looked at"}, []string{"closed to everyone", "as open as"}},
	} {
		f := newFake(0x4d44)
		f.quietMode = true
		j := &injected{f: f, srv: serverModes, at: map[int]bool{}, errno: syscall.EIO}
		m, err := probe(f.kernel(), 3)
		if err != nil {
			t.Fatal(err)
		}
		m.k = j.kernel()
		for _, n := range c.fails {
			j.at[n] = true
		}
		f.files[4].mode = syscall.S_IFREG | 0o644
		err = m.Write(4, &aclmap.Result{System: aclmap.POSIX, Mode: 0o600, Trivial: true})
		if !errors.Is(err, syscall.EIO) {
			t.Errorf("%s: got %v (calls %v)", c.name, err, j.log)
			continue
		}
		for _, w := range c.wants {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: the error does not say %q: %v (calls %v)", c.name, w, err, j.log)
			}
		}
		for _, r := range c.refuse {
			if strings.Contains(err.Error(), r) {
				t.Errorf("%s: the error says %q of a file that shows 0644: %v (calls %v)", c.name, r, err, j.log)
			}
		}
		// A file system that did not keep the mode: the error matches
		// that when a look has shown it, and not on a guess.
		if got, want := errors.Is(err, ErrModeNotKept), len(c.fails) == 1; got != want {
			t.Errorf("%s: matches ErrModeNotKept: %v, want %v: %v", c.name, got, want, err)
		}
	}

	// A file system that keeps its modes is closed by the same fchmod,
	// and there the error says so.
	f = newFake(0x4d44)
	if m, err = probe(f.kernel(), 3); err != nil {
		t.Fatal(err)
	}
	f.notInGroup = true
	err = m.Write(3, &aclmap.Result{System: aclmap.POSIX, IsDir: true, Mode: 0o2775, Trivial: true})
	if !errors.Is(err, ErrModeNotKept) || !strings.Contains(err.Error(), "left closed to everyone but its owner") || f.files[3].mode&0o7777 != 0o700 {
		t.Errorf("a file system that keeps modes: %v, mode %04o", err, f.files[3].mode&0o7777)
	}
}

// TestBitsThatDidNotStay: the error for special bits that the object did not
// keep names the bits, and gives the reason Linux has for one of them only
// where that bit is among them. (It gave the rule for the set-group-id bit as
// the reason for a lost sticky bit, and printed the bits that were kept as
// "the object now has 0000", which reads as a mode.)
func TestBitsThatDidNotStay(t *testing.T) {
	const reason = "Linux drops the set-group-id bit"
	for _, c := range []struct {
		want, got uint32
		names     string
		why       bool
	}{
		{0o2775, 0o775, "set-group-id (2000)", true},
		{0o1777, 0o777, "sticky (1000)", false},
		{0o4755, 0o755, "set-user-id (4000)", false},
		{0o6755, 0o4755, "set-group-id (2000)", true},
		{0o7777, 0o777, "set-user-id and set-group-id and sticky (7000)", true},
		{0o5777, 0o4777, "sticky (1000)", false},
		// The set-group-id bit is among those of the result and stayed:
		// the reason for losing it is not what happened here.
		{0o3777, 0o2777, "sticky (1000)", false},
		{0o6755, 0o2755, "set-user-id (4000)", false},
	} {
		err := notKept(c.want, c.got)
		text := err.Error()
		if !errors.Is(err, ErrModeNotKept) || !strings.Contains(text, "did not keep "+c.names) || strings.Contains(text, reason) != c.why || strings.Contains(text, "now has") {
			t.Errorf("result %04o, the object shows %04o: %v", c.want, c.got, err)
		}
	}
}

// TestClosingADirectoryOnALinuxNFSServer: rule L4 for a directory on a mount
// declared as a Linux NFS server, when the server refuses the ACL and the ACL
// for the owner alone as well. The mode is what is left, and it closes the
// directory itself; what the directory hands down is the server's default
// ACL, which an fchmod leaves alone and no call from here takes away. The
// error says both. (It said "the object is left closed to everyone but its
// owner" and nothing of the entries new files would still get; an
// independent reviewer found that.)
func TestClosingADirectoryOnALinuxNFSServer(t *testing.T) {
	had, err := nfs4acl.Parse("A::OWNER@:rwaDxtTcCy\nA::bob@example.com:rwaDxtcy\nA::EVERYONE@:rxtcy\nA:fdi:bob@example.com:rwaDxtcy\nA:fdi:EVERYONE@:rwaDxtcy")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		sys      aclmap.System
		srv      server
		isDir    bool
		says     []string
		notSaid  []string
		handDown bool
	}{
		{aclmap.LinuxNFSServer, serverNFS4OverPOSIX, true,
			[]string{"closes the directory itself to everyone else", "hands down to new objects, from before this write or from the result, is not taken away"}, []string{"is left closed to everyone but its owner", "unless the server keeps"}, true},
		{aclmap.LinuxNFSServer, serverNFS4OverPOSIX, false,
			[]string{"is left closed to everyone but its owner"}, []string{"hands down"}, false},
		{aclmap.NFSv4, serverNFS4KeepsNames, true,
			[]string{"unless the server keeps entries for named users and groups", "hands down to new objects, from before this write or from the result, is not taken away"}, []string{"is left closed to everyone but its owner"}, true},
		{aclmap.NFSv4, serverNFS4KeepsNames, false,
			[]string{"unless the server keeps entries for named users and groups"}, []string{"is left closed to everyone but its owner", "hands down"}, false},
	} {
		f := newFake(fsNFS, nfs4ACL)
		m, err := declare(f.kernel(), 3, c.sys)
		if err != nil {
			t.Fatal(err)
		}
		j := &injected{f: f, srv: c.srv, acl: m.acl, at: map[int]bool{2: true, 3: true}, errno: syscall.EACCES}
		m.k = j.kernel()
		fd := 4
		if c.isDir {
			fd = 3
		}
		acl := had
		if !c.isDir {
			acl.ACEs = had.ACEs[:3]
		}
		f.files[fd].mode = f.files[fd].mode&^0o7777 | 0o777
		f.files[fd].attrs[nfs4ACL], _ = nfs4acl.Append(nil, &acl)
		res := aclmap.Result{System: c.sys, IsDir: c.isDir, ACL: []byte{0, 0, 0, 0}, Mode: 0o750}
		err = m.Write(fd, &res)
		label := fmt.Sprintf("%v, directory %v, calls %v", c.sys, c.isDir, j.log)
		if !errors.Is(err, syscall.EACCES) {
			t.Errorf("%s: got %v", label, err)
			continue
		}
		for _, s := range c.says {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("%s: the error does not say %q: %v", label, s, err)
			}
		}
		for _, s := range c.notSaid {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: the error says %q: %v", label, s, err)
			}
		}
		if got := f.files[fd].mode & 0o7777; got != 0o700 {
			t.Errorf("%s: mode %04o, want 0700", label, got)
		}
		// What the stand-in server left, so that the sentences above are
		// held against something.
		var left nfs4acl.ACL
		if err := nfs4acl.Decode(&left, f.files[fd].attrs[nfs4ACL]); err != nil {
			t.Fatal(err)
		}
		handsDown := slices.ContainsFunc(left.ACEs, func(e nfs4acl.ACE) bool {
			return e.Flags&nfs4acl.InheritOnly != 0 && e.Who != nfs4acl.Owner
		})
		if handsDown != c.handDown {
			t.Errorf("%s: the stand-in left entries that hand down: %v, want %v", label, handsDown, c.handDown)
		}
	}
}

// TestReadOfAnACLThatGrows: an ACL that somebody makes longer between the
// call that asks for its size and the call that reads it still fits, within
// reason: the buffer is made a quarter larger than the size that was
// answered, so the usual race costs no further round.
func TestReadOfAnACLThatGrows(t *testing.T) {
	f := newFake(0xef53, posixAccess, posixDefault)
	m, err := probe(f.kernel(), 3)
	if err != nil {
		t.Fatal(err)
	}
	small := bytes.Repeat([]byte{7}, 2000)
	grown := bytes.Repeat([]byte{9}, 2400)
	f.files[4].attrs[posixAccess] = small
	k := f.kernel()
	get, n := k.get, 0
	k.get = func(fd int, a attr, buf []byte) (int, syscall.Errno) {
		if a == posixAccess {
			if n++; n == 3 {
				// After the size was answered and before the read.
				f.files[fd].attrs[posixAccess] = grown
			}
		}
		return get(fd, a, buf)
	}
	m.k = k
	f.calls = nil
	src, err := m.Read(4, make([]byte, 1024))
	if err != nil || !bytes.Equal(src.ACL, grown) {
		t.Fatalf("got %d bytes, %v", len(src.ACL), err)
	}
	// The buffer of the caller is too small, the size is asked for, and
	// the value is read: three calls for the ACL.
	if n != 3 {
		t.Errorf("%d calls for the ACL, want 3: %v", n, f.calls)
	}
}
