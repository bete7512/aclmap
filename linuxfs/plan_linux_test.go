//go:build linux

package linuxfs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
)

// The descriptors of the two ends in the models below: a directory and a
// file at the source, and their copies at the destination.
const (
	srcDir, srcFile = 3, 4
	dstDir, dstFile = 13, 14
)

// twoEnds is a kernel with two mounts in it: the descriptors below 10 are on
// src, the others on dst.
func twoEnds(src, dst *fakeMount) *kernel {
	ks, kd := src.kernel(), dst.kernel()
	of := func(fd int) *kernel {
		if fd >= 10 {
			return kd
		}
		return ks
	}
	return &kernel{
		fsType: func(fd int) (uint32, syscall.Errno) { return of(fd).fsType(fd) },
		get:    func(fd int, a attr, buf []byte) (int, syscall.Errno) { return of(fd).get(fd, a, buf) },
		set:    func(fd int, a attr, value []byte) syscall.Errno { return of(fd).set(fd, a, value) },
		remove: func(fd int, a attr) syscall.Errno { return of(fd).remove(fd, a) },
		stat:   func(fd int) (status, syscall.Errno) { return of(fd).stat(fd) },
		chmod:  func(fd int, mode uint32) syscall.Errno { return of(fd).chmod(fd, mode) },
		chown:  func(fd int, uid, gid int) syscall.Errno { return of(fd).chown(fd, uid, gid) },
	}
}

// The three kinds of mount a plan is tried on, with what each is named.
var planEnds = map[string]struct {
	sys  aclmap.System
	fake func() *fakeMount
}{
	"posix": {aclmap.POSIX, func() *fakeMount { return newFake(0xef53, posixAccess, posixDefault) }},
	"nfs4":  {aclmap.NFSv4, func() *fakeMount { return newFake(fsNFS, nfs4ACL) }},
	"smb":   {aclmap.SMB, func() *fakeMount { return newFake(fsSMB2, cifsNTSD) }},
}

// source makes the mount of one kind with a directory and a file that have
// ACLs, both owned by 1000:100.
func source(t *testing.T, kind string) *fakeMount {
	t.Helper()
	f := planEnds[kind].fake()
	switch kind {
	case "posix":
		access, _ := encode(t, "user::rw-,user:1001:r--,group::r--,group:2001:rw-,mask::rw-,other::---")
		f.files[srcFile].mode = syscall.S_IFREG | 0o660
		f.files[srcFile].attrs[posixAccess] = access
		access, def := encode(t, "user::rwx,group::r-x,group:2001:rwx,mask::rwx,other::---,default:user::rwx,default:group::r-x,default:group:2001:rwx,default:mask::rwx,default:other::---")
		f.files[srcDir].mode = syscall.S_IFDIR | 0o770
		f.files[srcDir].attrs[posixAccess] = access
		f.files[srcDir].attrs[posixDefault] = def
	case "nfs4":
		acl, err := nfs4acl.Parse("A::OWNER@:rwatTcCy\nD:g:qa@example.com:wa\nA:g:eng@example.com:rwatcy\nA::EVERYONE@:rtcy")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := nfs4acl.Append(nil, &acl)
		if err != nil {
			t.Fatal(err)
		}
		f.files[srcFile].attrs[nfs4ACL] = raw
		f.files[srcDir].attrs[nfs4ACL] = raw
	case "smb":
		sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-513)(A;;0x1301bf;;;S-1-5-21-1-2-3-2001)")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ntsd.Append(nil, &sd)
		if err != nil {
			t.Fatal(err)
		}
		f.files[srcFile].attrs[cifsNTSD] = raw
		f.files[srcDir].attrs[cifsNTSD] = raw
	}
	return f
}

// destination makes the mount of one kind with a directory and a file that
// were just created for 1000:100 alone, on a device of its own.
func destination(kind string) *fakeMount {
	f := planEnds[kind].fake()
	f.files = map[int]*fakeFile{
		dstDir:  {mode: syscall.S_IFDIR | 0o700, uid: 1000, gid: 100, dev: 7, attrs: map[attr][]byte{}},
		dstFile: {mode: syscall.S_IFREG | 0o600, uid: 1000, gid: 100, dev: 7, attrs: map[attr][]byte{}},
	}
	return f
}

func planIDs(t testing.TB) aclmap.Resolver {
	t.Helper()
	ids, err := idmap.NewTable([]idmap.Entry{
		{Kind: aclmap.KindUser, ID: 1000, Name: "alice@example.com", SID: "S-1-5-21-1-2-3-1000"},
		{Kind: aclmap.KindUser, ID: 1001, Name: "bob@example.com", SID: "S-1-5-21-1-2-3-1001"},
		{Kind: aclmap.KindGroup, ID: 100, Name: "staff@example.com", SID: "S-1-5-21-1-2-3-513"},
		{Kind: aclmap.KindGroup, ID: 2001, Name: "eng@example.com", SID: "S-1-5-21-1-2-3-2001"},
		{Kind: aclmap.KindGroup, ID: 2002, Name: "qa@example.com", SID: "S-1-5-21-1-2-3-2002"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// TestPlanIsTheFourSteps: what a plan leaves at the destination, and what it
// returns, is what Mount.Read, Translate, an fchown and Mount.Write leave and
// return, for every pair of systems, for a file and for a directory, and
// whoever the copy belonged to before.
func TestPlanIsTheFourSteps(t *testing.T) {
	ctx := context.Background()
	mountOf := func(k *kernel, fd int, sys aclmap.System) (*Mount, error) {
		if sys == aclmap.POSIX {
			return probe(k, fd)
		}
		return declare(k, fd, sys)
	}
	for _, pair := range []string{"nfs4 posix", "posix nfs4", "posix smb", "smb nfs4", "smb posix", "nfs4 smb", "posix posix", "nfs4 nfs4", "smb smb"} {
		from, to, _ := strings.Cut(pair, " ")
		cfg := aclmap.Config{From: planEnds[from].sys, To: planEnds[to].sys, Resolver: planIDs(t)}
		for _, obj := range []struct {
			name     string
			src, dst int
		}{{"file", srcFile, dstFile}, {"directory", srcDir, dstDir}} {
			for _, before := range []struct {
				name     string
				uid, gid uint32
				mode     uint32
			}{
				{"the copy is its owner's already", 1000, 100, 0o600},
				{"the copy belongs to root", 0, 0, 0o600},
				{"the copy belongs to root and is set-user-id", 0, 0, 0o4755},
				{"the copy has the owner and another group", 1000, 0, 0o2770},
			} {
				t.Run(from+" to "+to+"/"+obj.name+"/"+before.name, func(t *testing.T) {
					world := func() (*fakeMount, *kernel) {
						src, dst := source(t, from), destination(to)
						f := dst.files[obj.dst]
						f.uid, f.gid, f.mode = before.uid, before.gid, f.mode&syscall.S_IFMT|before.mode
						return dst, twoEnds(src, dst)
					}

					// The plan.
					planDst, k := world()
					p, err := newPlan(k, cfg)
					if err != nil {
						t.Fatal(err)
					}
					src, err := p.readFD(obj.src, make([]byte, planBuffer))
					if err != nil {
						t.Fatal(err)
					}
					got, gotErr := p.applyFD(ctx, obj.dst, src)

					// The four steps.
					stepsDst, k := world()
					fromMount, err := mountOf(k, obj.src, cfg.From)
					if err != nil {
						t.Fatal(err)
					}
					toMount, err := mountOf(k, obj.dst, cfg.To)
					if err != nil {
						t.Fatal(err)
					}
					tr, err := aclmap.New(cfg)
					if err != nil {
						t.Fatal(err)
					}
					s, err := fromMount.Read(obj.src, nil)
					if err != nil {
						t.Fatal(err)
					}
					want, wantErr := tr.Translate(ctx, s)
					if wantErr == nil {
						if want.HasOwner || want.HasGroup {
							uid, gid := -1, -1
							if want.HasOwner {
								uid = int(want.UID)
							}
							if want.HasGroup {
								gid = int(want.GID)
							}
							if errno := k.chown(obj.dst, uid, gid); errno != 0 {
								t.Fatal(errno)
							}
						}
						wantErr = toMount.Write(obj.dst, &want)
					}

					if gotErr != nil || wantErr != nil {
						t.Fatalf("the plan: %v; the four steps: %v", gotErr, wantErr)
					}
					if !reflect.DeepEqual(got, want) {
						t.Errorf("the plan returns\n%+v\nand the four steps\n%+v", got, want)
					}
					if a, b := planDst.files[obj.dst], stepsDst.files[obj.dst]; !reflect.DeepEqual(a, b) {
						t.Errorf("the plan leaves\n%+v\nand the four steps\n%+v", a, b)
					}
					if f := planDst.files[obj.dst]; got.HasOwner && (f.uid != got.UID || f.gid != got.GID) {
						t.Errorf("the copy belongs to %d:%d, and the result names %d:%d", f.uid, f.gid, got.UID, got.GID)
					}
				})
			}
		}
	}
}

// TestPlanCallsPerFile pins the system calls a plan makes for one file once
// it knows the two file systems: two at the source and two at the
// destination, and two more only where the owner has to change.
func TestPlanCallsPerFile(t *testing.T) {
	ctx := context.Background()
	src, dst := source(t, "nfs4"), destination("posix")
	p, err := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.NFSv4, To: aclmap.POSIX, Resolver: planIDs(t)})
	if err != nil {
		t.Fatal(err)
	}
	copyFD := func(in, out int) {
		t.Helper()
		s, err := p.readFD(in, make([]byte, planBuffer))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.applyFD(ctx, out, s); err != nil {
			t.Fatal(err)
		}
	}
	copyFD(srcFile, dstFile) // the first of each file system: the questions are asked here
	asked := len(src.calls) + len(dst.calls)

	src.calls, dst.calls = nil, nil
	copyFD(srcFile, dstFile)
	if want := []string{"stat", "get system.nfs4_acl"}; !slices.Equal(src.calls, want) {
		t.Errorf("at the source: %v, want %v", src.calls, want)
	}
	if want := []string{"stat", "set system.posix_acl_access"}; !slices.Equal(dst.calls, want) {
		t.Errorf("at the destination: %v, want %v", dst.calls, want)
	}
	if asked <= 4 {
		t.Errorf("the first copy made %d calls: it cannot have asked the file systems anything", asked)
	}

	// A copy that belongs to somebody else and is set-user-id: the owner
	// is changed, which takes the bit away, and what is looked at after
	// that is what the write goes by. No fchmod for a bit that is gone.
	dst.files[dstFile].uid, dst.files[dstFile].gid, dst.files[dstFile].mode = 0, 0, syscall.S_IFREG|0o4755
	src.calls, dst.calls = nil, nil
	copyFD(srcFile, dstFile)
	if want := []string{"stat", "chown 1000:100", "stat", "set system.posix_acl_access"}; !slices.Equal(dst.calls, want) {
		t.Errorf("at the destination, with another owner: %v, want %v", dst.calls, want)
	}

	// A directory with POSIX ACLs has two, at either end.
	src, dst = source(t, "posix"), destination("posix")
	if p, err = newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX}); err != nil {
		t.Fatal(err)
	}
	copyFD(srcDir, dstDir)
	src.calls, dst.calls = nil, nil
	copyFD(srcDir, dstDir)
	if want := []string{"stat", "get system.posix_acl_access", "get system.posix_acl_default"}; !slices.Equal(src.calls, want) {
		t.Errorf("a directory at the source: %v, want %v", src.calls, want)
	}
	if want := []string{"stat", "set system.posix_acl_access", "set system.posix_acl_default"}; !slices.Equal(dst.calls, want) {
		t.Errorf("a directory at the destination: %v, want %v", dst.calls, want)
	}
}

// TestPlanAsksEachFileSystemOnce: the questions about what a file system
// keeps are asked of its first object, and again where a path leads to
// another device.
func TestPlanAsksEachFileSystemOnce(t *testing.T) {
	src, dst := source(t, "nfs4"), destination("posix")
	src.files[5] = &fakeFile{mode: syscall.S_IFREG | 0o640, uid: 1000, gid: 100, dev: 9, attrs: map[attr][]byte{nfs4ACL: src.files[srcFile].attrs[nfs4ACL]}}
	p, err := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.NFSv4, To: aclmap.POSIX, Resolver: planIDs(t)})
	if err != nil {
		t.Fatal(err)
	}
	gets := func(fd int) int {
		t.Helper()
		src.calls = nil
		if _, err := p.readFD(fd, make([]byte, planBuffer)); err != nil {
			t.Fatal(err)
		}
		return len(src.calls) - 1 // all but the fstat
	}
	if first, second := gets(srcFile), gets(srcFile); first != 2 || second != 1 {
		t.Errorf("%d and %d reads for the first and the second file of a file system, want 2 and 1", first, second)
	}
	if first, second := gets(5), gets(5); first != 2 || second != 1 {
		t.Errorf("%d and %d reads for the first and the second file of another device, want 2 and 1", first, second)
	}
}

// TestPlanWrongSystemNamed: a file system that does not keep what the plan
// names for its end is an error before anything is changed, and the error
// says which end and what to name.
func TestPlanWrongSystemNamed(t *testing.T) {
	ctx := context.Background()
	untouched := func(t *testing.T, f *fakeMount) {
		t.Helper()
		for _, c := range f.calls {
			if strings.HasPrefix(c, "set") || strings.HasPrefix(c, "chown") || strings.HasPrefix(c, "chmod") || strings.HasPrefix(c, "remove") {
				t.Errorf("%q was called on a file system the plan refuses", c)
			}
		}
	}
	t.Run("the source keeps POSIX ACLs and was named NFSv4", func(t *testing.T) {
		src, dst := source(t, "posix"), destination("posix")
		p, _ := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.NFSv4, To: aclmap.POSIX, Resolver: planIDs(t)})
		_, err := p.readFD(srcFile, nil)
		if !errors.Is(err, aclmap.ErrUnsupported) || !strings.Contains(err.Error(), "as its source") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("the source is an NFSv4 mount and was named POSIX", func(t *testing.T) {
		src, dst := source(t, "nfs4"), destination("posix")
		p, _ := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX})
		_, err := p.readFD(srcFile, nil)
		if !errors.Is(err, aclmap.ErrUnsupported) || !strings.Contains(err.Error(), "aclmap.LinuxNFSServer") {
			t.Errorf("got %v", err)
		}
		if errors.Is(err, ErrDeclare) {
			t.Errorf("%v speaks of Declare, which a plan does not have", err)
		}
	})
	t.Run("the destination is an SMB mount and was named POSIX", func(t *testing.T) {
		src, dst := source(t, "posix"), destination("smb")
		p, _ := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX})
		s, err := p.readFD(srcFile, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.applyFD(ctx, dstFile, s)
		if !errors.Is(err, aclmap.ErrUnsupported) || !strings.Contains(err.Error(), "as its destination") {
			t.Errorf("got %v", err)
		}
		untouched(t, dst)
	})
	t.Run("the destination takes entries and no owner", func(t *testing.T) {
		src, dst := source(t, "posix"), destination("smb")
		dst.knows = []attr{cifsACL} // a kernel before Linux 5.6
		p, _ := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: planIDs(t)})
		s, err := p.readFD(srcFile, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.applyFD(ctx, dstFile, s); !errors.Is(err, ErrOwner) {
			t.Errorf("got %v", err)
		}
		untouched(t, dst)
	})
	t.Run("a source of another system than the plan names", func(t *testing.T) {
		src, dst := source(t, "posix"), destination("posix")
		p, _ := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX})
		_, err := p.applyFD(ctx, dstFile, aclmap.Source{System: aclmap.SMB, ACL: source(t, "smb").files[srcFile].attrs[cifsNTSD]})
		if !errors.Is(err, aclmap.ErrUnsupported) {
			t.Errorf("got %v", err)
		}
		untouched(t, dst)
	})
}

// TestPlanRefusesBeforeItChanges: what a plan cannot carry over leaves the
// copy as it was, owner included.
func TestPlanRefusesBeforeItChanges(t *testing.T) {
	ctx := context.Background()
	run := func(t *testing.T, from, to string, in, out int, prepare func(src, dst *fakeMount)) (*fakeMount, error) {
		t.Helper()
		src, dst := source(t, from), destination(to)
		dst.files[out].uid, dst.files[out].gid = 0, 0 // so that an fchown would show
		if prepare != nil {
			prepare(src, dst)
		}
		before := *dst.files[out]
		p, err := newPlan(twoEnds(src, dst), aclmap.Config{From: planEnds[from].sys, To: planEnds[to].sys, Resolver: planIDs(t)})
		if err != nil {
			t.Fatal(err)
		}
		s, err := p.readFD(in, make([]byte, planBuffer))
		if err == nil {
			_, err = p.applyFD(ctx, out, s)
		}
		if after := *dst.files[out]; err != nil && !reflect.DeepEqual(before, after) {
			t.Errorf("refused with %v, and the copy went from\n%+v\nto\n%+v", err, before, after)
		}
		return dst, err
	}
	t.Run("a pipe at the source", func(t *testing.T) {
		_, err := run(t, "posix", "posix", srcFile, dstFile, func(src, _ *fakeMount) { src.files[srcFile].mode = syscall.S_IFIFO | 0o644 })
		if !errors.Is(err, ErrNotFileOrDir) || !strings.Contains(err.Error(), "a pipe") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a device at the destination", func(t *testing.T) {
		_, err := run(t, "posix", "posix", srcFile, dstFile, func(_, dst *fakeMount) { dst.files[dstFile].mode = syscall.S_IFCHR | 0o600 })
		if !errors.Is(err, ErrNotFileOrDir) || !strings.Contains(err.Error(), "a device") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a file to a directory", func(t *testing.T) {
		if _, err := run(t, "posix", "posix", srcFile, dstDir, nil); !errors.Is(err, aclmap.ErrInvalid) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a directory to a file", func(t *testing.T) {
		if _, err := run(t, "nfs4", "posix", srcDir, dstFile, nil); !errors.Is(err, aclmap.ErrInvalid) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("an ACL for a file system that keeps none", func(t *testing.T) {
		dst, err := run(t, "posix", "posix", srcFile, dstFile, func(_, dst *fakeMount) { dst.knows = nil })
		if !errors.Is(err, aclmap.ErrUnsupported) || !strings.Contains(err.Error(), "keeps no ACLs") {
			t.Errorf("got %v (calls %v)", err, dst.calls)
		}
	})
	t.Run("the owner cannot be changed", func(t *testing.T) {
		dst, err := run(t, "nfs4", "posix", srcFile, dstFile, func(_, dst *fakeMount) { dst.noChown = syscall.EPERM })
		if !errors.Is(err, ErrOwner) || !errors.Is(err, syscall.EPERM) {
			t.Errorf("got %v", err)
		}
		if slices.ContainsFunc(dst.calls, func(c string) bool { return strings.HasPrefix(c, "set") }) {
			t.Errorf("an ACL was written to a copy that has another owner: %v", dst.calls)
		}
	})
	t.Run("an entry that cannot be carried over", func(t *testing.T) {
		// Nobody says who uid 4242 is, and the entry limits that user.
		_, err := run(t, "posix", "smb", srcFile, dstFile, func(src, _ *fakeMount) {
			access, _ := encode(t, "user::rw-,user:4242:---,group::r--,mask::r--,other::r--")
			src.files[srcFile].attrs[posixAccess] = access
		})
		if !errors.Is(err, aclmap.ErrUnmappable) {
			t.Errorf("got %v", err)
		}
	})
}

// TestPlanWithoutACLs: a file system that keeps no ACLs goes as POSIX, and
// takes what a mode can say.
func TestPlanWithoutACLs(t *testing.T) {
	ctx := context.Background()
	src, dst := source(t, "posix"), destination("posix")
	dst.knows = nil
	delete(src.files[srcFile].attrs, posixAccess)
	src.files[srcFile].mode = syscall.S_IFREG | 0o640
	p, err := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX})
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.readFD(srcFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.applyFD(ctx, dstFile, s)
	if err != nil {
		t.Fatal(err)
	}
	if got := dst.files[dstFile].mode & 0o7777; got != 0o640 || res.Level != aclmap.Lossless {
		t.Errorf("mode %04o, level %v", got, res.Level)
	}
}

// TestPlanBucketEnds: a bucket is an end that is no file system. A plan to
// one reads and does not apply; a plan from one applies what each source
// says it is, and does not read.
func TestPlanBucketEnds(t *testing.T) {
	ctx := context.Background()
	if _, err := newPlan(nil, aclmap.Config{From: aclmap.AnySystem, To: aclmap.AnySystem}); !errors.Is(err, aclmap.ErrUnsupported) {
		t.Errorf("a plan with no file system at either end: %v", err)
	}
	if _, err := newPlan(nil, aclmap.Config{From: aclmap.System{Model: 99}, To: aclmap.AnySystem}); err == nil {
		t.Error("a plan from a system that does not exist was made")
	}

	// Up: read at the file system. The Source is what goes with the object.
	src, dst := source(t, "nfs4"), destination("posix")
	up, err := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.NFSv4, To: aclmap.AnySystem})
	if err != nil {
		t.Fatal(err)
	}
	carried, err := up.readFD(srcFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	if carried.System != aclmap.NFSv4 || !bytes.Equal(carried.ACL, src.files[srcFile].attrs[nfs4ACL]) || carried.UID != 1000 || carried.GID != 100 || carried.Mode != 0o640 {
		t.Errorf("read %+v", carried)
	}
	if _, err := up.applyFD(ctx, dstFile, carried); !errors.Is(err, aclmap.ErrUnsupported) || len(dst.calls) != 0 {
		t.Errorf("a plan to a bucket applied: %v, calls %v", err, dst.calls)
	}

	// Down: the same Source, at a plan that was never told where it is from.
	down, err := newPlan(twoEnds(src, dst), aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: planIDs(t)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := down.readFD(srcFile, nil); !errors.Is(err, aclmap.ErrUnsupported) || !strings.Contains(err.Error(), "objmeta") {
		t.Errorf("a plan from a bucket read: %v", err)
	}
	res, err := down.applyFD(ctx, dstFile, carried)
	if err != nil {
		t.Fatal(err)
	}
	direct, _ := newPlan(twoEnds(source(t, "nfs4"), destination("posix")), aclmap.Config{From: aclmap.NFSv4, To: aclmap.POSIX, Resolver: planIDs(t)})
	s, _ := direct.readFD(srcFile, nil)
	want, err := direct.applyFD(ctx, dstFile, s)
	if err != nil || !bytes.Equal(res.ACL, want.ACL) || res.Mode != want.Mode || res.Level != want.Level {
		t.Errorf("through a bucket: %+v\ndirectly: %+v (%v)", res, want, err)
	}
	// A source that does not say where it is from is no source for it.
	if _, err := down.applyFD(ctx, dstFile, aclmap.Source{Mode: 0o640, UID: 1000, GID: 100}); !errors.Is(err, aclmap.ErrInvalid) {
		t.Errorf("a source of no system, at a plan from any: %v", err)
	}
}

// livePlan makes a plan between POSIX file systems and a directory on one
// that keeps POSIX ACLs.
func livePlan(t *testing.T, cfg aclmap.Config) (*Plan, string) {
	t.Helper()
	dir, _ := liveDir(t)
	p, err := NewPlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p, dir
}

// setACL gives the file or directory at path a POSIX ACL, and returns the
// attribute values as they were written.
func setACL(t *testing.T, path, text string) (access, def []byte) {
	t.Helper()
	access, def = encode(t, text)
	if err := syscall.Setxattr(path, attrNames[posixAccess], access, 0); err != nil {
		t.Fatal(err)
	}
	if def != nil {
		if err := syscall.Setxattr(path, attrNames[posixDefault], def, 0); err != nil {
			t.Fatal(err)
		}
	}
	return access, def
}

func getACL(t *testing.T, path string, a attr) []byte {
	t.Helper()
	buf := make([]byte, 4096)
	n, err := syscall.Getxattr(path, attrNames[a], buf)
	if err == syscall.ENODATA {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// TestPlanByPath is a plan on real files: Copy, and Read and Apply apart,
// for a file and for a directory.
func TestPlanByPath(t *testing.T) {
	ctx := context.Background()
	p, dir := livePlan(t, aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX})
	gid := itoa(uint32(os.Getgid()) + 1)

	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	for _, path := range []string{src, dst} {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	access, _ := setACL(t, src, "user::rw-,group::r--,group:"+gid+":rw-,mask::rw-,other::---")
	res, err := p.Copy(ctx, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if got := getACL(t, dst, posixAccess); !bytes.Equal(got, access) || res.Level != aclmap.Lossless {
		t.Errorf("the copy has % x, the source % x, level %v", got, access, res.Level)
	}
	if st, _ := os.Stat(dst); st.Mode().Perm() != 0o660 {
		t.Errorf("the copy has mode %v", st.Mode())
	}

	// A directory, with what new files in it start from, in two steps.
	srcDir, dstDir := filepath.Join(dir, "srcdir"), filepath.Join(dir, "dstdir")
	for _, path := range []string{srcDir, dstDir} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	access, def := setACL(t, srcDir, "user::rwx,group::r-x,group:"+gid+":rwx,mask::rwx,other::---,default:user::rwx,default:group::r-x,default:group:"+gid+":r-x,default:mask::r-x,default:other::---")
	read, err := p.Read(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	if !read.IsDir || !bytes.Equal(read.ACL, access) || !bytes.Equal(read.DefaultACL, def) || read.UID != uint32(os.Getuid()) || read.Mode != 0o770 {
		t.Errorf("read %+v", read)
	}
	// What Read returns is the caller's to keep: other reads leave it alone.
	kept := bytes.Clone(read.ACL)
	if _, err := p.Read(src); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read.ACL, kept) {
		t.Error("a later Read changed what an earlier one returned")
	}
	if _, err := p.Apply(ctx, dstDir, read); err != nil {
		t.Fatal(err)
	}
	if a, d := getACL(t, dstDir, posixAccess), getACL(t, dstDir, posixDefault); !bytes.Equal(a, access) || !bytes.Equal(d, def) {
		t.Errorf("the copy of the directory has % x and % x", a, d)
	}

	// The group goes along, where this user has a second group to give a
	// file to. (The owner needs root, which the tests do not have.)
	if groups, _ := os.Getgroups(); len(groups) > 0 {
		other := slices.IndexFunc(groups, func(g int) bool { return g != os.Getgid() })
		if other >= 0 {
			if err := os.Chown(srcDir, -1, groups[other]); err != nil {
				t.Fatal(err)
			}
			if _, err := p.Copy(ctx, srcDir, dstDir); err != nil {
				t.Fatal(err)
			}
			var st syscall.Stat_t
			if err := syscall.Stat(dstDir, &st); err != nil || int(st.Gid) != groups[other] || int(st.Uid) != os.Getuid() {
				t.Errorf("the copy belongs to %d:%d, want %d:%d (%v)", st.Uid, st.Gid, os.Getuid(), groups[other], err)
			}
			if a := getACL(t, dstDir, posixAccess); !bytes.Equal(a, access) {
				t.Errorf("after the change of group the copy has % x, want % x", a, access)
			}
		} else {
			t.Log("this user has one group, so the change of owner by path is not tried")
		}
	}

	// What only an fchmod and a removal do, by path as well: the sticky bit
	// of a directory goes along, and a default ACL that the copy had and
	// the source has not goes away.
	sticky, stickyCopy := filepath.Join(dir, "sticky"), filepath.Join(dir, "sticky-copy")
	for _, path := range []string{sticky, stickyCopy} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(sticky, os.ModeSticky|0o770); err != nil {
		t.Fatal(err)
	}
	setACL(t, stickyCopy, "user::rwx,group::---,other::---,default:user::rwx,default:group::rwx,default:other::rwx")
	if _, err := p.Copy(ctx, sticky, stickyCopy); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(stickyCopy); st.Mode()&os.ModeSticky == 0 || st.Mode().Perm() != 0o770 {
		t.Errorf("the copy of a sticky directory with mode 1770 has mode %v", st.Mode())
	}
	if d := getACL(t, stickyCopy, posixDefault); d != nil {
		t.Errorf("the copy kept a default ACL its source does not have: % x", d)
	}

	// A source that is only a mode takes an ACL away that the copy had.
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Copy(ctx, plain, dst); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dst); st.Mode().Perm() != 0o640 {
		t.Errorf("after a source with mode 0640 the copy has mode %v", st.Mode())
	}
	var mode aclmap.Source
	mode.Mode, mode.UID, mode.GID = 0o600, uint32(os.Getuid()), uint32(os.Getgid())
	if _, err := p.Apply(ctx, dst, mode); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dst); st.Mode().Perm() != 0o600 {
		t.Errorf("after a source that is the mode 0600 the copy has mode %v", st.Mode())
	}
}

// TestPlanPaths: what a path can be other than a file or a directory, and a
// path that is not there. Nothing is followed, nothing waits and nothing is
// opened.
func TestPlanPaths(t *testing.T) {
	ctx := context.Background()
	p, dir := livePlan(t, aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX})
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link, pipe, gone := filepath.Join(dir, "link"), filepath.Join(dir, "pipe"), filepath.Join(dir, "gone")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		src, dst string
		want     error
		says     string // what it is
		at       string // the path the error is about
	}{
		{"a symbolic link at the source", link, file, ErrNotFileOrDir, "a symbolic link", link},
		{"a symbolic link at the destination", file, link, ErrNotFileOrDir, "a symbolic link", link},
		{"a pipe at the source", pipe, file, ErrNotFileOrDir, "a pipe", pipe},
		{"a pipe at the destination", file, pipe, ErrNotFileOrDir, "a pipe", pipe},
		{"no source", gone, file, fs.ErrNotExist, "no such file", gone},
		{"no destination", file, gone, fs.ErrNotExist, "no such file", gone},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := p.Copy(ctx, c.src, c.dst)
			if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.says) || !strings.HasPrefix(err.Error(), c.at+": ") && !strings.Contains(err.Error(), " "+c.at+": ") {
				t.Errorf("got %v", err)
			}
			// Read and Apply say the same of their one path.
			if c.at == c.src {
				_, err = p.Read(c.src)
			} else {
				_, err = p.Apply(ctx, c.dst, aclmap.Source{Mode: 0o600, UID: uint32(os.Getuid()), GID: uint32(os.Getgid())})
			}
			if !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), c.at+": ") {
				t.Errorf("alone: got %v", err)
			}
		})
	}
	// A file its owner may not read is read all the same: the plan opens
	// nothing.
	closed := filepath.Join(dir, "closed")
	if err := os.WriteFile(closed, nil, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Copy(ctx, closed, file); err != nil {
		t.Errorf("a file with mode 0000: %v", err)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0 {
		t.Errorf("the copy of a file with mode 0000 has mode %v", st.Mode())
	}
}

// TestPlanManyGoroutines runs one plan from many goroutines, as the race
// detector wants to see it.
func TestPlanManyGoroutines(t *testing.T) {
	ctx := context.Background()
	p, dir := livePlan(t, aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX})
	gid := uint32(os.Getgid()) + 1
	const workers, files = 8, 25
	var acls [3][]byte
	for i := range acls {
		acls[i], _ = encode(t, fmt.Sprintf("user::rw-,group::r--,group:%d:r--,mask::r--,other::---", gid+uint32(i)))
	}
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range files {
				src := filepath.Join(dir, fmt.Sprintf("src-%d-%d", w, i))
				dst := filepath.Join(dir, fmt.Sprintf("dst-%d-%d", w, i))
				for _, path := range []string{src, dst} {
					if err := os.WriteFile(path, nil, 0o600); err != nil {
						errs <- err
						return
					}
				}
				access := acls[i%len(acls)]
				err := syscall.Setxattr(src, attrNames[posixAccess], access, 0)
				if err == nil {
					_, err = p.Copy(ctx, src, dst)
				}
				if err == nil {
					buf := make([]byte, 256)
					n, gerr := syscall.Getxattr(dst, attrNames[posixAccess], buf)
					if gerr != nil || !bytes.Equal(buf[:n], access) {
						err = fmt.Errorf("%s has % x, want % x (%v)", dst, buf[:n], access, gerr)
					}
				}
				if err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
