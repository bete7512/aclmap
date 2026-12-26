//go:build linux

package aclmap_test

import (
	"context"
	"errors"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/aclmaptest"
	"github.com/bete7512/aclmap/posixacl"
)

// madeHere creates an object with the given mode in dir, returns the ACL
// the kernel gave it and removes it again. An object without an ACL has the
// one its mode stands for.
func madeHere(t *testing.T, dir string, mode uint32, isDir bool) posixacl.ACL {
	t.Helper()
	path := filepath.Join(dir, "x")
	if isDir {
		if err := syscall.Mkdir(path, mode); err != nil {
			t.Fatal(err)
		}
		defer syscall.Rmdir(path)
	} else {
		fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, mode)
		if err != nil {
			t.Fatal(err)
		}
		syscall.Close(fd)
		defer syscall.Unlink(path)
	}
	buf := make([]byte, 4096)
	n, err := syscall.Getxattr(path, "system.posix_acl_access", buf)
	if errors.Is(err, syscall.ENODATA) {
		var st syscall.Stat_t
		if err := syscall.Lstat(path, &st); err != nil {
			t.Fatal(err)
		}
		return posixacl.FromMode(st.Mode & 0o777)
	}
	if err != nil {
		t.Fatal(err)
	}
	return decodePOSIX(t, buf[:n])
}

// TestNewObjectsOnRealDirectories is the first case of TestNewObjectsByMode
// with nothing modelled but who asks: a directory of this machine gets the
// default ACL a Linux NFS server keeps, another one the default ACL of the
// translation of what that server shows, and the kernel makes a file and a
// directory in each with every one of the 512 modes. What it gave them is
// read back and compared.
//
// There is one user here, so whether a requester may use an object the
// kernel made is the verdict of LinuxAllows on the ACL the kernel gave it.
func TestNewObjectsOnRealDirectories(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	toPOSIX, toServer := w.target(t, aclmap.POSIX, aclmap.Policy{}), w.target(t, aclmap.LinuxNFSServer, aclmap.Policy{})
	top := t.TempDir()
	access := posixacl.FromMode(0o755)
	raw, _ := posixacl.Append(nil, &access)
	if err := syscall.Setxattr(top, "system.posix_acl_default", raw, 0); err != nil {
		t.Skipf("no POSIX ACL support in %s: %v", top, err)
	}
	if err := syscall.Removexattr(top, "system.posix_acl_default"); err != nil {
		t.Fatal(err)
	}
	heirs := w.heirs()
	made, outside := 0, 0
	for _, d := range heirDefaults {
		real, effective := d.acl(d.mask), d.shown()
		src := posixSource(t, &access, true)
		src.Mode = 0o755
		var err error
		if src.DefaultACL, err = posixacl.Append(nil, &effective); err != nil {
			t.Fatal(err)
		}
		sent, err := toServer.tr.Translate(ctx, src)
		if err != nil {
			t.Fatal(err)
		}
		res, err := toPOSIX.tr.Translate(ctx, aclmap.Source{System: aclmap.LinuxNFSServer, ACL: sent.ACL, IsDir: true, Mode: 0o755, UID: ownerUID, GID: ownerGID})
		if err != nil {
			t.Fatal(err)
		}
		got := decodePOSIX(t, res.DefaultACL)

		at, here := filepath.Join(top, "source"), filepath.Join(top, "destination")
		for dir, def := range map[string][]byte{at: mustAppendPOSIX(t, &real), here: res.DefaultACL} {
			if err := syscall.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Setxattr(dir, "system.posix_acl_default", def, 0); err != nil {
				t.Fatal(err)
			}
		}
		for mode := uint32(0); mode < 0o1000; mode++ {
			inScope := mode&7&^(mode>>3&7) == 0
			gains := false
			for _, isDir := range [...]bool{false, true} {
				a, b := madeHere(t, at, mode, isDir), madeHere(t, here, mode, isDir)
				made += 2
				obj := aclmaptest.Object{OwnerUID: strangerUID, OwnerGID: groupB, IsDir: isDir}
				for i := range heirs {
					h := &heirs[i]
					for want := posixacl.Perm(1); want <= posixacl.All; want++ {
						if !aclmaptest.LinuxAllows(&b, obj, &h.who, want) || aclmaptest.LinuxAllows(&a, obj, &h.who, want) {
							continue
						}
						if !inScope {
							gains = true
							continue
						}
						t.Fatalf("the server keeps default %s, the translation of what it shows has default %s (level %v)\nmade with mode %04o (directory: %v), the kernel gave %s below the source and %s below the destination\nT2: %s may use %v below the destination and not below the source",
							oneLinePOSIX(&real), oneLinePOSIX(&got), res.Level, mode, isDir, oneLinePOSIX(&a), oneLinePOSIX(&b), h.name, want)
					}
				}
			}
			if gains {
				outside++
			}
		}
		for _, dir := range []string{at, here} {
			if err := syscall.Rmdir(dir); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("%d default ACLs, %d objects made by the kernel and compared; %d times a mode that gives others what it does not give the group class gave somebody more", len(heirDefaults), made, outside)
}

func mustAppendPOSIX(t *testing.T, a *posixacl.ACL) []byte {
	t.Helper()
	raw, err := posixacl.Append(nil, a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
