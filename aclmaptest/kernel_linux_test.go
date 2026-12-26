//go:build linux

package aclmaptest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bete7512/aclmap/posixacl"
)

const helperEnv = "ACLMAPTEST_ACCESS_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) != "" {
		accessHelper()
		return
	}
	os.Exit(m.Run())
}

// accessHelper runs as one requester. For every path it reads, it asks the
// kernel whether it may use each of the seven permission sets and prints the
// seven answers.
func accessHelper() {
	in := bufio.NewScanner(os.Stdin)
	out := bufio.NewWriter(os.Stdout)
	for in.Scan() {
		var line [7]byte
		for want := 1; want <= 7; want++ {
			line[want-1] = '0'
			if syscall.Access(in.Text(), uint32(want)) == nil {
				line[want-1] = '1'
			}
		}
		out.Write(line[:])
		out.WriteByte('\n')
		out.Flush()
	}
}

type kernelRequester struct {
	who Requester
	in  io.WriteCloser
	out *bufio.Reader
	cmd *exec.Cmd
}

func (k *kernelRequester) ask(t *testing.T, path string) [7]bool {
	t.Helper()
	if _, err := fmt.Fprintln(k.in, path); err != nil {
		t.Fatal(err)
	}
	line, err := k.out.ReadString('\n')
	if err != nil || len(line) != 8 {
		t.Fatalf("helper for uid %d answered %q, %v", k.who.UID, line, err)
	}
	var res [7]bool
	for i := range res {
		res[i] = line[i] == '1'
	}
	return res
}

// LinuxAllows gives the answer the Linux kernel gives, for every kind of
// requester and every permission set. PosixAllows, which follows acl(5),
// differs from the kernel only for an ACL with an empty mask, only for a
// requester that is not the owner and not in the owning group, and only by
// being stricter.
//
// The test has to act as several users, so it runs only as root. It is meant
// for a throwaway container; CONTRIBUTING.md has the command.
func TestPosixAllowsMatchesKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, to act as several users")
	}
	const (
		ownerUID, namedUID, strangerUID = 1000, 1001, 1002
		ownerGID, groupA, groupB        = 100, 2001, 2002
		neutralGID                      = 9999
	)
	dir, err := os.MkdirTemp("", "aclmaptest")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file, sub := filepath.Join(dir, "f"), filepath.Join(dir, "d")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{file, sub} {
		if err := os.Chown(p, ownerUID, ownerGID); err != nil {
			t.Fatal(err)
		}
	}
	probe := posixacl.ACL{Entries: []posixacl.Entry{
		{Tag: posixacl.UserObj, Perm: 6, ID: posixacl.UndefinedID},
		{Tag: posixacl.User, Perm: 4, ID: namedUID},
		{Tag: posixacl.GroupObj, Perm: 0, ID: posixacl.UndefinedID},
		{Tag: posixacl.Mask, Perm: 4, ID: posixacl.UndefinedID},
		{Tag: posixacl.Other, Perm: 0, ID: posixacl.UndefinedID},
	}}
	raw, _ := posixacl.Append(nil, &probe)
	if err := syscall.Setxattr(file, "system.posix_acl_access", raw, 0); err != nil {
		t.Skipf("no POSIX ACL support in %s: %v", dir, err)
	}

	var requesters []*kernelRequester
	for _, uid := range []uint32{ownerUID, namedUID, strangerUID} {
		for set := range 8 {
			who := Requester{UID: uid, GIDs: []uint32{neutralGID}}
			for i, gid := range []uint32{ownerGID, groupA, groupB} {
				if set&(1<<i) != 0 {
					who.GIDs = append(who.GIDs, gid)
				}
			}
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), helperEnv+"=1")
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: neutralGID, Groups: who.GIDs[1:]}}
			cmd.Stderr = os.Stderr
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			k := &kernelRequester{who: who, in: in, out: bufio.NewReader(out), cmd: cmd}
			requesters = append(requesters, k)
			defer func() {
				k.in.Close()
				k.cmd.Wait()
			}()
		}
	}

	r := rand.New(rand.NewPCG(31, 32))
	perm := func() posixacl.Perm { return posixacl.Perm(r.IntN(8)) }
	checked, granted, corner := 0, 0, 0
	for round := range 4000 {
		a := posixacl.ACL{Entries: []posixacl.Entry{{Tag: posixacl.UserObj, Perm: perm(), ID: posixacl.UndefinedID}}}
		named := false
		if r.IntN(2) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.User, Perm: perm(), ID: namedUID})
			named = true
		}
		a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.GroupObj, Perm: perm(), ID: posixacl.UndefinedID})
		for _, gid := range []uint32{groupA, groupB} {
			if r.IntN(2) == 0 {
				a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Group, Perm: perm(), ID: gid})
				named = true
			}
		}
		if named || r.IntN(3) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: perm(), ID: posixacl.UndefinedID})
		}
		a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Other, Perm: perm(), ID: posixacl.UndefinedID})
		raw, err := posixacl.Append(raw[:0], &a)
		if err != nil {
			t.Fatal(err)
		}
		path, obj := file, Object{OwnerUID: ownerUID, OwnerGID: ownerGID}
		if round%2 == 1 {
			path, obj.IsDir = sub, true
		}
		if err := syscall.Setxattr(path, "system.posix_acl_access", raw, 0); err != nil {
			t.Fatal(err)
		}
		for _, k := range requesters {
			kernel := k.ask(t, path)
			for want := posixacl.Perm(1); want <= 7; want++ {
				got := LinuxAllows(&a, obj, &k.who, want)
				if got != kernel[want-1] {
					t.Fatalf("uid %d groups %v asks for %v on\n%s\nthe kernel says %v, LinuxAllows says %v",
						k.who.UID, k.who.GIDs, want, a.String(), kernel[want-1], got)
				}
				checked++
				if got {
					granted++
				}
				if byTheBook := PosixAllows(&a, obj, &k.who, want); byTheBook != got {
					corner++
					emptyMask := false
					for _, e := range a.Entries {
						emptyMask = emptyMask || (e.Tag == posixacl.Mask && e.Perm == 0)
					}
					inOwningGroup := false
					for _, gid := range k.who.GIDs {
						inOwningGroup = inOwningGroup || gid == ownerGID
					}
					if !emptyMask || k.who.UID == ownerUID || inOwningGroup || byTheBook {
						t.Fatalf("uid %d groups %v asks for %v on\n%s\nacl(5) says %v and the kernel %v, outside the known corner",
							k.who.UID, k.who.GIDs, want, a.String(), byTheBook, got)
					}
				}
			}
		}
	}
	t.Logf("%d decisions compared with the kernel, %d of them grants; acl(5) is stricter than the kernel in %d", checked, granted, corner)
	if corner == 0 {
		t.Fatal("the sample never reached the empty-mask corner")
	}
	if granted < checked/10 || granted > checked*9/10 {
		t.Fatalf("the sample is lopsided: %d grants in %d", granted, checked)
	}
}

// readACL returns the ACL the kernel keeps for path under the attribute
// name, and false when it keeps none.
func readACL(t *testing.T, path, name string) (posixacl.ACL, bool) {
	t.Helper()
	buf := make([]byte, 4096)
	n, err := syscall.Getxattr(path, name, buf)
	if errors.Is(err, syscall.ENODATA) {
		return posixacl.ACL{}, false
	}
	if err != nil {
		t.Fatalf("%s of %s: %v", name, path, err)
	}
	var a posixacl.ACL
	if err := posixacl.Decode(&a, buf[:n]); err != nil {
		t.Fatalf("%s of %s: %v", name, path, err)
	}
	return a, true
}

func oneLine(a *posixacl.ACL) string {
	return strings.ReplaceAll(strings.TrimSpace(a.String()), "\n", ",")
}

// TestCreatedMatchesKernel holds [Created] against the running kernel: a
// directory gets a default ACL, a file and a directory are made in it with
// every one of the 512 modes, and the ACL and the mode the kernel gave each
// of them are compared with what Created says. It needs no root: every
// object is the caller's own.
//
// It also holds the two statements of the comment of Created that are not
// in acl(5): the umask is not applied, and a new directory has the default
// ACL of its parent as its own.
func TestCreatedMatchesKernel(t *testing.T) {
	top := t.TempDir()
	probe := posixacl.ACL{Entries: []posixacl.Entry{
		{Tag: posixacl.UserObj, Perm: 7, ID: posixacl.UndefinedID},
		{Tag: posixacl.GroupObj, Perm: 5, ID: posixacl.UndefinedID},
		{Tag: posixacl.Other, Perm: 5, ID: posixacl.UndefinedID},
	}}
	raw, _ := posixacl.Append(nil, &probe)
	if err := syscall.Setxattr(top, "system.posix_acl_default", raw, 0); err != nil {
		t.Skipf("no POSIX ACL support in %s: %v", top, err)
	}

	// Default ACLs by hand: without a mask, with one that holds its
	// entries, with one that holds more and with one that holds less, and
	// with entries that are all empty.
	texts := []string{
		"user::rwx,group::r-x,other::r-x",
		"user::rw-,group::---,other::rwx",
		"user::rwx,user:4242:r-x,group::r-x,mask::r-x,other::r-x",
		"user::rwx,user:4242:rwx,group::r-x,mask::rwx,other::---",
		"user::rw-,user:4242:---,group::--x,mask::r-x,other::r--",
		"user::rw-,user:4242:---,group::--x,mask::--x,other::r--",
		"user::rwx,user:4242:---,group::---,group:4243:---,mask::---,other::r-x",
		"user::rwx,user:4242:---,group::---,group:4243:---,mask::rwx,other::r-x",
		"user::rwx,user:4242:rwx,group::rwx,group:4243:rwx,mask::-w-,other::rwx",
		"user::---,group::rwx,group:4243:r--,mask::r--,other::-wx",
	}
	var defs []posixacl.ACL
	for _, text := range texts {
		a, _, err := posixacl.Parse(strings.ReplaceAll(text, ",", "\n"))
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		defs = append(defs, a)
	}
	// And at random.
	r := rand.New(rand.NewPCG(7, 2026))
	perm := func() posixacl.Perm { return posixacl.Perm(r.IntN(8)) }
	for range 30 {
		a := posixacl.ACL{Entries: []posixacl.Entry{{Tag: posixacl.UserObj, Perm: perm(), ID: posixacl.UndefinedID}}}
		named := false
		if r.IntN(2) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.User, Perm: perm(), ID: 4242})
			named = true
		}
		a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.GroupObj, Perm: perm(), ID: posixacl.UndefinedID})
		if r.IntN(2) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Group, Perm: perm(), ID: 4243})
			named = true
		}
		if named || r.IntN(3) == 0 {
			a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: perm(), ID: posixacl.UndefinedID})
		}
		a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Other, Perm: perm(), ID: posixacl.UndefinedID})
		defs = append(defs, a)
	}

	made, withACL, emptied := 0, 0, 0
	for i := range defs {
		def := &defs[i]
		dir := filepath.Join(top, "d")
		if err := syscall.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		raw, err := posixacl.Append(raw[:0], def)
		if err != nil {
			t.Fatalf("%s: %v", oneLine(def), err)
		}
		// The directory was made below one with a default ACL, so it has
		// an ACL of its own already; only what it hands down counts here.
		if err := syscall.Setxattr(dir, "system.posix_acl_default", raw, 0); err != nil {
			t.Fatalf("%s: %v", oneLine(def), err)
		}
		for mode := uint32(0); mode < 0o1000; mode++ {
			for _, isDir := range [...]bool{false, true} {
				path := filepath.Join(dir, "x")
				if isDir {
					if err := syscall.Mkdir(path, mode); err != nil {
						t.Fatal(err)
					}
				} else {
					fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, mode)
					if err != nil {
						t.Fatal(err)
					}
					syscall.Close(fd)
				}
				made++
				var st syscall.Stat_t
				if err := syscall.Lstat(path, &st); err != nil {
					t.Fatal(err)
				}
				want := Created(def, mode)
				got, has := readACL(t, path, "system.posix_acl_access")
				if !has {
					// The kernel keeps no ACL where the mode says it
					// all.
					got = posixacl.FromMode(st.Mode & 0o777)
				} else {
					withACL++
				}
				want.Sort()
				got.Sort()
				if oneLine(&want) != oneLine(&got) {
					t.Fatalf("default %s, created %04o (directory: %v):\nthe kernel gave %s\nCreated says    %s", oneLine(def), mode, isDir, oneLine(&got), oneLine(&want))
				}
				// The mode the kernel shows is the three entries that
				// go with it.
				var shown uint32
				hasMask := false
				for _, e := range want.Entries {
					switch e.Tag {
					case posixacl.UserObj:
						shown |= uint32(e.Perm) << 6
					case posixacl.Mask:
						shown = shown&^0o070 | uint32(e.Perm)<<3
						hasMask = true
						if e.Perm == 0 && mode&0o070 != 0 {
							emptied++
						}
					case posixacl.GroupObj:
						if !hasMask {
							shown |= uint32(e.Perm) << 3
						}
					case posixacl.Other:
						shown |= uint32(e.Perm)
					}
				}
				if st.Mode&0o777 != shown {
					t.Fatalf("default %s, created %04o (directory: %v): the kernel shows mode %04o, and the entries of %s come to %04o", oneLine(def), mode, isDir, st.Mode&0o777, oneLine(&want), shown)
				}
				if isDir {
					handed, has := readACL(t, path, "system.posix_acl_default")
					handed.Sort()
					sorted := posixacl.ACL{Entries: append([]posixacl.Entry(nil), def.Entries...)}
					sorted.Sort()
					if !has || oneLine(&handed) != oneLine(&sorted) {
						t.Fatalf("default %s, a directory created %04o: its own default ACL is %s", oneLine(def), mode, oneLine(&handed))
					}
					if err := syscall.Rmdir(path); err != nil {
						t.Fatal(err)
					}
				} else if err := syscall.Unlink(path); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := syscall.Rmdir(dir); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d default ACLs, %d objects created and compared, %d of them with an ACL of their own, %d left with an empty mask by a mode that has group bits", len(defs), made, withACL, emptied)
}
