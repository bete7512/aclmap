//go:build linux

package posixacl

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const (
	accessAttr  = "system.posix_acl_access"
	defaultAttr = "system.posix_acl_default"
)

// aclDir returns a directory on a file system that stores POSIX ACLs, or
// skips the test.
func aclDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	raw := rawEntries(2, Entry{UserObj, 6, UndefinedID}, Entry{User, 4, 12345}, Entry{GroupObj, 0, UndefinedID}, Entry{Mask, 4, UndefinedID}, Entry{Other, 0, UndefinedID})
	if err := syscall.Setxattr(probe, accessAttr, raw, 0); err != nil {
		t.Skipf("no POSIX ACL support in %s: %v", dir, err)
	}
	return dir
}

func getAttr(path, name string) ([]byte, error) {
	buf := make([]byte, MaxSize)
	n, err := syscall.Getxattr(path, name, buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// The kernel accepts what Append produces and gives it back unchanged, and
// getfacl prints what String prints.
func TestKernelRoundTrip(t *testing.T) {
	dir := aclDir(t)
	getfacl, _ := exec.LookPath("getfacl")
	r := rand.New(rand.NewPCG(3, 4))
	file := filepath.Join(dir, "f")
	sub := filepath.Join(dir, "d")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 400 {
		a := randomACL(r)
		raw, err := Append(nil, &a)
		if err != nil {
			t.Fatal(err)
		}

		// As an access ACL on a file.
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Setxattr(file, accessAttr, raw, 0); err != nil {
			t.Fatalf("the kernel rejects %x: %v\n%s", raw, err, a.String())
		}
		st, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := uint32(st.Mode().Perm()); got != a.Mode() {
			t.Fatalf("the kernel shows mode %o, Mode gives %o\n%s", got, a.Mode(), a.String())
		}
		back, err := getAttr(file, accessAttr)
		if _, equiv := a.EquivMode(); equiv {
			// The kernel keeps a three-entry ACL as the mode alone.
			if !errors.Is(err, syscall.ENODATA) {
				t.Fatalf("a mode-equivalent ACL should leave no attribute, got %x, %v", back, err)
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(back, raw) {
				t.Fatalf("read back %x, wrote %x", back, raw)
			}
			var d ACL
			if err := Decode(&d, back); err != nil || !d.Equal(&a) {
				t.Fatalf("decode of the kernel's value: %v", err)
			}
		}
		if getfacl != "" && i < 60 {
			out, err := exec.Command(getfacl, "-n", "-c", "-E", "-p", file).Output()
			if err != nil {
				t.Fatal(err)
			}
			want := a.String()
			if _, equiv := a.EquivMode(); equiv {
				m := FromMode(a.Mode())
				want = m.String()
			}
			if got := strings.TrimSpace(string(out)); got != want {
				t.Fatalf("getfacl prints:\n%s\nString gives:\n%s", got, want)
			}
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}

		// As a default ACL on a directory: kept as it is, three entries or not.
		if err := syscall.Setxattr(sub, defaultAttr, raw, 0); err != nil {
			t.Fatalf("the kernel rejects %x as a default ACL: %v", raw, err)
		}
		back, err = getAttr(sub, defaultAttr)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(back, raw) {
			t.Fatalf("default ACL: read back %x, wrote %x", back, raw)
		}
	}
}

// Valid agrees with the kernel about which entry lists are an ACL. The one
// intended difference is a repeated id, which the kernel lets through.
func TestKernelValidity(t *testing.T) {
	dir := aclDir(t)
	file := filepath.Join(dir, "f")
	r := rand.New(rand.NewPCG(5, 6))
	tags := []Tag{UserObj, User, GroupObj, Group, Mask, Other}
	accepted, rejected := 0, 0
	for range 6000 {
		var entries []Entry
		if r.IntN(3) == 0 {
			// Start from something valid and damage it a little.
			a := randomACL(r)
			entries = a.Entries
			switch r.IntN(4) {
			case 0:
				if len(entries) > 0 {
					i := r.IntN(len(entries))
					entries = append(entries[:i:i], entries[i+1:]...)
				}
			case 1:
				i, j := r.IntN(len(entries)), r.IntN(len(entries))
				entries[i], entries[j] = entries[j], entries[i]
			case 2:
				entries = append(entries, entries[r.IntN(len(entries))])
			}
		} else {
			for range r.IntN(7) {
				e := Entry{Tag: tags[r.IntN(len(tags))], Perm: Perm(r.IntN(8)), ID: uint32(r.IntN(4))}
				entries = append(entries, e)
			}
			// Mostly in tag order, so that a fair share is valid.
			if r.IntN(4) != 0 {
				a := ACL{Entries: entries}
				a.Sort()
			}
		}
		raw := rawEntries(2, entries...)
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		kernelErr := syscall.Setxattr(file, accessAttr, raw, 0)
		os.Remove(file)

		var a ACL
		if err := Decode(&a, raw); err != nil {
			t.Fatalf("Decode rejects a structurally sound value: %v", err)
		}
		ours := a.Valid()
		switch {
		case len(entries) == 0:
			// The header alone removes the ACL; that is not an error for
			// the kernel and "no ACL" for this package.
			if kernelErr != nil {
				t.Fatalf("the kernel rejects the header-only value: %v", kernelErr)
			}
		case kernelErr == nil && ours != nil:
			if !hasRepeatedID(entries) {
				t.Fatalf("the kernel accepts what Valid rejects (%v):\n%s", ours, a.String())
			}
			accepted++
		case kernelErr != nil && ours == nil:
			t.Fatalf("Valid accepts what the kernel rejects (%v):\n%s", kernelErr, a.String())
		case kernelErr == nil:
			accepted++
		default:
			rejected++
		}
	}
	if accepted < 200 || rejected < 200 {
		t.Fatalf("the test did not exercise both outcomes: %d accepted, %d rejected", accepted, rejected)
	}
}

func hasRepeatedID(entries []Entry) bool {
	seen := map[Entry]bool{}
	for _, e := range entries {
		if e.Tag != User && e.Tag != Group {
			continue
		}
		k := Entry{Tag: e.Tag, ID: e.ID}
		if seen[k] {
			return true
		}
		seen[k] = true
	}
	return false
}
