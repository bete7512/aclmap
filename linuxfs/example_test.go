//go:build linux

package linuxfs_test

import (
	"bytes"
	"context"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/linuxfs"
	"github.com/bete7512/aclmap/posixacl"
)

// copyFile copies one file: its data with io.Copy, then its permissions in
// three steps.
func copyFile(ctx context.Context, tr *aclmap.Translator, from, to *linuxfs.Mount, srcPath, dstPath string, buf []byte) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}

	// 1. Read at the source: the ACL, the mode and the owner, with one
	// fstat and one fgetxattr on the descriptor that is open anyway.
	src, err := from.Read(int(in.Fd()), buf)
	if err != nil {
		return err
	}
	// 2. Translate. Files that share an ACL share the answer, so this is
	// a lookup for all but the first of them.
	res, err := tr.Translate(ctx, src)
	if err != nil {
		return err // it cannot be carried over without widening access
	}
	if res.Level < aclmap.Equivalent {
		log.Printf("%s: %v", srcPath, res.Report)
	}
	// The owner and the group the ACL is written for, before the ACL:
	// changing them afterwards can clear bits that were just written.
	if err := out.Chown(int(res.UID), int(res.GID)); err != nil {
		return err
	}
	// 3. Write at the destination: one fstat and one fsetxattr. If that
	// fails, the copy is left closed to everyone but its owner.
	if err := to.Write(int(out.Fd()), &res); err != nil {
		return err
	}
	return out.Close()
}

// A file is copied from an NFSv4 mount to a local file system, and its NFSv4
// ACL arrives as a POSIX ACL.
func Example() {
	srcRoot, err := os.Open("/mnt/filer")
	if err != nil {
		log.Fatal(err)
	}
	dstRoot, err := os.Open("/srv/data")
	if err != nil {
		log.Fatal(err)
	}

	// Once per mount: what does it keep? A local file system can be asked,
	// and the answer can be printed.
	to, err := linuxfs.Probe(int(dstRoot.Fd()))
	if err != nil {
		log.Fatal(err)
	}
	// An NFSv4 mount cannot: no client sees whether its server keeps NFSv4
	// ACLs or POSIX ACLs. This one is a filer that keeps NFSv4 ACLs. For
	// the NFS server of a Linux machine it would be aclmap.LinuxNFSServer.
	from, err := linuxfs.Declare(int(srcRoot.Fd()), aclmap.NFSv4)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("from a %v", from) // from a NFS mount with NFSv4 ACLs in system.nfs4_acl
	log.Printf("to a %v", to)     // to a file system with POSIX ACLs in system.posix_acl_access

	// Who is who on both sides: uid or gid, NFSv4 name, SID.
	ids, err := idmap.ParseTable(strings.NewReader(`
		u1000  alice@example.com  S-1-5-21-1-2-3-1000
		g100   staff@example.com  S-1-5-21-1-2-3-513
		g2001  eng@example.com    S-1-5-21-1-2-3-2001
		g2002  qa@example.com     S-1-5-21-1-2-3-2002
	`))
	if err != nil {
		log.Fatal(err)
	}

	// Once per copy job: the translator between the two. It is safe for
	// concurrent use and remembers the answer for every distinct ACL.
	tr, err := aclmap.New(aclmap.Config{
		From:     from.System(), // aclmap.NFSv4
		To:       to.System(),   // aclmap.POSIX
		Resolver: ids,
	})
	if err != nil {
		log.Fatal(err)
	}

	buf := make([]byte, linuxfs.BufferSize) // one per worker
	err = copyFile(context.Background(), tr, from, to, "/mnt/filer/report.pdf", "/srv/data/report.pdf", buf)
	if err != nil {
		log.Fatal(err)
	}
}

func probeDir(t *testing.T, dir string) *linuxfs.Mount {
	t.Helper()
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	m, err := linuxfs.Probe(int(d.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if !m.HasACLs() || m.System() != aclmap.POSIX {
		t.Skipf("%s is on a file system with %v", dir, m)
	}
	return m
}

// getfacl returns what the system's own tool says about a file, or "" when
// the tool is not installed.
func getfacl(t *testing.T, path string) string {
	t.Helper()
	tool, err := exec.LookPath("getfacl")
	if err != nil {
		return ""
	}
	out, err := exec.Command(tool, "--omit-header", "--numeric", "--absolute-names", path).Output()
	if err != nil {
		t.Fatalf("getfacl: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// TestCopyFile runs the function of the example on real files: the copy has
// the data, the ACL and the mode of the original.
func TestCopyFile(t *testing.T) {
	srcDir, dstDir := t.TempDir(), t.TempDir()
	from, to := probeDir(t, srcDir), probeDir(t, dstDir)
	tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to.System()})
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, linuxfs.BufferSize)
	ctx := context.Background()
	uid := os.Getuid()

	// A file with an ACL.
	data := bytes.Repeat([]byte("some data\n"), 1000)
	src := filepath.Join(srcDir, "report")
	if err := os.WriteFile(src, data, 0o600); err != nil {
		t.Fatal(err)
	}
	text := "user::rw-,user:" + strconv.Itoa(uid+1) + ":r--,group::r--,group:" + strconv.Itoa(uid+2) + ":rw-,mask::rw-,other::---"
	access, _, err := posixacl.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := posixacl.Append(nil, &access)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	err = from.Write(int(f.Fd()), &aclmap.Result{System: aclmap.POSIX, ACL: blob, Mode: 0o660})
	f.Close()
	if err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(dstDir, "report")
	if err := copyFile(ctx, tr, from, to, src, dst, buf); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
		t.Errorf("the data differs: %v", err)
	}
	want, got := getfacl(t, src), getfacl(t, dst)
	if want != got {
		t.Errorf("getfacl of the copy:\n%s\nof the original:\n%s", got, want)
	}
	if want != "" && !strings.Contains(got, "user:"+strconv.Itoa(uid+1)+":r--") {
		t.Errorf("getfacl of the copy:\n%s", got)
	}
	srcInfo, _ := os.Stat(src)
	dstInfo, _ := os.Stat(dst)
	if srcInfo.Mode() != dstInfo.Mode() || dstInfo.Mode().Perm() != 0o660 {
		t.Errorf("mode %v, original %v", dstInfo.Mode(), srcInfo.Mode())
	}

	// A file without an ACL, copied into a directory whose default ACL
	// would give the copy one. The copy ends up as the original: mode only.
	plain := filepath.Join(srcDir, "plain")
	if err := os.WriteFile(plain, data, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(plain, 0o640); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dstDir, "shared")
	if err := os.Mkdir(sub, 0o770); err != nil {
		t.Fatal(err)
	}
	def, _, err := posixacl.Parse("user::rwx,user:" + strconv.Itoa(uid+1) + ":rwx,group::rwx,mask::rwx,other::r-x")
	if err != nil {
		t.Fatal(err)
	}
	defBlob, err := posixacl.Append(nil, &def)
	if err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(sub)
	if err != nil {
		t.Fatal(err)
	}
	err = to.Write(int(d.Fd()), &aclmap.Result{System: aclmap.POSIX, Mode: 0o770, Trivial: true, DefaultACL: defBlob, IsDir: true})
	d.Close()
	if err != nil {
		t.Fatal(err)
	}
	dst = filepath.Join(sub, "plain")
	if err := copyFile(ctx, tr, from, to, plain, dst, buf); err != nil {
		t.Fatal(err)
	}
	if want, got := getfacl(t, plain), getfacl(t, dst); want != got {
		t.Errorf("getfacl of the copy:\n%s\nof the original:\n%s", got, want)
	}
	if info, _ := os.Stat(dst); info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", info.Mode())
	}

	// Two files, one ACL: translated once.
	if st := tr.Stats(); st.Misses != 2 || st.Hits != 0 {
		t.Errorf("stats %+v", st)
	}
	if err := copyFile(ctx, tr, from, to, src, filepath.Join(dstDir, "again"), buf); err != nil {
		t.Fatal(err)
	}
	if st := tr.Stats(); st.Misses != 2 || st.Hits != 1 {
		t.Errorf("stats %+v", st)
	}

	// The copy refuses to overwrite.
	if err := copyFile(ctx, tr, from, to, src, filepath.Join(dstDir, "again"), buf); err == nil {
		t.Error("an existing file was overwritten")
	}
}
