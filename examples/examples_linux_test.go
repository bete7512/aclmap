//go:build linux

package examples_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/examples"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/linuxfs"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/objmeta"
	"github.com/bete7512/aclmap/posixacl"
)

// place is a directory of the test on a file system with POSIX ACLs, and the
// ids the test can use there: its own, and two that belong to nobody.
type place struct {
	dir      string
	mount    *linuxfs.Mount
	uid, gid uint32
	ids      *idmap.Table
}

func newPlace(t *testing.T) place {
	t.Helper()
	p := place{dir: t.TempDir(), uid: uint32(os.Getuid()), gid: uint32(os.Getgid())}
	d, err := os.Open(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if p.mount, err = linuxfs.Probe(int(d.Fd())); err != nil {
		t.Fatal(err)
	}
	if !p.mount.HasACLs() || p.mount.System() != aclmap.POSIX {
		t.Skipf("%s is on a %v", p.dir, p.mount)
	}
	// The names and SIDs the other systems have for the ids used here.
	p.ids, err = idmap.ParseTable(strings.NewReader(fmt.Sprintf(`
		u%d  alice@example.com  S-1-5-21-1-2-3-1000
		u%d  bob@example.com    S-1-5-21-1-2-3-1001
		g%d  staff@example.com  S-1-5-21-1-2-3-513
		g%d  eng@example.com    S-1-5-21-1-2-3-2001
	`, p.uid, p.uid+1, p.gid, p.gid+1)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// write creates a file or directory with a POSIX ACL given as text.
func (p place) write(t *testing.T, path, content, acl string, mode uint32) {
	t.Helper()
	isDir := content == ""
	var f *os.File
	var err error
	if isDir {
		if err = os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		f, err = os.Open(path)
	} else {
		f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !isDir {
		if _, err := f.WriteString(content); err != nil {
			t.Fatal(err)
		}
	}
	access, def, err := posixacl.Parse(acl)
	if err != nil {
		t.Fatal(err)
	}
	res := aclmap.Result{System: aclmap.POSIX, Mode: mode, IsDir: isDir}
	if res.ACL, err = posixacl.Append(nil, &access); err != nil {
		t.Fatal(err)
	}
	if len(def.Entries) > 0 {
		if res.DefaultACL, err = posixacl.Append(nil, &def); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.mount.Write(int(f.Fd()), &res); err != nil {
		t.Fatal(err)
	}
}

// read returns the permissions of a file or directory as text: the mode,
// then the ACL as getfacl prints it.
func (p place) read(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	src, err := p.mount.Read(int(f.Fd()), nil)
	if err != nil {
		t.Fatal(err)
	}
	var access, def posixacl.ACL
	if len(src.ACL) > 0 {
		if err := posixacl.Decode(&access, src.ACL); err != nil {
			t.Fatal(err)
		}
	}
	if len(src.DefaultACL) > 0 {
		if err := posixacl.Decode(&def, src.DefaultACL); err != nil {
			t.Fatal(err)
		}
	}
	return fmt.Sprintf("%04o\n%s", src.Mode&0o7777, posixacl.Format(&access, &def))
}

// mustPlan makes the plan of a copy between the two ends named.
func mustPlan(t *testing.T, p place, from, to aclmap.System) *linuxfs.Plan {
	t.Helper()
	plan, err := linuxfs.NewPlan(aclmap.Config{From: from, To: to, Resolver: p.ids})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func (p place) acl(format string) string {
	return fmt.Sprintf(format, p.uid+1, p.gid+1)
}

// TestCopyPermissions gives a tree that was copied without its permissions
// the permissions of its source, with one plan and one call per file.
func TestCopyPermissions(t *testing.T) {
	ctx := context.Background()
	p := newPlace(t)
	src, dst := filepath.Join(p.dir, "src"), filepath.Join(p.dir, "dst")
	fileACL := p.acl("user::rw-,user:%d:r--,group::r--,group:%d:rw-,mask::rw-,other::---")
	dirACL := p.acl("user::rwx,user:%d:r-x,group::r-x,group:%d:rwx,mask::rwx,other::---,default:user::rwx,default:group::r-x,default:group:%[2]d:rwx,default:mask::rwx,default:other::---")
	lockedACL := p.acl("user::r-x,group::r-x,group:%[2]d:r-x,mask::r-x,other::---")
	t.Cleanup(func() { // so that the test's directory can be removed
		os.Chmod(filepath.Join(src, "locked"), 0o700)
		os.Chmod(filepath.Join(dst, "locked"), 0o700)
	})

	// The source, with its permissions.
	p.write(t, src, "", dirACL, 0o770)
	p.write(t, filepath.Join(src, "a.txt"), "a", fileACL, 0o660)
	p.write(t, filepath.Join(src, "sub"), "", dirACL, 0o770)
	p.write(t, filepath.Join(src, "sub", "b.txt"), "b", fileACL, 0o660)
	// A directory nobody may write to, with a file in it: its permissions
	// have to come after those of the file.
	if err := os.Mkdir(filepath.Join(src, "locked"), 0o700); err != nil {
		t.Fatal(err)
	}
	p.write(t, filepath.Join(src, "locked", "c.txt"), "c", fileACL, 0o660)
	if access, _, err := posixacl.Parse(lockedACL); err != nil {
		t.Fatal(err)
	} else if raw, err := posixacl.Append(nil, &access); err != nil {
		t.Fatal(err)
	} else if err := syscall.Setxattr(filepath.Join(src, "locked"), "system.posix_acl_access", raw, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	// One file has no copy: it is listed, and the rest is done.
	p.write(t, filepath.Join(src, "only-here.txt"), "x", fileACL, 0o660)

	// The copy, as a tool leaves it that copies data and nothing else.
	names := []string{"", "a.txt", "sub", "sub/b.txt", "locked", "locked/c.txt"}
	for _, name := range names {
		path := filepath.Join(dst, name)
		if strings.HasSuffix(name, ".txt") {
			if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	plan, err := linuxfs.NewPlan(aclmap.Config{From: aclmap.POSIX, To: aclmap.POSIX})
	if err != nil {
		t.Fatal(err)
	}
	tally, refused, err := examples.CopyPermissions(ctx, plan, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if got, want := p.read(t, filepath.Join(dst, name)), p.read(t, filepath.Join(src, name)); got != want {
			t.Errorf("%q has\n%s\nand its source\n%s", name, got, want)
		}
	}
	if len(refused) != 1 || refused[0].Path != filepath.Join(src, "only-here.txt") || !errors.Is(refused[0].Err, os.ErrNotExist) {
		t.Errorf("refused: %v", refused)
	}
	c := tally.Counts()
	if c.Objects != 7 || c.Levels[aclmap.Lossless] != 6 || c.Failures["other"] != 1 {
		t.Errorf("counted %+v", c)
	}
	if _, err := os.Lstat(filepath.Join(dst, "link")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a link appeared at the destination: %v", err)
	}
}

// TestCopyTree copies a small tree between two directories and compares the
// permissions of every copy with those of its original.
func TestCopyTree(t *testing.T) {
	p := newPlace(t)
	src, dst := filepath.Join(p.dir, "src"), filepath.Join(p.dir, "dst")
	fileACL := p.acl("user::rw-,user:%d:r--,group::r--,group:%d:rw-,mask::rw-,other::---")
	dirACL := p.acl("user::rwx,group::r-x,group:%[2]d:rwx,mask::rwx,other::---,default:user::rwx,default:group::r-x,default:group:%[2]d:rwx,default:mask::rwx,default:other::---")
	p.write(t, src, "", dirACL, 0o770)
	p.write(t, filepath.Join(src, "report.txt"), "the report\n", fileACL, 0o660)
	p.write(t, filepath.Join(src, "notes.txt"), "notes\n", fileACL, 0o660)
	p.write(t, filepath.Join(src, "plain.txt"), "no ACL\n", "user::rw-,group::r--,other::---", 0o640)
	p.write(t, filepath.Join(src, "sub"), "", dirACL, 0o770)
	p.write(t, filepath.Join(src, "sub", "deep.txt"), "deep\n", fileACL, 0o660)
	if err := os.Symlink("report.txt", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}

	// The caller says what the two ends keep. Both are this file system.
	plan := mustPlan(t, p, aclmap.POSIX, aclmap.POSIX)
	tally, refused, err := examples.CopyTree(context.Background(), plan, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if c := tally.Counts(); c.Objects != 6 || c.Levels[aclmap.Lossless] != 6 || len(refused) != 0 {
		t.Errorf("counted %+v, refused %v", c, refused)
	}
	if _, err := os.Lstat(filepath.Join(dst, "link")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a link appeared at the destination: %v", err)
	}
	for _, name := range []string{"", "report.txt", "notes.txt", "plain.txt", "sub", "sub/deep.txt"} {
		want, got := p.read(t, filepath.Join(src, name)), p.read(t, filepath.Join(dst, name))
		if got != want {
			t.Errorf("%q: the copy has\n%s\nand the original\n%s", name, got, want)
		}
	}
	data, err := os.ReadFile(filepath.Join(dst, "sub", "deep.txt"))
	if err != nil || string(data) != "deep\n" {
		t.Errorf("the data of a copy: %q, %v", data, err)
	}
	// A name that is a symbolic link is not followed, even when a caller
	// asks for it by name, and neither is a directory copied as a file.
	for _, name := range []string{"link", "sub"} {
		if _, err := examples.CopyFile(context.Background(), plan, filepath.Join(src, name), filepath.Join(dst, "copy-of-"+name)); !errors.Is(err, examples.ErrNotRegular) {
			t.Errorf("a copy of %q as a file: %v", name, err)
		}
		if _, err := os.Lstat(filepath.Join(dst, "copy-of-"+name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a copy of %q as a file made something: %v", name, err)
		}
	}
	// A file is not copied over one that is there.
	if _, err := examples.CopyFile(context.Background(), plan, filepath.Join(src, "notes.txt"), filepath.Join(dst, "report.txt")); !errors.Is(err, os.ErrExist) {
		t.Errorf("a copy over an existing file: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(dst, "report.txt")); err != nil || string(data) != "the report\n" {
		t.Errorf("the file that was there: %q, %v", data, err)
	}
	// The second copy into the same place is refused before anything is
	// written, and so is a copy into its own source.
	if _, _, err := examples.CopyTree(context.Background(), plan, src, dst); !errors.Is(err, os.ErrExist) {
		t.Errorf("a copy over an existing directory: %v", err)
	}
	inside := filepath.Join(src, "sub", "copy")
	if _, _, err := examples.CopyTree(context.Background(), plan, src, inside); err == nil {
		t.Error("a copy into its own source was made")
	}
	if _, err := os.Lstat(inside); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a copy into its own source made something: %v", err)
	}
	// A root that is a link, or a file, is no tree.
	rootLink := filepath.Join(p.dir, "link-to-src")
	if err := os.Symlink(src, rootLink); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{rootLink, filepath.Join(src, "report.txt")} {
		other := filepath.Join(p.dir, "other")
		if _, _, err := examples.CopyTree(context.Background(), plan, root, other); err == nil {
			t.Errorf("%s was taken for a tree", root)
		}
		if _, _, err := examples.CopyPermissions(context.Background(), plan, root, dst); err == nil {
			t.Errorf("%s was taken for a tree", root)
		}
		if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a copy of %s made something: %v", root, err)
		}
	}
}

// TestCopyTreeGoesOn: what cannot be copied is listed, and the rest is done.
func TestCopyTreeGoesOn(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	p := newPlace(t)
	src, dst := filepath.Join(p.dir, "src"), filepath.Join(p.dir, "dst")
	p.write(t, src, "", "user::rwx,group::r-x,other::---", 0o750)
	p.write(t, filepath.Join(src, "open.txt"), "open\n", "user::rw-,group::r--,other::---", 0o640)
	// A file its owner may not read: the data cannot be copied.
	p.write(t, filepath.Join(src, "closed.txt"), "closed\n", "user::---,group::---,other::---", 0)
	// A directory its owner may not list.
	p.write(t, filepath.Join(src, "dark"), "", "user::---,group::---,other::---", 0)
	t.Cleanup(func() { os.Chmod(filepath.Join(src, "dark"), 0o700) })

	tally, refused, err := examples.CopyTree(context.Background(), mustPlan(t, p, aclmap.POSIX, aclmap.POSIX), src, dst)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range refused {
		if !errors.Is(r.Err, os.ErrPermission) {
			t.Errorf("%s: %v", r.Path, r.Err)
		}
		names = append(names, filepath.Base(r.Path))
	}
	if strings.Join(names, " ") != "closed.txt dark" {
		t.Errorf("refused: %v", refused)
	}
	if got, want := p.read(t, filepath.Join(dst, "open.txt")), p.read(t, filepath.Join(src, "open.txt")); got != want {
		t.Errorf("the file next to them has\n%s\nwant\n%s", got, want)
	}
	// The directory that could not be listed is there, with its own
	// permissions, and empty.
	if c := tally.Counts(); c.Levels[aclmap.Lossless] != 3 || c.Failures["other"] != 1 {
		t.Errorf("counted %+v", c)
	}
}

// TestCopyTreeAndTheGroup: the copy of a file has the group of its original,
// not that of whoever ran the copy, and a directory that gives its group to
// what is created in it does so in the copy.
func TestCopyTreeAndTheGroup(t *testing.T) {
	p := newPlace(t)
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
	src, dst := filepath.Join(p.dir, "src"), filepath.Join(p.dir, "dst")
	p.write(t, src, "", "user::rwx,group::rwx,other::---,default:user::rwx,default:group::rw-,default:other::---", 0o770)
	p.write(t, filepath.Join(src, "shared.txt"), "x\n", "user::rw-,group::rw-,other::---", 0o660)
	for _, name := range []string{src, filepath.Join(src, "shared.txt")} {
		if err := os.Chown(name, -1, project); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(src, 0o770|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	_, refused, err := examples.CopyTree(context.Background(), mustPlan(t, p, aclmap.POSIX, aclmap.POSIX), src, dst)
	if err != nil || len(refused) != 0 {
		t.Fatalf("%v, %v", err, refused)
	}
	gidOf := func(path string) uint32 {
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil {
			t.Fatal(err)
		}
		return st.Gid
	}
	for _, name := range []string{"", "shared.txt"} {
		if got := gidOf(filepath.Join(dst, name)); got != uint32(project) {
			t.Errorf("%q: the copy has gid %d, and the original %d", name, got, project)
		}
		if want, got := p.read(t, filepath.Join(src, name)), p.read(t, filepath.Join(dst, name)); got != want {
			t.Errorf("%q: the copy has\n%s\nand the original\n%s", name, got, want)
		}
	}
	// What is made in the copy of the directory belongs to the group of
	// the directory, as in the original.
	for _, dir := range []string{src, dst} {
		made := filepath.Join(dir, "new.txt")
		if err := os.WriteFile(made, nil, 0o660); err != nil {
			t.Fatal(err)
		}
		if got := gidOf(made); got != uint32(project) {
			t.Errorf("%s: gid %d, want %d", made, got, project)
		}
	}
}

// TestBucketRoundTrip sends a file to a bucket and brings it back. The ACL
// goes into the metadata as it is and comes out the same.
func TestBucketRoundTrip(t *testing.T) {
	p := newPlace(t)
	ctx := context.Background()
	bucket := examples.DirBucket{Dir: t.TempDir()}
	orig, back := filepath.Join(p.dir, "report.txt"), filepath.Join(p.dir, "restored.txt")
	p.write(t, orig, "the report\n", p.acl("user::rw-,user:%d:r--,group::r--,group:%d:rw-,mask::rw-,other::---"), 0o660)

	// A plan to a bucket only reads, and one from a bucket only applies.
	up := mustPlan(t, p, aclmap.POSIX, aclmap.AnySystem)
	down := mustPlan(t, p, aclmap.AnySystem, aclmap.POSIX)
	if err := examples.Upload(ctx, bucket, up, orig, "docs/report.txt"); err != nil {
		t.Fatal(err)
	}
	// What is not a regular file is not put.
	if err := examples.Upload(ctx, bucket, up, p.dir, "a-directory"); !errors.Is(err, examples.ErrNotRegular) {
		t.Errorf("a directory as an object: %v", err)
	}
	if err := os.Symlink(orig, filepath.Join(p.dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := examples.Upload(ctx, bucket, up, filepath.Join(p.dir, "link"), "a-link-to-it"); !errors.Is(err, linuxfs.ErrNotFileOrDir) {
		t.Errorf("a symbolic link as an object: %v", err)
	}
	for _, key := range []string{"a-directory", "a-link-to-it"} {
		if _, _, err := bucket.Get(ctx, key); !errors.Is(err, examples.ErrNoObject) {
			t.Errorf("%q was put: %v", key, err)
		}
	}
	// The tools of the store find the three keys they know.
	_, md, err := bucket.Get(ctx, "docs/report.txt")
	if err != nil {
		t.Fatal(err)
	}
	// The mode there is the bits of the owner, because the file has an
	// ACL: a tool that applies the mode alone must not give the owning
	// group what the mask shows.
	if md["file-owner"] != fmt.Sprint(p.uid) || md["file-group"] != fmt.Sprint(p.gid) || md["file-permissions"] != "0100600" {
		t.Errorf("metadata: %v", md)
	}

	res, err := examples.Download(ctx, bucket, down, "docs/report.txt", back)
	if err != nil {
		t.Fatal(err)
	}
	if res.Level != aclmap.Lossless {
		t.Errorf("level %v: %v", res.Level, res.Report)
	}
	if want, got := p.read(t, orig), p.read(t, back); got != want {
		t.Errorf("restored with\n%s\nwant\n%s", got, want)
	}
	if data, err := os.ReadFile(back); err != nil || string(data) != "the report\n" {
		t.Errorf("the data: %q, %v", data, err)
	}

	// An ACL too large for the metadata of one object goes into an object
	// of its own at the upload, and is fetched from there at the download.
	var many strings.Builder
	many.WriteString("user::rw-,group::r--,mask::r--,other::---")
	for i := range 250 {
		fmt.Fprintf(&many, ",user:%d:r--", int(p.uid)+10+i)
	}
	bigOrig, bigBack := filepath.Join(p.dir, "big.txt"), filepath.Join(p.dir, "big-restored.txt")
	p.write(t, bigOrig, "big\n", many.String(), 0o640)
	if err := examples.Upload(ctx, bucket, up, bigOrig, "big.txt"); err != nil {
		t.Fatal(err)
	}
	bigBody, bigMD, err := bucket.Get(ctx, "big.txt")
	if err != nil {
		t.Fatal(err)
	}
	bigBody.Close()
	if bigMD["aclmap-ref"] == "" || bigMD["aclmap-acl"] != "" {
		t.Errorf("the metadata of an object with a large ACL: %v", bigMD)
	}
	if _, err := examples.Download(ctx, bucket, down, "big.txt", bigBack); err != nil {
		t.Fatal(err)
	}
	if want, got := p.read(t, bigOrig), p.read(t, bigBack); got != want {
		t.Errorf("a large ACL was restored as\n%s\nwant\n%s", got, want)
	}

	// An object nobody recorded anything for is restored private.
	if err := bucket.Put(ctx, "bare", strings.NewReader("x"), nil); err != nil {
		t.Fatal(err)
	}
	bare := filepath.Join(p.dir, "bare")
	if _, err := examples.Download(ctx, bucket, down, "bare", bare); !errors.Is(err, examples.ErrNoPermissions) {
		t.Errorf("an object without a record: %v", err)
	}
	if got := p.read(t, bare); !strings.HasPrefix(got, "0600\n") {
		t.Errorf("it was restored with %s", got)
	}
	if _, err := examples.Download(ctx, bucket, down, "missing", filepath.Join(p.dir, "missing")); !errors.Is(err, examples.ErrNoObject) {
		t.Errorf("an object that is not there: %v", err)
	}

	// Somebody changed the owner of the object in a file view of the
	// bucket. The keys and the ACL now contradict each other, and Download
	// does not choose: the file stays private.
	body, md, err := bucket.Get(ctx, "docs/report.txt")
	if err != nil {
		t.Fatal(err)
	}
	md["file-owner"] = fmt.Sprint(p.uid + 5)
	err = bucket.Put(ctx, "changed", body, md)
	body.Close()
	if err != nil {
		t.Fatal(err)
	}
	changed := filepath.Join(p.dir, "changed")
	if _, err := examples.Download(ctx, bucket, down, "changed", changed); !errors.Is(err, objmeta.ErrStale) {
		t.Errorf("a record whose keys were changed: %v", err)
	}
	if got := p.read(t, changed); !strings.HasPrefix(got, "0600\n") || strings.Contains(got, "user:") {
		t.Errorf("it was left with %s", got)
	}

	// An object that stands for a directory is not restored to a file.
	dirSrc := aclmap.Source{System: aclmap.POSIX, IsDir: true, Mode: 0o777, UID: p.uid, GID: p.gid}
	dirMD := map[string]string{}
	if _, err := objmeta.Encode(dirMD, &dirSrc, nil); err != nil {
		t.Fatal(err)
	}
	if err := bucket.Put(ctx, "docs/", strings.NewReader(""), dirMD); err != nil {
		t.Fatal(err)
	}
	asFile := filepath.Join(p.dir, "a-directory")
	if _, err := examples.Download(ctx, bucket, down, "docs/", asFile); !errors.Is(err, examples.ErrNotAFile) {
		t.Errorf("an object that stands for a directory: %v", err)
	}
	if _, err := os.Lstat(asFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("something was written for it: %v", err)
	}
	// Nor one that stands for a symbolic link, whose mode is rwx for all.
	if err := bucket.Put(ctx, "a-link", strings.NewReader("target"), map[string]string{"file-owner": fmt.Sprint(p.uid), "file-group": fmt.Sprint(p.gid), "file-permissions": "0120777"}); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(p.dir, "a-link")
	if _, err := examples.Download(ctx, bucket, down, "a-link", link); !errors.Is(err, examples.ErrNoPermissions) {
		t.Errorf("an object that stands for a symbolic link: %v", err)
	}
	if got := p.read(t, link); !strings.HasPrefix(got, "0600\n") {
		t.Errorf("it was left with %s", got)
	}

	// The file gets the owner the record names, because the ACL is written
	// for that owner. A process that may not give files away leaves the
	// file private and says so.
	if os.Getuid() != 0 {
		other := aclmap.Source{System: aclmap.POSIX, Mode: 0o604, UID: p.uid + 7, GID: p.gid}
		otherMD := map[string]string{}
		if _, err := objmeta.Encode(otherMD, &other, nil); err != nil {
			t.Fatal(err)
		}
		if err := bucket.Put(ctx, "of-another", strings.NewReader("x"), otherMD); err != nil {
			t.Fatal(err)
		}
		// Mode 0604: the owner may read and write, everyone else may read,
		// the owning group may not. Left with the user who restores it, the
		// file would give its real owner the bits of everyone else.
		ofAnother := filepath.Join(p.dir, "of-another")
		if _, err := examples.Download(ctx, bucket, down, "of-another", ofAnother); !errors.Is(err, linuxfs.ErrOwner) || !errors.Is(err, syscall.EPERM) {
			t.Errorf("a file of another user: %v", err)
		}
		if got := p.read(t, ofAnother); !strings.HasPrefix(got, "0600\n") {
			t.Errorf("it was left with %s", got)
		}
	}
}

// TestBucketFromOtherSystems restores objects whose ACLs were recorded on
// other systems: an NFSv4 server and an SMB share. One plan serves them all,
// because each record says where its ACL is from.
func TestBucketFromOtherSystems(t *testing.T) {
	p := newPlace(t)
	ctx := context.Background()
	bucket := examples.DirBucket{Dir: t.TempDir()}
	down := mustPlan(t, p, aclmap.AnySystem, aclmap.POSIX)

	// What a mover would have recorded on an NFSv4 mount.
	acl, err := nfs4acl.Parse("A::OWNER@:rwatTcCy, A::bob@example.com:rtcy, A:g:eng@example.com:rwatcy, A::EVERYONE@:tcy")
	if err != nil {
		t.Fatal(err)
	}
	fromNFS := aclmap.Source{System: aclmap.NFSv4, UID: p.uid, GID: p.gid, Mode: 0o660}
	if fromNFS.ACL, err = nfs4acl.Append(nil, &acl); err != nil {
		t.Fatal(err)
	}
	// And on an SMB share.
	sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-1001)(A;;0x1301bf;;;S-1-5-21-1-2-3-2001)")
	if err != nil {
		t.Fatal(err)
	}
	fromSMB := aclmap.Source{System: aclmap.SMB}
	if fromSMB.ACL, err = ntsd.Append(nil, &sd); err != nil {
		t.Fatal(err)
	}

	for key, c := range map[string]struct {
		src  aclmap.Source
		want string
	}{
		"from-nfs": {fromNFS, p.acl("0660\nuser::rw-\nuser:%d:r--\ngroup::---\ngroup:%d:rw-\nmask::rw-\nother::---")},
		// Full control and "modify" include the right to run the file.
		"from-smb": {fromSMB, p.acl("0770\nuser::rwx\nuser:%d:r--\ngroup::---\ngroup:%d:rwx\nmask::rwx\nother::---")},
	} {
		src, want := c.src, c.want
		md := map[string]string{}
		side, err := objmeta.Encode(md, &src, nil)
		if err != nil || side != nil {
			t.Fatalf("%s: %v, sidecar %v", key, err, side)
		}
		if err := bucket.Put(ctx, key, strings.NewReader(key), md); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(p.dir, key)
		res, err := examples.Download(ctx, bucket, down, key, path)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		if res.System != aclmap.POSIX {
			t.Errorf("%s: the result is for %v", key, res.System)
		}
		if got := p.read(t, path); got != want {
			t.Errorf("%s: restored with\n%s\nwant\n%s\nreport: %v", key, got, want, res.Report)
		}
		if key == "from-smb" && (!res.HasOwner || res.UID != p.uid || res.GID != p.gid) {
			t.Errorf("%s: owner %d, group %d", key, res.UID, res.GID)
		}
	}

	// An ACL that a POSIX ACL cannot carry without giving somebody more:
	// it denies bob the reading of attributes, which a POSIX file system
	// lets everybody do. The restore says so and leaves the file private.
	deny, err := nfs4acl.Parse("D::bob@example.com:t, A::OWNER@:rwatTcCy, A::EVERYONE@:rtcy")
	if err != nil {
		t.Fatal(err)
	}
	refused := aclmap.Source{System: aclmap.NFSv4, UID: p.uid, GID: p.gid, Mode: 0o644}
	if refused.ACL, err = nfs4acl.Append(nil, &deny); err != nil {
		t.Fatal(err)
	}
	md := map[string]string{}
	if _, err := objmeta.Encode(md, &refused, nil); err != nil {
		t.Fatal(err)
	}
	if err := bucket.Put(ctx, "refused", strings.NewReader("kept"), md); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(p.dir, "refused")
	if _, err := examples.Download(ctx, bucket, down, "refused", private); !errors.Is(err, aclmap.ErrNotRepresentable) {
		t.Errorf("an ACL that cannot be carried over: %v", err)
	}
	if got := p.read(t, private); !strings.HasPrefix(got, "0600\n") {
		t.Errorf("it was left with %s", got)
	}
	if data, err := os.ReadFile(private); err != nil || string(data) != "kept" {
		t.Errorf("its data: %q, %v", data, err)
	}

	// An ACL too large for the metadata of an object travels in an object
	// of its own.
	big := nfs4acl.ACL{ACEs: []nfs4acl.ACE{{Type: nfs4acl.Allow, Who: nfs4acl.Owner, Mask: nfs4acl.ReadData | nfs4acl.WriteData | nfs4acl.AppendData}}}
	for i := range 400 {
		big.ACEs = append(big.ACEs, nfs4acl.ACE{Type: nfs4acl.Allow, Who: fmt.Sprintf("user%03d@example.com", i), Mask: nfs4acl.ReadData})
	}
	big.ACEs = append(big.ACEs, nfs4acl.ACE{Type: nfs4acl.Allow, Who: "bob@example.com", Mask: nfs4acl.ReadData})
	large := aclmap.Source{System: aclmap.NFSv4, UID: p.uid, GID: p.gid, Mode: 0o640}
	if large.ACL, err = nfs4acl.Append(nil, &big); err != nil {
		t.Fatal(err)
	}
	md = map[string]string{}
	side, err := objmeta.Encode(md, &large, nil)
	if err != nil || side == nil {
		t.Fatalf("%v, sidecar %v", err, side)
	}
	if err := bucket.Put(ctx, side.Key, bytes.NewReader(side.Body), nil); err != nil {
		t.Fatal(err)
	}
	if err := bucket.Put(ctx, "large", strings.NewReader("x"), md); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(p.dir, "large")
	res, err := examples.Download(ctx, bucket, down, "large", path)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.read(t, path); !strings.Contains(got, fmt.Sprintf("user:%d:r--", p.uid+1)) || res.Level != aclmap.Conservative {
		t.Errorf("restored with\n%s\nlevel %v", got, res.Level)
	}
}

// TestChownOfAnUnnamedOwner: the owner and the group that a result does not
// name are the id that chown leaves alone. Passed on as they are, they change
// nothing; 0 in their place would hand the file to root.
func TestChownOfAnUnnamedOwner(t *testing.T) {
	res := aclmap.Result{UID: 0xffffffff, GID: 0xffffffff} // as Translate returns them
	f, err := os.Create(filepath.Join(t.TempDir(), "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Chown(int(res.UID), int(res.GID)); err != nil {
		t.Fatalf("chown to the id that means no change: %v", err)
	}
	after, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	b, a := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	if a.Uid != b.Uid || a.Gid != b.Gid {
		t.Errorf("owner %d:%d became %d:%d", b.Uid, b.Gid, a.Uid, a.Gid)
	}
}
