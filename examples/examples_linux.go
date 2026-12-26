//go:build linux

package examples

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/linuxfs"
	"github.com/bete7512/aclmap/objmeta"
)

var (
	// ErrNotRegular is returned for a source that is not a regular file.
	ErrNotRegular = errors.New("examples: not a regular file")
	// ErrNoPermissions is returned by Download for an object that records
	// no permissions. Its data was written, to a file private to its owner.
	ErrNoPermissions = errors.New("examples: the object records no permissions")
	// ErrNotAFile is returned by Download for an object that stands for a
	// directory. Nothing was written.
	ErrNotAFile = errors.New("examples: the object stands for a directory")
)

// Refusal is a file or directory that was left without its permissions, and
// why.
type Refusal struct {
	Path string
	Err  error
}

// CopyFile copies the data of the file src to dst, which must not exist, and
// then its permissions. The copy is made for its owner alone and gets its
// permissions last, so it stays private when they cannot be carried over.
func CopyFile(ctx context.Context, plan *linuxfs.Plan, src, dst string) (aclmap.Result, error) {
	st, err := os.Lstat(src)
	if err != nil {
		return aclmap.Result{}, err
	}
	if !st.Mode().IsRegular() {
		return aclmap.Result{}, fmt.Errorf("%s: %w", src, ErrNotRegular)
	}
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return aclmap.Result{}, err
	}
	defer in.Close()
	if err := create(dst, in); err != nil {
		return aclmap.Result{}, err
	}
	return plan.Copy(ctx, src, dst)
}

// create makes the file at path, for its owner alone, and fills it.
func create(path string, data io.Reader) error {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, data); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// CopyTree copies the directory srcRoot and everything below it to dstRoot,
// which must not exist: the data, then the permissions. plan says what the
// two ends keep. Symbolic links and special files are passed over.
//
// What could not be copied, or was copied without its permissions, is listed
// with the reason, and the walk goes on: such a copy stays private to its
// owner. The tally counts how the rest came out.
func CopyTree(ctx context.Context, plan *linuxfs.Plan, srcRoot, dstRoot string) (*aclmap.Tally, []Refusal, error) {
	src, err := filepath.Abs(srcRoot)
	if err != nil {
		return nil, nil, err
	}
	dst, err := filepath.Abs(dstRoot)
	if err != nil {
		return nil, nil, err
	}
	// A copy inside its own source would be copied again, without end.
	if dst == src || strings.HasPrefix(dst, src+string(filepath.Separator)) {
		return nil, nil, fmt.Errorf("examples: the copy %s would be inside its source %s", dstRoot, srcRoot)
	}
	return walk(ctx, plan, srcRoot, dstRoot, true)
}

// CopyPermissions gives every file and directory under dstRoot the
// permissions of the one with the same name under srcRoot: ACL, mode, owner
// and group. It is for a tree whose data another tool has copied already.
// The lists are those of [CopyTree].
func CopyPermissions(ctx context.Context, plan *linuxfs.Plan, srcRoot, dstRoot string) (*aclmap.Tally, []Refusal, error) {
	return walk(ctx, plan, srcRoot, dstRoot, false)
}

func walk(ctx context.Context, plan *linuxfs.Plan, srcRoot, dstRoot string, data bool) (*aclmap.Tally, []Refusal, error) {
	// A root that is a link would be passed over like any other link.
	if st, err := os.Lstat(srcRoot); err != nil {
		return nil, nil, err
	} else if !st.IsDir() {
		return nil, nil, fmt.Errorf("examples: %s is not a directory", srcRoot)
	}
	tally := new(aclmap.Tally)
	var refused []Refusal
	done := func(path string, res aclmap.Result, err error) {
		tally.Add(res, err)
		if err != nil {
			refused = append(refused, Refusal{Path: path, Err: err})
		}
	}
	target := func(src string) string {
		rel, err := filepath.Rel(srcRoot, src)
		if err != nil { // src is below srcRoot, so this does not happen
			return ""
		}
		return filepath.Join(dstRoot, rel)
	}

	var dirs []string // in the order of the walk: the deepest last
	err := filepath.WalkDir(srcRoot, func(src string, d fs.DirEntry, err error) error {
		if err != nil {
			refused = append(refused, Refusal{Path: src, Err: err})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if data {
				// For its owner alone until its permissions are there.
				if err := os.Mkdir(target(src), 0o700); err != nil {
					if src == srcRoot {
						return err
					}
					refused = append(refused, Refusal{Path: src, Err: err})
					return fs.SkipDir
				}
			}
			dirs = append(dirs, src)
		case d.Type().IsRegular() && data:
			res, err := CopyFile(ctx, plan, src, target(src))
			done(src, res, err)
		case d.Type().IsRegular():
			res, err := plan.Copy(ctx, src, target(src))
			done(src, res, err)
		}
		return nil
	})
	// A directory gets its permissions after everything below it, so that
	// one which ends up read-only does not stand in the way of its contents.
	for i := len(dirs) - 1; i >= 0 && err == nil; i-- {
		if err = ctx.Err(); err == nil {
			res, cerr := plan.Copy(ctx, dirs[i], target(dirs[i]))
			done(dirs[i], res, cerr)
		}
	}
	return tally, refused, err
}

// Upload puts the file at path into a bucket and records its permissions in
// the metadata of the object. Nothing is translated: the ACL is recorded as
// it is, with the name of the system it is from. up is a plan whose To is
// aclmap.AnySystem.
func Upload(ctx context.Context, b Bucket, up *linuxfs.Plan, path, key string) error {
	src, err := up.Read(path)
	if err != nil {
		return err
	}
	if src.IsDir {
		return fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	md := map[string]string{}
	side, err := objmeta.Encode(md, &src, nil)
	if err != nil {
		return err
	}
	if side != nil {
		// Too large for the metadata of one object. It goes into an object
		// of its own, which every object with the same ACL shares.
		if err := b.Put(ctx, side.Key, bytes.NewReader(side.Body), nil); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return b.Put(ctx, key, f, md)
}

// Download restores an object to the file at path, which must not exist, and
// gives it the permissions the object records, translated for the file
// system it lands on. down is a plan whose From is aclmap.AnySystem, because
// each record says where its ACL is from.
//
// The file is made for its owner alone and gets its permissions last. If
// they cannot be restored it stays that way, and the error says why:
// ErrNoPermissions, objmeta.ErrStale for a record whose owner, group or mode
// was changed after the upload, linuxfs.ErrOwner, or an error of the
// translation.
//
// Whoever can write an object can write its record, the owner in it
// included. A restore from a bucket that is not trusted that far does not
// run with the right to give files away.
func Download(ctx context.Context, b Bucket, down *linuxfs.Plan, key, path string) (aclmap.Result, error) {
	body, md, err := b.Get(ctx, key)
	if err != nil {
		return aclmap.Result{}, err
	}
	defer body.Close()
	rec, err := objmeta.Decode(md, nil)
	if err != nil {
		return aclmap.Result{}, err
	}
	if rec.IsDir {
		return aclmap.Result{}, ErrNotAFile
	}
	if err := create(path, body); err != nil {
		return aclmap.Result{}, err
	}
	var acl []byte
	if rec.SidecarKey != "" {
		// The ACL is an object of its own; Source checks it against its digest.
		side, _, err := b.Get(ctx, rec.SidecarKey)
		if err != nil {
			return aclmap.Result{}, err
		}
		acl, err = io.ReadAll(io.LimitReader(side, 1<<20))
		side.Close()
		if err != nil {
			return aclmap.Result{}, err
		}
	}
	src, err := rec.Source(acl)
	if errors.Is(err, objmeta.ErrNoRecord) {
		return aclmap.Result{}, ErrNoPermissions
	}
	if err != nil {
		return aclmap.Result{}, err
	}
	return down.Apply(ctx, path, src)
}
