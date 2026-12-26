// Package examples is working code to read and copy: package aclmap in the
// places where a program that moves data meets permissions. The tests next
// to it run it on real files.
//
//   - Mounted file systems: [CopyTree] copies data and permissions,
//     [CopyPermissions] the permissions of a tree that is copied already.
//     Both take one plan of package linuxfs and make one call per file.
//   - Through a bucket: [Upload] records the ACL of a file in the metadata
//     of its object, and [Download] restores it onto any file system.
//   - ACLs the program reads itself: [FromSMB] and [FromNFSv4].
//   - Who is who: [HostIdentities] asks the identity service of the host.
//
// The functions that touch files are for Linux and were run on local file
// systems only. They go by path and trust both trees not to change under
// them.
package examples

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/sidmapresolver"
	"github.com/bete7512/sidmap"
)

// FromSMB translates a security descriptor the program read itself: the
// answer to QUERY_INFO over SMB, or what GetFileSecurity returns on Windows,
// in self-relative form. A descriptor names its owner and group, so the
// source needs nothing else. tr has aclmap.SMB or aclmap.AnySystem as From.
func FromSMB(ctx context.Context, tr *aclmap.Translator, descriptor []byte, isDir bool) (aclmap.Result, error) {
	return tr.Translate(ctx, aclmap.Source{System: aclmap.SMB, ACL: descriptor, IsDir: isDir})
}

// FromNFSv4 translates an NFSv4 ACL the program read with an NFS client: the
// value of the acl attribute. An NFSv4 ACL says OWNER@ and GROUP@ without
// names, so the owner, the group and the mode from the same GETATTR go
// along. mode is the mode attribute of the server, not an os.FileMode.
//
// sys says what the server keeps, which only the caller knows: aclmap.NFSv4,
// aclmap.NFSv41 for the dacl attribute, or aclmap.LinuxNFSServer.
func FromNFSv4(ctx context.Context, tr *aclmap.Translator, sys aclmap.System, acl []byte, uid, gid, mode uint32, isDir bool) (aclmap.Result, error) {
	return tr.Translate(ctx, aclmap.Source{System: sys, ACL: acl, UID: uid, GID: gid, Mode: mode, IsDir: isDir})
}

// HostIdentities returns the resolver for a host that is joined to a
// directory: who is who comes from its identity service, SSSD or winbind,
// through package sidmap. host is what sidmap.Detect returned; the caller
// closes it. A nil host fails every question with aclmap.ErrUnavailable.
//
// local, which may be nil, answers what the directory does not know: root,
// local groups, and the SIDs they are to have at a Windows destination.
// opts go to the adapter, sidmapresolver.WithPrivateGroups for one.
func HostIdentities(host sidmap.Resolver, local *idmap.Table, opts ...sidmapresolver.Option) aclmap.Resolver {
	// The same people turn up in most ACLs of a tree, so answers are kept:
	// ten minutes for an identity, one for "nobody by that id". The cache
	// of sidmap would fail on a nil resolver; the adapter takes one.
	cached := host
	if host != nil {
		cached = sidmap.WithCache(host, 10*time.Minute, time.Minute)
	}
	ids := sidmapresolver.New(cached, opts...)
	if local == nil {
		return ids
	}
	return idmap.Chain{ids, local}
}

// Bucket is the little of an object store the examples need. With the SDK of
// a real store, Put is PutObject with its Metadata field set, and Get is
// GetObject, whose answer has the same field.
type Bucket interface {
	Put(ctx context.Context, key string, body io.Reader, metadata map[string]string) error
	Get(ctx context.Context, key string) (body io.ReadCloser, metadata map[string]string, err error)
}

// ErrNoObject is returned by Get for a key the bucket does not hold.
var ErrNoObject = errors.New("examples: no such object")

// DirBucket is a Bucket kept in a directory, so that the examples run
// without a store: one file for the body of an object, one for its metadata.
type DirBucket struct {
	Dir string
}

func (b DirBucket) path(key, ext string) string {
	return filepath.Join(b.Dir, url.PathEscape(key)+ext)
}

// Put stores an object, replacing one of the same key.
func (b DirBucket) Put(_ context.Context, key string, body io.Reader, metadata map[string]string) error {
	f, err := os.OpenFile(b.path(key, ".body"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, body); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	md, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return os.WriteFile(b.path(key, ".meta"), md, 0o600)
}

// Get returns an object and its metadata.
func (b DirBucket) Get(_ context.Context, key string) (io.ReadCloser, map[string]string, error) {
	raw, err := os.ReadFile(b.path(key, ".meta"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, ErrNoObject
	}
	if err != nil {
		return nil, nil, err
	}
	var md map[string]string
	if err := json.Unmarshal(raw, &md); err != nil {
		return nil, nil, err
	}
	f, err := os.Open(b.path(key, ".body"))
	if err != nil {
		return nil, nil, err
	}
	return f, md, nil
}
