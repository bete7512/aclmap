# aclmap

Carry ACLs between file systems that use different permission models, in pure Go.

**Status: design stage.** There is no code in this repository yet. This README describes what is being built and why. The API shown below is a sketch and will change.

A copy between two file systems of the same kind can keep its ACLs: `rsync -A` does it for POSIX ACLs, and `robocopy /copy:DATSOU` does it for Windows security descriptors. A copy between two different kinds does not. Move a tree from an NFSv4 filer to a local Linux file system, from Linux to an SMB share, from a Windows share to an NFSv4 filer, or into an object store and back, and the tools in use today drop the ACL, replace it with a default, or keep it as an opaque blob that only the original system understands.

`aclmap` is a library for programs that move data. It is not a mover itself: your program keeps its own tree walk, file handles, object-store client and concurrency. `aclmap` does three jobs for it:

- **Reads and writes** the ACL of each endpoint at the lowest cost the protocol allows.
- **Translates** between permission models under a stated guarantee.
- **Reports** every loss, before the copy and after it.

## Permission models

| Model | Found on |
| --- | --- |
| POSIX.1e draft ACLs | Linux local file systems, NFSv3 |
| NFSv4 ACLs | NFSv4 servers that store them natively, ZFS on FreeBSD |
| Windows security descriptors | Windows, SMB shares |
| Object metadata | S3 and similar stores. They have no file ACLs: an ACL can be recorded there and restored later, not enforced |

## Why this is needed

As of December 2026, none of the copy, sync, migration and backup tools examined for this project translates an ACL from one model to another. Several say so themselves:

- gnulib, the code behind GNU `cp`: "Of course, that won't address ACLs conversion (i.e. posix <-> nfs4) but we can't do it anyway, so for now, we don't care" ([qcopy-acl.c](https://github.com/coreutils/gnulib/blob/master/lib/qcopy-acl.c)).
- rsync: "The source and destination systems must have compatible ACL entries for this option to work properly." ([rsync(1)](https://github.com/RsyncProject/rsync/blob/master/rsync.1.md))
- libarchive: "An archive entry cannot contain both POSIX.1e and NFSv4 ACL entries." ([archive_entry_acl(3)](https://github.com/libarchive/libarchive/blob/master/libarchive/archive_entry_acl.3))
- AWS DataSync, copying from SMB to NFS or object storage: "Windows-based metadata (such as ACLs) is not preserved." ([metadata handling](https://docs.aws.amazon.com/datasync/latest/userguide/metadata-copied.html))
- Microsoft's comparison of migration tools has a "Protocol ACL remapping" row. It reads "No" for all six tools listed ([comparison](https://learn.microsoft.com/en-us/azure/storage/solution-integration/validated-partners/data-management/migration-tools-comparison)).
- rclone: the request to copy file ACLs between servers has been open since December 2020 ([issue #4859](https://github.com/rclone/rclone/issues/4859)).

The translation rules do exist, but only buried inside other systems. The Linux NFS server, Samba, illumos, Cygwin and the multiprotocol NAS products each implement some of them, and they do not agree with each other. None of that code can be embedded in a mover. In Go, no maintained pure-Go library was found for POSIX ACL or NFSv4 ACL values, and none that translates between the models.

## What "preserved" means

Once the two ends use different models, "preserve the ACL" has no single meaning. `aclmap` names three levels, reports which one each translation reached, and lets the caller demand a minimum.

| Level | Meaning |
| --- | --- |
| Lossless | The source ACL can be given back unchanged when the data returns to its own model. |
| Equivalent | For every user and every right both models can express, the destination decides exactly as the source did. |
| Conservative | Nobody gets more access than at the source. Where the destination cannot express something, the result is stricter, and each narrowing is listed. |

The default guarantee is the conservative one: **a translated ACL never grants access that the source did not grant.** A deny entry is never dropped silently, and an identity that cannot be mapped never silently becomes `nobody`.

A separate opt-in mode reproduces what the destination's own server would compute (the Linux NFS server, Samba), including the cases where those servers widen access. Its report marks every such case.

## What each pair of models can reach

Rows are the source, columns the destination. Each cell is the best the two models allow, before identity mapping and before the limits of a particular server.

| From \ To | POSIX ACL | NFSv4 ACL | Windows descriptor | Object store |
| --- | --- | --- | --- | --- |
| **POSIX ACL** | Lossless | Equivalent, with one exception | Equivalent, with the same exception | Lossless as a record |
| **NFSv4 ACL** | Conservative | Lossless | Equivalent | Lossless as a record |
| **Windows descriptor** | Conservative | Equivalent | Lossless | Lossless as a record |
| **Object store** | What was recorded | What was recorded | What was recorded | Carried as it is |

- **The exception.** A user who is in several of the ACL's groups and asks for several rights at once. POSIX judges the request by one group; NFSv4 and Windows add the groups together.
- **Into POSIX.** Rights beyond read, write and execute, the order of deny entries, and inheritance that applies to files only or to directories only do not fit in a POSIX ACL. The original can be kept beside the translated ACL as a side copy, which makes the return trip lossless.
- **Between NFSv4 and Windows.** The two models share their permission bits, entry types and inheritance flags, so translation is mostly re-encoding. The losses are in principals: `OWNER@` and `GROUP@` have no exact Windows equivalent.
- **Object stores.** "As a record" means the ACL is stored in object metadata and restored when the data returns to a file system. Nothing enforces it while it sits in the bucket.
- **Servers decide what they keep.** The Linux kernel NFS server stores POSIX ACLs underneath, so writing an NFSv4 ACL to it is really the NFSv4-to-POSIX case. Samba keeps a descriptor verbatim only when a module such as `vfs_acl_xattr` is loaded; on a plain share it reduces the descriptor to a POSIX ACL. `aclmap` therefore translates for a destination profile, not for a model in the abstract.

## Identities

An ACL that is translated correctly but names the wrong principals is wrong. Mapping between SIDs, uids and gids, and NFSv4 names is a separate, pluggable step: static tables, algorithmic rules such as Samba's `idmap_rid`, or a live resolver. [sidmap](https://github.com/bete7512/sidmap) is one such resolver, used through an adapter module so that importing `aclmap` does not pull it in.

When an identity cannot be mapped, the raw value is kept wherever the destination can store it. Otherwise the default is strict: an unmapped owner fails the object unless a fallback was configured, an unmapped allow entry is dropped and recorded, and an unmapped deny entry fails the object.

## Cost

By design, translation is cached per distinct ACL, keyed by the raw source bytes. Per file the library does one read, one lookup and one write; decoding, identity mapping and translation run once per distinct ACL.

What the protocols themselves cost, per file:

| Endpoint | Read | Write |
| --- | --- | --- |
| Local Linux file system | 1 system call, 2 for a directory | 1 system call, 2 for a directory |
| NFSv4 kernel mount | 1 round trip | 1 round trip |
| cifs kernel mount | 1 round trip on a file already open for reading | 3 round trips |
| Direct SMB | 1 round trip per file, or per batch of files | 1 round trip |
| Object store | none: the record arrives with the object | none: the record rides on the upload |

A record too large for inline object metadata is stored once per distinct ACL, which costs one extra request per distinct ACL, not per file.

These counts are derived from the protocol specifications and the Linux kernel source. Nothing has been measured yet. No published benchmark that isolates the cost of ACL preservation was found, so the project will publish its own.

## Planned API

A sketch. None of this exists yet.

```go
src, _ := linuxfs.Probe(srcRootFD) // once per mount
dst, _ := linuxfs.Probe(dstRootFD)
tr, _ := aclmap.New(dst.Profile(), aclmap.WithResolver(resolver))

// Per file, on the mover's own worker, with the mover's own descriptors.
s, err := src.Get(inFD, buf, isDir)
s.Mode, s.UID, s.GID = st.Mode, st.Uid, st.Gid

r, err := tr.Translate(ctx, s) // cached per distinct ACL

// The mover copies the data, sets owner and mode (r.Mode), then:
if !r.Trivial {
	err = dst.Set(outFD, r)
}
// r.Level says which level was reached. r.Report lists every loss.
```

| Package | Job |
| --- | --- |
| `aclmap` | canonical form, translator, policy, loss report, cache |
| `posixacl`, `nfs4acl`, `ntsd` | codecs for the three formats, each usable by itself |
| `idmap` | mapping principals between SIDs, uids and gids, and NFSv4 names |
| `linuxfs`, `winfs`, `smbacl` | endpoints: Linux mounts, Windows handles, direct SMB |
| `objmeta` | recording an ACL in object metadata and reading it back |

## Design rules

The rules the implementation will follow.

- **A library, not a mover.** No tree walk, no goroutines of its own, no object-store calls.
- **Pure Go.** It builds with `CGO_ENABLED=0`. The packages that do no I/O import only the standard library.
- **Never wider by default.** Anything that would widen access is a named opt-in.
- **By file descriptor, never by path.** Applying metadata by path is a symlink race; rsync's CVE-2026-53799 was one ([NEWS](https://github.com/RsyncProject/rsync/blob/master/NEWS.md)).
- **Translate once per distinct ACL.** Systems that store ACLs at scale de-duplicate them, on the expectation that most files share a few. `aclmap` caches translation the same way and counts the distinct ACLs of a tree during the scan.
- **Say what was lost.** One report per distinct ACL, and a dry run that lists what a migration would lose before any data moves.
- **Checked, not assumed.** Three small reference evaluators (POSIX, NFSv4, Windows) will test on generated ACLs that a translation is never wider than its source. Every decoder will be fuzzed.

## Not in scope

- Enforcing file ACLs on an object store.
- A mover, a scheduler or a tree walker.
- macOS and FreeBSD native endpoints, and a user-space NFSv4 client. Not in the first releases.

## Roadmap

- [ ] **M0** Codecs for the three formats, the reference evaluators, fuzzing, first captures from live servers
- [ ] **M1** Translation engine, destination profiles, loss reports, property tests
- [ ] **M2** Identity mapping, with the `sidmap` adapter
- [ ] **M3** Linux endpoints (local file systems, NFS and cifs mounts), the translation cache, benchmarks
- [ ] **M4** Direct SMB and native Windows endpoints
- [ ] **M5** Object-metadata carrier
- [ ] **M6** Dry-run and audit modes, a small diagnostic command, documentation

Planned requirements: Go 1.26 or later. Linux first, then Windows.

## Status

Design stage, no code yet. The design rests on protocol specifications, the source of the reference implementations (the Linux NFS server and SMB client, Samba, illumos, Cygwin) and vendor documentation. Nothing has been run against a live Windows, Samba, NFS or NAS server yet; the first milestone starts there.

Raw ACL values from real systems are welcome: `getfattr -e hex` output or SDDL strings, together with the access you expected them to give.
