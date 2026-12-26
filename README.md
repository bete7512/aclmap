# aclmap

Carry file permissions between file systems that keep them in different ways. A pure Go library.

You copy a tree from a filer to a cluster file system, from a Windows share to NFS, or into a bucket and back. The data arrives. The permissions often do not: every system keeps its ACLs in a format of its own, and the usual copy tools do not translate between them.

`aclmap` is a library for programs that move data. It translates the permissions and leaves the copying to you:

- **Every direction** between POSIX ACLs, NFSv4 ACLs and Windows (SMB) security descriptors, and through the metadata of an object store.
- **Never wider.** Nobody gets more access than the source gave them. Where the destination cannot say what the source said, the result is stricter, or the call fails.
- **Every loss reported**, entry by entry, so that a migration can say exactly what changed.

```mermaid
flowchart LR
    src["Source file<br/>its ACL, as that system keeps it"] --> acl(["aclmap"])
    acl --> dst["Destination file<br/>an ACL this system understands"]
    acl --> rep["Report<br/>what could not be carried"]
```

> **Status: early.** The code is written and tested, so far on a local Linux file system only: not yet against a live NFSv4 or SMB server, a Windows host or a real bucket. There is no release, and the API can still change.

## Quick start

```sh
go get github.com/bete7512/aclmap
```

Say once what each end keeps. After that every file takes one call, by path:

```go
plan, err := linuxfs.NewPlan(aclmap.Config{
	From:     aclmap.NFSv4, // the source: an NFSv4 mount of a filer
	To:       aclmap.POSIX, // the destination: a local file system
	Resolver: ids,          // who is who on both sides, see "Identities"
})
if err != nil {
	return err
}

// Your program has copied the data. This carries the permissions.
res, err := plan.Copy(ctx, "/mnt/filer/report.txt", "/srv/data/report.txt")
if err != nil {
	return err // nothing wider was written: the copy keeps what it had
}
fmt.Println(res.Level)  // how much of the source the copy keeps
fmt.Println(res.Report) // who lost what
```

`Copy` carries the ACL, the mode, the owner and the group. It moves no data, and it opens neither file for reading or writing. Create the copy for its owner alone (mode 0600) and call `Copy` when its data is there: if the permissions cannot be carried, the copy stays that private.

### What comes back

Take a file with this ACL on the filer. Its copy gets the one on the right:

```text
On the filer (NFSv4)              On the copy (POSIX)

A::OWNER@:rwatTcCy                user::rw-
D:g:qa@example.com:wa             group::r--
A:g:eng@example.com:rwatcy        group:2001:r--     (eng)
A::EVERYONE@:rtcy                 group:2002:r--     (qa)
                                  mask::r--
                                  other::r--

res.Level    conservative
res.Report   stricter bits-narrowed entry=3 who=group:eng@example.com rights=wa
```

The filer says: `qa` may not write, `eng` may. Someone in both groups may not, because the deny comes first. A POSIX ACL has no deny entries and cannot say that. If `eng` kept its write bit, a member of both groups could write, which the filer forbade. So `eng` loses write on the copy, and the report names the entry, the group and the rights.

What happens next is yours to decide: accept the result, or set `Policy.Require` so that such a file fails and is listed instead. The report is data as well as text: `Report.Losses` has one item per loss.

## Why it is needed

One rule, "alice may write, bob and two groups may read", kept by three systems:

```text
POSIX ACL (getfacl)        NFSv4 ACL (nfs4_getfacl)           Windows DACL (icacls)

user::rw-                  A::OWNER@:rwatTcCy                 EXAMPLE\alice:(R,W)
user:bob:r--               A::bob@example.com:rtcy            EXAMPLE\bob:(R)
group::r--                 A::GROUP@:rtcy                     EXAMPLE\staff:(R)
group:audit:r--            A:g:audit@example.com:rtcy         EXAMPLE\audit:(R)
mask::r--                  A::EVERYONE@:tcy
other::---
```

The spelling is the small difference. The models also decide a request differently:

| | POSIX ACL | NFSv4 ACL and Windows descriptor |
| --- | --- | --- |
| Rights | 3: read, write, execute | 14 in common: append, delete, change permissions and more |
| Entries | allow only | allow and deny, in an order that matters |
| A request is decided by | one entry: owner, named user, one of the groups, or other | every matching entry, in order, adding up |
| Inheritance | one default ACL per directory | flags on each entry |
| People are | uids and gids | NFSv4: `name@domain`. Windows: SIDs |

A copy between two systems of the same kind keeps its ACLs: `rsync -A` does it for POSIX, `robocopy` for Windows. Between two kinds, the tools examined for this project (as of December 2026) drop the ACL, replace it with a default, or keep it as a blob only the first system can read. In their own words:

| Tool | What its documentation says |
| --- | --- |
| rsync | "The source and destination systems must have compatible ACL entries for this option to work properly." ([rsync(1)](https://github.com/RsyncProject/rsync/blob/master/rsync.1.md)) |
| GNU cp (gnulib) | "that won't address ACLs conversion (i.e. posix <-> nfs4) but we can't do it anyway" ([qcopy-acl.c](https://github.com/coreutils/gnulib/blob/master/lib/qcopy-acl.c)) |
| AWS DataSync, SMB to NFS or S3 | "Windows-based metadata (such as ACLs) is not preserved." ([metadata handling](https://docs.aws.amazon.com/datasync/latest/userguide/metadata-copied.html)) |

There are [more of these](docs/guide.md#why-this-does-not-exist-yet) in the guide.

## Which system to name

`From` and `To` take the same values. Nothing is guessed: the first time a plan meets a file system, it checks that the file system has the kind of ACL you named, and fails with a plain error if not.

| Your storage | Name |
| --- | --- |
| A local Linux file system (ext4, XFS, Btrfs), or an NFSv3 mount | `aclmap.POSIX` |
| An NFSv4 mount of a server that keeps NFSv4 ACLs (NetApp ONTAP, Dell OneFS, ZFS) | `aclmap.NFSv4` |
| The same, through the `dacl` attribute of NFSv4.1 | `aclmap.NFSv41` |
| An NFSv4 mount of a Linux NFS server, which keeps POSIX ACLs underneath | `aclmap.LinuxNFSServer` |
| An SMB mount, or NTFS and ReFS on Windows | `aclmap.SMB` |
| A bucket | `aclmap.AnySystem` |

One thing cannot be checked for you: the two kinds of NFSv4 server look the same from a client and need different translations. Name the wrong one and the result can be wider than the source ([why](docs/guide.md#why-probe-stops-at-nfsv4)).

## More ways in

**A whole tree.** The [examples](examples) package has working code to copy from, run by its tests on real files:

```go
// The data is copied already; this gives every file and directory its permissions.
tally, refused, err := examples.CopyPermissions(ctx, plan, "/mnt/filer/project", "/srv/data/project")
fmt.Println(tally.Counts()) // how many came out at each level, how many failed and why
```

`examples.CopyTree` copies the data as well.

**Read in one place, apply in another.** `Copy` is two steps, for a program that does something in between or runs on two machines:

```go
src, err := plan.Read("/mnt/filer/a.txt")           // the ACL as it is kept, with mode, owner and group
res, err := plan.Apply(ctx, "/srv/data/a.txt", src) // translate, then write
```

**Through a bucket.** An object store has no ACLs of this kind, but it has metadata. On upload the ACL is recorded as it is, with the name of the system it came from. On download that record is translated for whatever file system the object lands on:

```go
opts := &objmeta.Options{Dialect: objmeta.S3} // or objmeta.GCS, objmeta.AzureBlob

// Upload: a plan to a bucket only reads.
up, err := linuxfs.NewPlan(aclmap.Config{From: aclmap.NFSv4, To: aclmap.AnySystem})
src, err := up.Read("/mnt/filer/a.txt")
md := map[string]string{} // send it along with PutObject
_, err = objmeta.Encode(md, &src, opts)

// Download: a plan from a bucket only applies.
down, err := linuxfs.NewPlan(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: ids})
rec, err := objmeta.Decode(md, opts) // md as GetObject returned it
src, err = rec.Source(nil)
res, err := down.Apply(ctx, "/srv/data/a.txt", src)
```

`objmeta` only builds and parses the map; your own S3, GCS or Azure client sends it. The guide covers [large ACLs, changed objects and how far to trust a bucket](docs/guide.md#through-a-bucket).

**ACLs your program reads itself.** On Windows, or with an SMB or NFS client library, there is no mount to read from. The translator takes bytes and returns bytes, and does no I/O:

```go
tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.NFSv4, Resolver: ids})
res, err := tr.Translate(ctx, aclmap.Source{ACL: descriptor}) // res.ACL goes out with SETATTR
```

A program that already has its files open can also take the steps on file descriptors: [step by step](docs/guide.md#step-by-step-on-open-files).

## Identities

An ACL names people, and every system names them its own way: uids and gids, NFSv4 names such as `alice@example.com`, Windows SIDs. `aclmap` never guesses who is who. It asks a `Resolver` that you give it, once per distinct ACL.

| You have | Use |
| --- | --- |
| A host joined to a directory, with SSSD or winbind | `sidmapresolver.New`, which asks that service through [sidmap](https://github.com/bete7512/sidmap) |
| A fixed list, or a test | `idmap.ParseTable`: one line per user or group |
| A lookup of your own (LDAP, a database) | `idmap.Func` |
| Several of these | `idmap.Chain` |

```go
host, err := sidmap.Detect() // the identity service of this host
if err != nil {
	return err
}
defer host.Close()
ids := sidmapresolver.New(host)
```

Someone nobody can map is handled the safe way: an entry that allows them something is left out and reported, and an entry that denies them something fails the file, because leaving that out would give access. [More on identities](docs/guide.md#identities).

## How much is kept

Every result has a level, and you can require one:

| Level | Meaning |
| --- | --- |
| `lossless` | The result is the source again: nothing had to be translated. |
| `equivalent` | Everyone gets the same answer for every right both systems can express. |
| `conservative` | Nobody gained anything, and somebody lost something. The report says who and what. |
| `widened` | Somebody gained something. This happens only if you opt in, one named case at a time. |

What each pair reaches. Rows are the source, columns the destination:

| From \ To | POSIX ACL | NFSv4 ACL | Windows descriptor |
| --- | --- | --- | --- |
| **POSIX ACL** | lossless | equivalent ¹ | equivalent ¹ |
| **NFSv4 ACL** | conservative ² | lossless | equivalent |
| **Windows descriptor** | conservative ² | equivalent | lossless |

1. Conservative when group entries do not nest, say one gives read and execute and another read and write: POSIX judges a member of both by one entry, the other two add the entries up.
2. Equivalent when the source says only what a POSIX ACL can say. Deny entries, rights beyond read, write and execute, and fine-grained inheritance are where it gets stricter.

The guide has [the details and the choices](docs/guide.md#what-preserved-means), and [translation.md](docs/translation.md) has every rule.

## What it costs

- **Per file:** eight system calls and two small allocations. The file itself is never opened.
- **Translation:** about a quarter of a microsecond for an ACL the plan has seen before, with no lock and no allocation, so workers do not wait for each other. A new ACL takes 1 to 33 microseconds, once.
- **Measured:** 100,000 files with ACLs on ext4, on an 8-core laptop, took 23 µs per file with one worker and 3 µs per file with sixteen. The same system calls made by hand, with no translation and no checks, took 19 µs per file.

Not measured yet: a network or parallel file system.

## How it is checked

- **By decision, not by text.** For generated ACLs in every direction, the tests ask what the source lets each requester do and what the result lets them do, using reference access checks that share no code with the translator.
- **Against the real thing.** Those reference checks were compared with the running Linux kernel and with Samba's access check. ACLs are written to real files and read back with `getfacl`.
- **Case by case.** About a hundred translations are written out in full in [testdata/cases.md](testdata/cases.md), and the tests run every one.
- **Hostile input.** Every decoder and parser is fuzzed, and so is the translator.
- **By other eyes.** Independent reviews looked for ways to get a wider result, and faults were planted on purpose to see whether a test notices.

Not done yet: nothing has run against a live NFSv4 server, SMB server, Windows host or object store. [The full account](docs/guide.md#how-it-is-checked).

## Packages

| Package | What it is for |
| --- | --- |
| `linuxfs` | Linux: a plan that carries permissions from path to path, and the same steps on open files |
| `aclmap` | the translator: bytes in, bytes out, with a level and a report |
| `objmeta` | an ACL as object metadata, for S3, Google Cloud Storage and Azure Blob |
| `sidmapresolver`, `idmap` | who is who: from the identity service of the host, a table, or a function of yours |
| `posixacl`, `nfs4acl`, `ntsd` | the three ACL formats as values, bytes and text. Each works by itself |
| `examples` | working code to read and copy |
| `aclmaptest` | reference access checks, for testing a translation |

Pure Go, no cgo, Go 1.26 or later. The one dependency outside the standard library is [sidmap](https://github.com/bete7512/sidmap), and only `sidmapresolver` imports it.

## Limits

- **Files are reached on Linux only.** On Windows, or over SMB and NFS without a mount, your program reads and writes the bytes with its own client.
- **An NFSv4 server named as the wrong kind** can get a result wider than the source, and nothing on the client shows the mistake.
- **A plan takes paths and needs `/proc`.** It follows no link at the end of a path; the directories above are yours to trust.
- **Records in a bucket are not signed.** Whoever can write an object can write its metadata.

[The full list](docs/guide.md#limits-to-know) is in the guide.

## Not there yet

- [ ] Tests against live NFSv4 and SMB servers, a Windows host and a real bucket. This is the largest gap
- [ ] Ready-made readers and writers for Windows, and for SMB and NFS without a mount
- [ ] The identity adapter against a live SSSD and a live winbind

There is [more](docs/guide.md#not-there-yet) in the guide.

## Help wanted

- **Try it against a live server**: an NFSv4 filer, a Samba or Windows share, a real bucket.
- **Send real ACLs.** Raw values from real systems, with the access you expected, become test cases. [CONTRIBUTING.md](CONTRIBUTING.md) has the commands.
- **Check the rules.** If you know how one of these systems treats ACLs, read [the translation rules](docs/translation.md) and say where they are wrong.
- **Say what a migration lost.** A case where a tool dropped or changed permissions is a test case for the report.

Open an issue for any of these. More to read: the [guide](docs/guide.md), the [translation rules](docs/translation.md) and the [design](docs/architecture.md).

## License

MIT. See [LICENSE](LICENSE).
