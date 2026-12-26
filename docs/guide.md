# Using aclmap

The [README](../README.md) shows the short way in. This guide has the rest: every way to call the library, the choices, what each level means, where identities come from, what was checked and how, and the limits.

- [Using it](#using-it): [a plan](#one-plan-one-call-per-file), [the three steps](#what-a-plan-does-three-steps), [which system to name](#which-system-to-name), [open files](#step-by-step-on-open-files), [your own bytes](#acls-your-program-reads-itself), [a bucket](#through-a-bucket), [examples](#complete-examples), [choices](#choices), [the report](#reading-the-report)
- [What "preserved" means](#what-preserved-means)
- [How it is built](#how-it-is-built): [identities](#identities), [cost](#cost)
- [How it is checked](#how-it-is-checked)
- [Limits to know](#limits-to-know)
- [Not there yet](#not-there-yet)
- [Why this does not exist yet](#why-this-does-not-exist-yet)

The rules of each translation are in [translation.md](translation.md), and the design in [architecture.md](architecture.md).

## Using it

```sh
go get github.com/bete7512/aclmap
```

### One plan, one call per file

For two file systems mounted on a Linux machine, you say once what each end keeps. After that every file takes one call, by path:

```go
plan, err := linuxfs.NewPlan(aclmap.Config{
	From:     aclmap.NFSv4, // what the source keeps
	To:       aclmap.POSIX, // what the destination keeps
	Resolver: ids,          // who is who on both sides; where it comes from is further down
})
if err != nil {
	return err
}

res, err := plan.Copy(ctx, "/mnt/filer/a.txt", "/srv/data/a.txt")
if err != nil {
	return err // nothing wider was written: the copy keeps what it had
}
fmt.Println(res.Level)  // how much of the source the copy keeps
fmt.Println(res.Report) // what was lost, entry by entry
```

`Copy` carries the ACL, the mode, the owner and the group from one path to the other. It moves no data: both paths are there already, and your program copied the contents.

`Copy` is two steps. A program that does something between them, or reads on one machine and writes on another, calls them itself:

```go
src, err := plan.Read("/mnt/filer/a.txt")           // at the source: the ACL as it is kept, with mode, owner and group
res, err := plan.Apply(ctx, "/srv/data/a.txt", src) // at the destination: translate, then write
```

What to know about a plan:

- **You name both ends.** `From` and `To` take a value from [the table below](#which-system-to-name). Nothing is guessed: the first time the plan comes to a file system, it asks whether that file system has the kind of ACL you named, and fails with a plain error if not.
- **Paths in, nothing to manage.** No file descriptors and no buffers. The plan does not open your files for reading or writing and follows no symbolic link at the end of a path. A link, a pipe or a device gets `linuxfs.ErrNotFileOrDir`.
- **One plan for the whole job**, used from as many goroutines as you like. It remembers every distinct ACL, and looking one up takes no lock.
- **Give the copy its permissions last.** Create it for its owner alone (mode 0600 or 0700) and call `Copy` when its data is there; a directory after its contents. If the ACL cannot be carried over without giving somebody more than the source did, `Copy` fails and the copy stays as private as you made it.
- **The owner comes along.** The copy gets the owner and the group of the source before its ACL, since an ACL says "the owner" and means that one. Where that fails, for a program that is not root for one, the error matches `linuxfs.ErrOwner` and no ACL is written.

### What a plan does: three steps

| Step | What happens | Who does it |
| --- | --- | --- |
| 1. Read | The ACL of the source file, as bytes, with its owner, group and mode | `plan.Read`, for anything mounted on Linux. For an object in a bucket your client fetches the metadata and `objmeta` parses it |
| 2. Translate | Bytes in one model become bytes in another, with a level and a report | `aclmap`, inside `plan.Apply`. It does no I/O and never touches a file |
| 3. Write | The translated bytes go onto the destination file, after its owner | `plan.Apply` |

Each step can be had by itself. The translator in the middle is a value of its own, for a program that reads and writes ACLs with a client of its own. You say what the two ends are, once, when it is made, and nothing is guessed from the bytes of an ACL:

```go
tr, err := aclmap.New(aclmap.Config{
	From:     aclmap.NFSv4, // the source keeps NFSv4 ACLs
	To:       aclmap.POSIX, // the destination keeps POSIX ACLs
	Resolver: ids,          // who is who on both sides; where it comes from is further down
})

res, err := tr.Translate(ctx, aclmap.Source{
	ACL:   raw,   // step 1 gave this: the ACL as it was read
	IsDir: false, // true for a directory, which also says what its children inherit
	Mode:  0o640, // the permission and special bits of st_mode, not an os.FileMode
	UID:   1000,  // the owner of the file
	GID:   100,   // and its group
})
// res.ACL is what step 3 writes, onto a file owned by res.UID and res.GID.
// res.Level and res.Report say what was kept and what was not.
```

A POSIX directory has a second ACL, the one new objects start from. It travels as `Source.DefaultACL` on the way in and `Result.DefaultACL` on the way out; the other two models keep that in flags on the entries of the one ACL.

The three questions people ask first:

- **Who reads the ACL?** The plan does, by path, for anything mounted on Linux. A program that has the file open already, or has a client of its own, does the reading itself ([step by step](#step-by-step-on-open-files)). The translator never touches a file.
- **How does it know what is NFSv3, NFSv4 or SMB?** You say so, and the plan checks that the file system has that kind of ACL. Where the answer can be seen from the mount, `linuxfs.Probe` finds it for you; for an NFSv4 mount it cannot be seen, and you name the server yourself ([below](#why-probe-stops-at-nfsv4)).
- **How does an object in a bucket remember where its ACL came from?** `objmeta` writes the name of the system next to the ACL at upload and reads it back at download ([below](#through-a-bucket)).

### Which system to name

`From` and `To` take the same values. Pick the row that matches each end:

| Your storage | Name | The bytes are |
| --- | --- | --- |
| A local Linux file system (ext4, XFS, Btrfs), or an NFSv3 mount | `aclmap.POSIX` | a POSIX ACL: the value of `system.posix_acl_access` |
| An NFSv4 server that keeps NFSv4 ACLs (NetApp ONTAP, Dell OneFS, ZFS on FreeBSD or illumos) | `aclmap.NFSv4` | the `acl` attribute: the value of `system.nfs4_acl` |
| The same, read or written as the `dacl` attribute of NFSv4.1 | `aclmap.NFSv41` | the value of `system.nfs4_dacl` |
| An NFSv4 export of a Linux server, which keeps POSIX ACLs underneath | `aclmap.LinuxNFSServer` | the `acl` attribute, read the way that server means it |
| An SMB share, or NTFS and ReFS on Windows | `aclmap.SMB` | a security descriptor in self-relative form: the value of `system.cifs_ntsd` |
| Objects in a bucket, whose records come from several of the above | `aclmap.AnySystem` | whatever each record says it holds |

NFSv3 has no row of its own: it carries POSIX ACLs, so it is `aclmap.POSIX`. A file system that keeps no ACLs at all is `aclmap.POSIX` to a plan as well: the mode is all it has. Nothing is translated on the way into a bucket, so a translator never has `aclmap.AnySystem` as its `To`; a plan can, and then it only reads ([below](#through-a-bucket)). For SMB the "ACL" is the whole security descriptor: owner, group and entries in one value.

The three NFSv4 rows name two kinds of server: one that keeps NFSv4 ACLs (the first two rows) and one that keeps POSIX ACLs. Only you know which one you have, and that matters enough to have [its own paragraph](#why-probe-stops-at-nfsv4).

### Step by step, on open files

A plan finds each file by its path. A program that has the files open anyway, because it is copying their data, can take the three steps on those descriptors, and one that wants to see what a mount keeps before it starts can ask. The pieces are a `linuxfs.Mount` for each end and the translator; a plan is made of the same.

On Linux every ACL is an extended attribute of the file, whatever the file system. `linuxfs` reads that attribute and writes it. First it has to know what each mount keeps. A plan settles that with the system you named. By hand it happens once per mount, in one of two ways:

```go
srcRoot, err := os.Open("/mnt/filer") // an NFSv4 mount of a filer
dstRoot, err := os.Open("/srv/data")  // a local file system

// A local file system, an NFSv3 mount and an SMB mount can be asked.
to, err := linuxfs.Probe(int(dstRoot.Fd()))
fmt.Println(to) // file system with POSIX ACLs in system.posix_acl_access

// An NFSv4 mount cannot: you say what its server keeps.
from, err := linuxfs.Declare(int(srcRoot.Fd()), aclmap.NFSv4)
fmt.Println(from) // NFS mount with NFSv4 ACLs in system.nfs4_acl
```

`Probe` looks at two things and nothing else: the kind of file system the kernel reports, and which ACL attribute the mount answers to.

| The kernel says | And the mount answers to | `Probe` returns |
| --- | --- | --- |
| NFS | `system.posix_acl_access` | `aclmap.POSIX`: an NFSv3 mount |
| NFS | `system.nfs4_acl` or `system.nfs4_dacl` | no mount, and an error that matches `linuxfs.ErrDeclare`: an NFSv4 mount |
| SMB (cifs, smb3) | `system.cifs_ntsd`, or `system.cifs_acl` on older kernels | `aclmap.SMB` |
| SMB (cifs, smb3) | neither | no mount, and an error: the modes of an SMB mount are made up by the client and are not permissions |
| anything else | `system.posix_acl_access` | `aclmap.POSIX` |
| NFS or anything else | none of them | a mount without ACLs: the mode is all there is |

NFSv3 and NFSv4 report the same kind of file system, and the attribute tells them apart: an NFSv4 mount has no POSIX ACL attribute, and an NFSv3 mount has no NFSv4 one.

A `Mount` is for the file system it was made on. Another one can begin below it, at a mount point, and keep another kind of ACL or none. An object that does not know the mount's attribute is refused with `linuxfs.ErrOtherFileSystem`, not read as "no ACL". Two file systems with the same kind of ACL look alike, so a tree walk compares `st_dev` and probes again where it changes. A plan does this by itself: it asks every file system it comes to.

#### Why Probe stops at NFSv4

Some NFSv4 servers keep NFSv4 ACLs. Others keep POSIX ACLs and only show them as NFSv4 ACLs; the NFS server of the Linux kernel is one. The two look the same from a client, and they need different translations: an ACL written for the first kind can give people more than they had when it lands on the second. So the library does not choose. Whoever set the server up knows, and your code says it:

| The server | Declare |
| --- | --- |
| Keeps NFSv4 ACLs: NetApp ONTAP, Dell OneFS, ZFS | `aclmap.NFSv4`, or `aclmap.NFSv41` to use the `dacl` attribute of NFSv4.1 |
| Keeps POSIX ACLs: a Linux machine exporting with its kernel NFS server | `aclmap.LinuxNFSServer` |

`Declare` checks what it can: the mount has to answer to the attribute of the system you named.

The translator is made once per copy job, from what the two mounts are:

```go
// Who is who: the identity service of this host, SSSD or winbind, asked
// through sidmap. Nobody lists users. The cache is worth having: the same
// people turn up in most ACLs of a tree.
host, err := sidmap.Detect()
if err != nil {
	return err
}
defer host.Close()
ids := sidmapresolver.New(sidmap.WithCache(host, 10*time.Minute, time.Minute))

// Safe for concurrent use. It remembers the answer for every distinct ACL.
tr, err := aclmap.New(aclmap.Config{From: from.System(), To: to.System(), Resolver: ids})
```

The identity service is asked once per distinct ACL, not once per file. In a test, 200,000 files with 40 distinct ACLs among six users and six groups asked it 344 times, and 24 times with the cache of `sidmap` in front ([more on identities](#identities)).

And this runs for every file, on the descriptors the copy has open anyway. `in` is the source file and `out` the copy, which was created with mode 0600 so that nobody else sees it before its permissions are there:

```go
buf := make([]byte, linuxfs.BufferSize) // once per worker; holds the largest ACL

src, err := from.Read(int(in.Fd()), buf) // 1. read: one fstat, one fgetxattr
if err != nil {
	return err
}
res, err := tr.Translate(ctx, src) // 2. translate: a lookup for an ACL seen before
if err != nil {
	return err // it cannot be carried over without widening access
}
// The owner the ACL was written for. An id the result does not name is
// the one chown leaves alone, so this needs no look at res.HasOwner.
if err := out.Chown(int(res.UID), int(res.GID)); err != nil {
	return err // without that owner the ACL would be somebody else's
}
return to.Write(int(out.Fd()), &res) // 3. write: one fstat, one fsetxattr
```

Three things about the last two steps:

- **The owner comes first.** An ACL says "the owner" and "the owning group" and means the two that the result names. `Write` does not change them on a POSIX or NFSv4 mount, so the copy calls `Chown` before it; afterwards it could clear bits `Write` has set. A copy that cannot get that owner does not get the ACL. On an SMB mount the descriptor carries its own owner and group, and `Write` sets them with it where the mount has `system.cifs_ntsd`. A kernel before Linux 5.6 has `system.cifs_acl` in its place, which sets the entries and leaves the owner as the mount made it; `Mount.Attribute` says which one a mount has. A server lets few accounts give a file to another owner. A copy that runs as an ordinary account calls `WriteEntries` instead, which sets the entries on any kernel and leaves the owner alone.
- **The wrong mount is refused.** `Write` takes only a result made for the system of its mount. A translator wired to the wrong destination fails on the first file instead of writing bytes the mount would misread.
- **A failed write leaves the copy private.** If `Write` fails half way, it closes the copy to everyone but its owner, and the error says how the copy was left. On a POSIX mount it takes the mode down to the owner's bits, and for a directory the default ACL as well, so that nobody else gets at the copy or at what is created in it. On an NFSv4 mount it writes an ACL for the owner alone. Where the server refuses that too, the mode is all that is left to set: a directory may then still hand entries down to what is created in it, and the error says so. `Write` looks at the copy before it calls it closed. On a file system that keeps no mode per file, as FAT does, a mode can be set without an error and change nothing; there `Write` fails with `linuxfs.ErrModeNotKept` and says that the copy is as open as its mount makes it.

A directory goes the same way, default ACL included. Give it its permissions after its contents, or an ACL that keeps the copying user out stops the copy half way.

### ACLs your program reads itself

Over SMB without a mount, on Windows, or with an NFS client library, your program reads and writes the ACL with its own client and has it as bytes. There is no ready-made reader for those yet. Say which system the bytes are from and translate:

```go
tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.NFSv4, Resolver: ids})

// descriptor: what QUERY_INFO returned for the owner, group and DACL.
res, err := tr.Translate(ctx, aclmap.Source{ACL: descriptor, IsDir: false})

// res.ACL is the value of the acl attribute to send with SETATTR.
// res.UID and res.GID are the owner and the group the descriptor named,
// where res.HasOwner and res.HasGroup say the resolver knew them.
```

A descriptor names its owner and group itself. An NFSv4 or POSIX ACL says "the owner" without a name, so for those the source also carries `UID`, `GID` and `Mode`.

### Through a bucket

An object store has no ACLs of this kind, but it has metadata. `objmeta` builds and parses that map; your own client sends it.

```mermaid
flowchart LR
    file["File on NFSv4,<br/>SMB or POSIX"] -- "ACL as read<br/>+ its system" --> obj["Object<br/>metadata"]
    obj -- "translated<br/>on restore" --> dest["File on any<br/>file system"]
```

On the way in nothing is translated. The ACL is recorded exactly as it was read, together with the name of the system it came from:

```go
// A plan to a bucket only reads.
up, err := linuxfs.NewPlan(aclmap.Config{From: aclmap.NFSv4, To: aclmap.AnySystem})
opts := &objmeta.Options{Dialect: objmeta.S3} // or objmeta.GCS, objmeta.AzureBlob

src, err := up.Read("/mnt/filer/a.txt") // src.System is aclmap.NFSv4
md := map[string]string{}               // goes along with PutObject
side, err := objmeta.Encode(md, &src, opts)
if side != nil {
	// Too large for the metadata: store side.Body as the object side.Key.
	// Every object with the same ACL shares that one.
}
```

On the way out the record says what it holds, so one plan serves a bucket filled from many places:

```go
// A plan from a bucket only applies.
down, err := linuxfs.NewPlan(aclmap.Config{From: aclmap.AnySystem, To: aclmap.POSIX, Resolver: ids})
if err != nil {
	return err
}

rec, err := objmeta.Decode(md, opts) // md as GetObject or HeadObject returned it
if err != nil {
	return err
}
// If rec.SidecarKey is set, the ACL is an object of its own: fetch it.
src, err := rec.Source(sidecar) // src.System is what was recorded
if errors.Is(err, objmeta.ErrStale) {
	// Owner, group or mode of the object were changed after the upload, so
	// the record and the keys disagree. You decide which of them counts.
	// The keys as they are now, without the ACL:
	src, err = rec.ModeOnly()
	// Or the record as it was written:
	//	rec.Stale = false
	//	src, err = rec.Source(sidecar)
}
if err != nil {
	return err // objmeta.ErrNoRecord: the object carries no permissions
}
_, err = down.Apply(ctx, "/srv/data/a.txt", src) // the file is there, its data restored
return err
```

**How the origin is known.** It is written down at upload and read back at download. `Encode` refuses a source that does not name its system, and nothing is inferred from the bytes of an ACL on the way back. An object that has only the store's own three keys (owner, group, mode), written by another tool, is read as a mode and nothing more.

**How far to trust it.** Whoever can write an object can write its metadata, the name of the system and the owner included, and the record is not signed. What the library does about that:

- Everything read back is checked for form, and a sidecar must match its digest.
- A record with an ACL whose owner, group or mode keys were changed afterwards is stale. `Source` fails with `objmeta.ErrStale` instead of picking one of the two.
- The mode in the store's own keys is safe by itself: it shows what the entries of the ACL give for certain, and never more than the mode of the file. With a POSIX ACL that is the owner's bits, because the group bits of such a mode are the mask and not what the owning group gets. With an NFSv4 ACL made of allowing entries for `OWNER@`, `GROUP@` and `EVERYONE@` alone it is the mode those entries come to, and with any other, one that denies something included, the owner's bits. So a tool that knows nothing of ACLs and applies the keys hands nobody more than they had. In the `objmeta.GCS` spelling the mode key has three digits and no place for the sticky bit, so the keys of a sticky directory show no write bit for group and others there. The real mode is in the record.
- The set-user-id and set-group-id bits of a file come back only when both sides asked for them with `Options.SpecialBits` of `objmeta`, the counterpart of `Policy.SpecialBits` for a bucket, and never from the keys alone.

What it cannot do is decide whether the bucket is to be trusted with ownership: a restore that runs as root gives each file the owner its record names.

The three keys use the names that AWS, Google and AzCopy use (`objmeta.S3`, `objmeta.GCS`, `objmeta.AzureBlob`), so the object stays readable by their tools.

### Complete examples

[examples/](../examples) is a package of working code to read and copy, with tests that run it on real files:

| Function | What it shows |
| --- | --- |
| `CopyPermissions` | the short way: a tree that was copied already gets the permissions of its source, with one plan and one call per file |
| `CopyFile`, `CopyTree` | a tree copied with `io.Copy` and one plan. Each copy is made for its owner alone and gets its permissions when its data is there, a directory after its contents. Links and special files are passed over. What could not be copied, or was copied without its permissions, is listed, and the walk goes on. The walk goes by path and trusts both trees not to change under it |
| `Upload`, `Download` | a file into a bucket and back, with a sidecar, a stale record and an owner the restore may not give |
| `FromSMB`, `FromNFSv4` | ACL bytes the program read itself |
| `HostIdentities` | the resolver for a host that is joined to a directory |

### Choices

The defaults never widen. What can be changed is in two places:

| Choice | What it does |
| --- | --- |
| `Policy.Require` | The lowest level to accept (levels are [below](#what-preserved-means)). A file that would come out lower fails with `aclmap.ErrNotRepresentable` |
| `Policy.Widen` | Accepts a result that gives more than the source, one named kind at a time. `aclmap.WidenImplicit`: the source denies a right the destination gives everybody by construction, such as reading attributes on a POSIX file system. `aclmap.WidenChildren`: a directory loses all it had for new objects to inherit, because none of it can be carried, so objects made in it later get what the destination gives by default. `aclmap.WidenWindowsOpen`: on the way from NFSv4 to SMB, an entry that gives read, write or execute also gets the rights a Windows program asks for along with it ([why](translation.md#what-a-windows-program-asks-for)) |
| `Policy.Compatible` | Writes group entries the way the Linux NFS server and the usual tools do. It can widen: a member of several groups may then combine their rights. The report says so |
| `Policy.SpecialBits` | Carries the set-user-id bit, and the set-group-id and sticky bits of files. The two bits of a directory are always carried |
| `Config.CacheSize` | How many distinct ACLs the translator remembers. Zero means 65,536, a negative number turns the cache off |

```go
tr, err := aclmap.New(aclmap.Config{
	From: aclmap.SMB, To: aclmap.POSIX, Resolver: ids,
	Policy: aclmap.Policy{Require: aclmap.Equivalent}, // fail what would come out lower
})
```

### Reading the report

`res.Report` prints as text, one line per loss, and it is data as well:

```go
for _, l := range res.Report.Losses {
	// stricter, bits-narrowed, group:eng@example.com, "wa"
	fmt.Println(l.Effect, l.Reason, l.Who, aclmap.RightsString(l.Rights))
}
```

For a whole job, `aclmap.Tally` counts the results: how many came out at each level, for which reasons, and which failed.

## What "preserved" means

Once the two ends use different models, "preserve the ACL" has no single meaning. Every result carries one of four levels:

| Level | Meaning |
| --- | --- |
| `lossless` | Nothing had to be translated: the result is the source again. |
| `equivalent` | Every requester gets the same answer for every right both models can express. |
| `conservative` | Nobody gained anything, and somebody lost something. The report lists who and what. |
| `widened` | Somebody gained something. Only a policy that opts in can produce this. |

What each pair of models reaches. Rows are the source, columns the destination:

| From \ To | POSIX ACL | NFSv4 ACL | Windows descriptor |
| --- | --- | --- | --- |
| **POSIX ACL** | lossless | equivalent ¹ | equivalent ¹ |
| **NFSv4 ACL** | conservative ² | lossless | equivalent |
| **Windows descriptor** | conservative ² | equivalent | lossless |

`aclmap.NFSv41` follows the NFSv4 row and column. `aclmap.LinuxNFSServer` keeps a POSIX ACL and follows the POSIX row and column, with `equivalent` where the table says `lossless`: its ACL is written out again, not copied. Only a source that says nothing beyond a mode comes out `lossless` there.

1. Conservative when the ACL has group entries whose permissions do not nest. POSIX judges a member of several groups by one entry; NFSv4 and Windows add the entries up. The result keeps to the stricter reading. Also conservative for a sticky directory on its way to Windows, which has no sticky bit.
2. Equivalent when the source says only what a POSIX ACL can say. Deny entries, rights beyond read, write and execute, and inheritance for files only or directories only are where it gets stricter.

Some sources are refused instead of translated, because any result would be wider. Two examples: an entry that denies reading attributes, which a POSIX file system lets everybody do, and a Windows "OWNER RIGHTS" entry that stops the owner from changing permissions, which every other system lets the owner do. `Policy.Widen` accepts such cases one kind at a time, and the report marks each one.

Three things outside the entries change what an ACL means, and all are taken into account:

- **The sticky bit.** In a directory like `/tmp`, whoever may write can remove only what they own. The translation does not hand out "delete any child" to them, and the result's mode carries the bit.
- **The set-group-id bit of a directory.** New objects in it get the group of the directory, not of their creator. The entries that new objects inherit are written for that group, and the result's mode carries the bit.
- **Where the ACL was read.** The Linux NFS server keeps POSIX ACLs and only shows them as NFSv4 ACLs, and it does not decide by the entries it shows. Naming `aclmap.LinuxNFSServer` as the destination writes for it in the form it reads back unchanged, and naming it as the source reads what it shows the way it means it. The mask of the ACL behind it is not among the entries it shows; it is taken from the group bits of the mode, so a copy to a POSIX file system shows the mode the source showed.

## How it is built

```mermaid
flowchart LR
    io["linuxfs, objmeta<br/>or your own code"] -- "ACL bytes" --> tr["aclmap<br/>translator and cache"]
    tr -- "ACL bytes, level, report" --> io
    tr --> codecs["posixacl, nfs4acl, ntsd<br/>the three formats"]
    tr --> ids["sidmapresolver, idmap<br/>who is who"]
```

| Package | Job |
| --- | --- |
| `aclmap` | translator, the systems that name each end, policy, loss report, cache |
| `posixacl`, `nfs4acl`, `ntsd` | the three formats as values, in binary and in the text of `getfacl`, `nfs4_getfacl` and SDDL. Each can be used by itself |
| `sidmapresolver` | who is who, from the identity service of the host (SSSD or winbind) through [sidmap](https://github.com/bete7512/sidmap) |
| `idmap` | who is who, from a table or a function of yours; a chain of several resolvers; a cache |
| `linuxfs` | on Linux, for local file systems, NFS and cifs mounts: a plan that carries permissions from path to path, and under it the reading and writing of the ACL of an open file |
| `objmeta` | an ACL as object metadata, for S3, Google Cloud Storage and Azure Blob |
| `aclmaptest` | reference access checks for the three models, for testing a translation |
| `examples` | working code for the three ways in: mounted file systems, a bucket, bytes you read yourself; and for asking the identity service of a host |

Everything is pure Go. The one module it needs beyond the standard library is [sidmap](https://github.com/bete7512/sidmap), which is pure Go with no dependencies itself, and only `sidmapresolver` imports it. The packages of this module start no goroutine and run no helper program; `sidmap` talks to SSSD over its socket and runs `wbinfo` where the host uses winbind. Permissions are read and written through a descriptor, never through a name that is looked up twice, so a name swapped for a symbolic link in between cannot redirect the ACL. A plan looks each path up once, follows no link at its end and stays with what it found. The directories above that are the caller's to trust, as with any call that takes a path. A program that copies a tree which others can change meanwhile walks it by descriptor and takes [the steps on open files](#step-by-step-on-open-files).

### Identities

An ACL that is translated correctly but names the wrong principals is wrong. `aclmap` never guesses: it asks a `Resolver` you provide, with all the principals of one ACL in one batch, once per distinct ACL. What comes back is checked before it is used.

```go
type Resolver interface {
	// in[i] is a uid, a gid, an NFSv4 name or a SID. Put what it is in
	// the namespace to into out[i], or leave out[i] zero: no mapping.
	Resolve(ctx context.Context, to Namespace, in []Principal, out []Mapping) error
}
```

Where the answers come from is yours to say:

| You have | Use |
| --- | --- |
| A host joined to a directory, with SSSD or winbind | `sidmapresolver.New(ids)`, where `ids` is a [sidmap](https://github.com/bete7512/sidmap) resolver. It asks the service that already maps SIDs to uids and gids on that host, so it scales with the directory and nothing is listed by hand |
| A fixed mapping, a test, or accounts the directory does not know | `idmap.ParseTable`, one line per user or group: uid or gid, NFSv4 name, SID |
| A lookup of your own (LDAP, a database) | `idmap.Func`, from a function that answers one principal at a time, behind `idmap.NewCache` |
| Several of these | `idmap.Chain`, which asks them in order |

A table reads like this, and a chain puts it behind the identity service:

```go
// u is a user, g a group, p the private group of a user. Then the NFSv4
// name, or - for none, and the SID.
local, err := idmap.ParseTable(strings.NewReader(`
	u0     -                  S-1-5-21-1-2-3-500
	g0     -                  S-1-5-32-544
	u1000  alice@example.com  S-1-5-21-1-2-3-1000
	g2001  eng@example.com    S-1-5-21-1-2-3-2001
`))

// The identity service first, then the table for what it left open.
ids := idmap.Chain{sidmapresolver.New(host), local}
```

Two things to know about the identity service:

- **Local accounts.** A directory has no SID for root or for a local group. An entry that gives such an account access is left out and reported. A file they own is refused on the way to Windows, and so is an ACL with an entry that takes access from one of them. To carry them, say which SIDs they get in a table and put it behind the adapter: `idmap.Chain{sidmapresolver.New(ids), table}`.
- **Private groups.** Where SSSD gives every user a group of their own, the user and that group share one SID. Say so with `sidmapresolver.New(ids, sidmapresolver.WithPrivateGroups())`, and a file of `alice:alice` goes to Windows and comes back; without it such a file is refused, because a SID that names a user and a group could give a whole group what one user had. The option is a promise that such a group has its user as the one member. Do not give it on a host where a group with other members can share a SID with a uid, as with some id mappings of winbind: what an ACL denies that group would not reach its other members. `sidmap` has no NFSv4 names, so for an NFSv4 end that writes names, chain a resolver that knows them.

Neither SSSD nor winbind was used in the tests: the adapter is tested against the stand-in for SSSD that `sidmap` ships, over a socket.

- **No mapping.** An allow entry for a principal with no mapping is left out and reported. A deny entry for one fails the translation, because leaving it out would widen access.
- **Not an identity.** An answer that is a role, such as "everyone" or "the owner", counts as no answer: it would turn an entry for one user into an entry for many. So does an answer of the wrong kind: a group for a user, or for a user a SID that spells out a gid (`S-1-22-2-<gid>`).
- **A SID that is a user and a group.** Windows lets a group own a file, and Samba gives some SIDs a uid and a gid alike. Coming from Windows, each SID is asked about both ways, and its entries are written for the user, the group, or both. Going to Windows, a uid whose SID is also a group's gets no entry, because that entry would reach every member of the group; it is reported as `principal-ambiguous`. To find such SIDs the resolver is asked the other way round, once for ids and once for NFSv4 names (two more calls for a new ACL at most), whichever of the two the source has. A resolver that knows nothing of one of them leaves those answers empty and returns no error: an error means the identity service could not be asked, and ends the translation. So a resolver says what kind of principal a SID is where it knows, and asked about a SID as a group it answers only for groups. A group keeps its entry when the resolver says that the SID is a group's. One pair is taken for the one requester it is: a user and that user's private group, where the resolver says so (`Mapping.PrivateGroup`).
- **Two principals, one name.** If two principals of one ACL get the same name at the destination, the destination could not tell them apart. Neither gets the name; their entries are treated as unmapped and reported as `principal-ambiguous`. If one of them is the owner, the translation fails.

### Cost

Per file, `linuxfs` makes two system calls to read and two to write (three each for a directory with POSIX ACLs, and two more to write when the result carries a special bit the new object lacks), and allocates nothing. Giving the copy its owner is one more call, in your code. A plan makes the same calls and adds one path lookup at each end: eight system calls for a file, ten for a directory, two more where the owner has to change, and two small allocations for the two paths. It opens no file, and changes the owner only where the copy does not have it yet. On ext4 on that laptop, 100,000 files with ACLs took a plan 23 microseconds per file with one worker and 3 with sixteen; the bare calls by path, with no translation and no checks, took 19. Most files of a tree share a handful of ACLs, so the translator remembers each distinct one: a repeated ACL costs a hash and a comparison, a few hundred nanoseconds, and allocates nothing either. That lookup takes no lock, so workers do not wait for each other: eight of them did 7.7 times the lookups of one on the 8-core laptop this was measured on. A new one costs 1 to 26 microseconds on the laptop this was measured on.

## How it is checked

- **Decision by decision.** The tests do not compare a result with an expected text only. They ask what the source lets each requester do and what the result lets it do, using reference access checks that share no code with the translator, and compare the answers for generated ACLs in every direction, for the object and for what is created under it.
- **Case by case.** [testdata/cases.md](../testdata/cases.md) holds about a hundred translations written out in full: the source, the result, the level and the report. The tests run every one.
- **Against the real thing.** The reference check for POSIX ACLs was compared with the decisions of the running Linux kernel, and the one for Windows with Samba's access check. The POSIX codec is tested against values the kernel produced, and the descriptor codec against Samba's. The kernel comparison needs root, so it runs in a container and is skipped otherwise; [CONTRIBUTING.md](../CONTRIBUTING.md) has the command.
- **Against the Linux NFS server.** A transcription of its two mapping routines was compared with the library on a million generated ACLs in each direction. The transcription follows GPL code closely, so it is not in this repository, and that comparison cannot be rerun from here.
- **On real files.** `linuxfs` is tested on a local file system: ACLs written, read back through the kernel and compared with `getfacl`. NFSv4 and Windows ACLs are carried into real files the same way. A plan is held against the step-by-step calls: for every pair of systems both must leave the same file and return the same result. The NFS and cifs sides of it run against a model of those mounts, not against mounts.
- **Hostile input.** Every decoder and text parser is fuzzed, and so are the translator and the reader of object metadata. A resolver that answers with roles, malformed names or the same name twice is part of the tests.
- **By other eyes.** Five independent reviews looked for ways to get a wider result, all but the first also by breaking the code on purpose to see whether a test notices. Each after the first went over what the answers to the one before had changed, and the fifth still found answers to the fourth that were half done. What the five found in the code is fixed and has a test now, or is written down under the limits below. The answers to the fifth have had no review of their own, and the fifth is the measure of what that can mean.
- **Broken on purpose.** The code was changed in 521 places, one at a time, to see whether a test fails. 421 changes were caught. 84 no longer matched the code they were written for and 5 did not compile. 11 went unnoticed and are open. The run was made before the adapter for sidmap, private groups and `WidenWindowsOpen` were added. A smaller run on those parts planted 25 faults, and all 25 were caught. Another on the plan planted 20, and all 20 were caught.

Nothing has been run against a live NFSv4 server, SMB server, Windows host or object store yet.

## Limits to know

- **An NFSv4 server declared as the wrong kind.** `aclmap.NFSv4` for a Linux NFS server can give a result that is wider at that server than the source was. Nothing on the client shows the mistake.
- **A mount that hides its ACLs.** An NFSv3 mount made with `noacl`, or one of a server without the ACL side protocol, shows only modes. The group bits of such a mode are the mask of an ACL the library cannot see, and can be more than the owning group really had. `Mount.HasACLs` says whether a mount shows ACLs at all.
- **A plan needs `/proc`.** It holds on to each file without opening it and reaches it through `/proc/self/fd`, so `NewPlan` fails where `/proc` is not mounted.
- **A plan takes paths.** Somebody who can rename the directories above a path while the copy runs can point it elsewhere. The last part of a path is not followed when it is a link.
- **One `Mount`, one file system.** An object of another file system that keeps another kind of ACL is refused. One that keeps the same kind is not noticed, which matters when two NFSv4 mounts of different kinds of server sit in one tree: probe or declare each mount, and keep each `Mount` to its own. A plan asks every file system it comes to, but it has one name for each end, so the same holds for it.
- **What a mask hides at a Linux NFS server.** That server shows every entry as the mask leaves it. The bits an entry has beyond the mask reach no client, so they are not carried; the mask itself is, from the mode.
- **A resolver that does not say what a SID is.** Going to Windows, a group whose SID is also a user's then loses its entry, and a translation whose owning group is such a group fails. Stating the kind with each answer avoids both.
- **Entries for new objects, on a file.** An NFSv4 ACL or a descriptor with an entry that new objects inherit is refused (`ErrInvalid`) when the source is not said to be a directory. Usually that is a directory whose `IsDir` was left false, and read as a file it would lose what its children inherit without a word. A file that really carries such an entry is refused too. Two places do not look: a descriptor that goes from one SMB system to another is passed on as it is, and `objmeta.Encode` records the bytes of an ACL without reading its entries, so for a record the refusal comes at the translation after the download.
- **The owner has to match.** A result is written for a file owned by `Result.UID` and `Result.GID`. A copy that cannot give the file that owner should not apply the ACL: "the owner" would be somebody else.
- **Where new files get their group.** The entries that new objects inherit assume the rule of the source: the group of the creator, or the group of the directory where it has the set-group-id bit. A destination mounted to always use the group of the directory (`grpid`) follows another rule.
- **New files made with an unusual mode.** Under a directory copied to a POSIX file system or a Linux NFS server, a new file gets the default ACL cut down by the mode it is created with. For the modes programs use (0600, 0644, 0664, 0666 and the like, where the group gets every bit that others get) nobody gets more than under the source. With a mode that gives others a bit it withholds from the group, such as 0604, Linux may not read the ACL of the new file at all. Where the mode gives the group nothing, no default ACL can change that. For the few others of the kind (0624) a mask of `rwx` could, at the price of every new file showing group bits its group does not have, and the library does not write one.
- **A copy on SMB or NFSv4 before its permissions arrive.** `examples.CopyTree` creates each copy for its owner alone and writes the ACL afterwards. What a new object has in between on a server that hands entries down from its directory is the server's doing and was not measured.
- **Records in a bucket are not signed.** See [how far to trust it](#through-a-bucket).

## Not there yet

- [ ] Tests against live NFSv4 and SMB mounts, and against a real bucket
- [ ] Ready-made readers and writers for Windows and for SMB without a mount. Today your program reads and writes those bytes itself ([above](#acls-your-program-reads-itself))
- [ ] The adapter for [sidmap](https://github.com/bete7512/sidmap) against a live SSSD and a live winbind
- [ ] A uid and a gid that share one SID, where the gid is not the user's private group: Samba's id mappings that give a group a uid as well. Today the user of such a pair is reported as ambiguous and left out, and the group as well when the resolver does not say what the SID is. That is safe and loses those entries. For data that lives on Samba, read the Windows descriptor Samba keeps, not the POSIX ACL it derives from it
- [ ] Turning names into numbers between two NFSv4 systems. Principals pass as the source has them

## Why this does not exist yet

As of December 2026, none of the copy, sync, migration and backup tools examined for this project translates an ACL from one model to another. Several say so themselves:

- gnulib, the code behind GNU `cp`: "Of course, that won't address ACLs conversion (i.e. posix <-> nfs4) but we can't do it anyway, so for now, we don't care" ([qcopy-acl.c](https://github.com/coreutils/gnulib/blob/master/lib/qcopy-acl.c)).
- rsync: "The source and destination systems must have compatible ACL entries for this option to work properly." ([rsync(1)](https://github.com/RsyncProject/rsync/blob/master/rsync.1.md))
- libarchive: "An archive entry cannot contain both POSIX.1e and NFSv4 ACL entries." ([archive_entry_acl(3)](https://github.com/libarchive/libarchive/blob/master/libarchive/archive_entry_acl.3))
- AWS DataSync, copying from SMB to NFS or object storage: "Windows-based metadata (such as ACLs) is not preserved." ([metadata handling](https://docs.aws.amazon.com/datasync/latest/userguide/metadata-copied.html))
- Microsoft's comparison of migration tools has a "Protocol ACL remapping" row. It reads "No" for all six tools listed ([comparison](https://learn.microsoft.com/en-us/azure/storage/solution-integration/validated-partners/data-management/migration-tools-comparison)).
- rclone: the request to copy file ACLs between servers has been open since December 2020 ([issue #4859](https://github.com/rclone/rclone/issues/4859)).

The translation rules do exist, but only buried inside other systems: the Linux NFS server, Samba, illumos, Cygwin and the multiprotocol NAS products each implement some of them, and they do not agree with each other. None of that code can be embedded in a mover.
