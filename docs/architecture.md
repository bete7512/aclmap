# aclmap architecture

How the library is built. The first version of this page was written before the code. This one describes the code as it is, and a section at the end keeps the parts of the design that are not built.

| Part | State |
| --- | --- |
| Codecs `posixacl`, `nfs4acl`, `ntsd` | written |
| Translator, systems, policy, loss report, cache | written |
| Reference access checks, `aclmaptest` | written |
| Identity mapping, `idmap` | written: table, function adapter, chain, cache |
| The identity service of the host, `sidmapresolver` | written, on top of [sidmap](https://github.com/bete7512/sidmap). Tested against the stand-in for SSSD that sidmap ships, not on a live SSSD or winbind host |
| Linux endpoint, `linuxfs` | written. Tested on a local file system, not on live NFS or cifs mounts |
| Object metadata, `objmeta` | written. Not tried against a real bucket |
| Worked examples, `examples` | written, with tests on real files |
| Direct SMB and native Windows endpoints | [not written](#designed-not-built) |
| The side copy, plan and audit runs | [not written](#designed-not-built) |

The translation rules themselves are in [translation.md](translation.md).

- [Scope](#scope)
- [The path of one ACL](#the-path-of-one-acl)
- [Packages](#packages)
- [Data model](#data-model)
- [Codecs](#codecs)
- [Naming the two ends](#naming-the-two-ends)
- [Translation](#translation)
- [Identity](#identity)
- [Cache and the per-file path](#cache-and-the-per-file-path)
- [Linux endpoint](#linux-endpoint)
- [Object metadata](#object-metadata)
- [Applying the result](#applying-the-result)
- [Reports](#reports)
- [Errors](#errors)
- [Verification](#verification)
- [Cost](#cost)
- [Designed, not built](#designed-not-built)
- [Open questions](#open-questions)

## Scope

The library does three jobs:

1. **Read** the security information of the source at the lowest cost the endpoint allows.
2. **Translate** it for the destination under a stated guarantee, with a report of every loss.
3. **Write** it at the lowest cost.

The middle job is the core, and it does no I/O: package `aclmap` turns bytes into bytes. The first and the last are done by whoever has the file open: `linuxfs` for anything mounted on Linux, `objmeta` for the metadata of an object, or the mover's own code for an SMB or NFS client. The mover calls each once per object, from its own workers, with its own descriptors.

| Stays with the mover | Done by aclmap |
| --- | --- |
| Tree walk, scheduling, retries | Reading and writing ACL bytes on a descriptor it is given |
| Opening and creating files | Decoding and encoding the three formats |
| Copying data | Translating between models |
| Concurrency | Mapping identities, through a resolver the caller supplies |
| The object-store client | Building and parsing the metadata that carries an ACL on an object |
| Setting the owner | The loss report and the counts of a run |

Constraints the code holds itself to, each of them checked by a test or a build:

- **Pure Go.** It builds with `CGO_ENABLED=0`, and for Linux, Windows, macOS and FreeBSD.
- **One dependency.** The module needs one other module, [sidmap](https://github.com/bete7512/sidmap), which needs none itself, and `sidmapresolver` is the only package that imports it. Every other package imports only the standard library, `linuxfs` included: it makes its system calls through `syscall`.
- **No goroutines of its own.** Every call is synchronous and runs on the caller's worker.
- **No paths.** The endpoint takes an open descriptor.
- **No helper programs.** Nothing runs `getfacl`, `setfacl` or anything else.

## The path of one ACL

```mermaid
flowchart TD
    get["linuxfs: Read(fd)<br/>or bytes the mover read"] --> src["Source"]
    src --> look{"seen this<br/>ACL before?"}
    look -- yes --> hit["the stored Result"]
    look -- no --> work["decode, map identities,<br/>translate, encode"]
    work --> store["Result or error,<br/>stored for the next file"]
    hit --> set["linuxfs: Write(fd, result)<br/>or the mover's own write"]
    store --> set
```

Three values cross the API:

- **`Source`**: what was read. The raw bytes (and the default ACL of a directory with POSIX ACLs), whether the object is a directory, and the mode, owner and group from the mover's own `fstat`. It may name the system it was read from; left empty, that is the translator's `From`. Nothing in it is parsed until the cache misses.
- **`Result`**: what to write. The system it is for, the destination bytes (and the default ACL of a directory at a POSIX destination), the mode that goes with them, whether the ACL says nothing beyond that mode, the owner and group of a Windows source as ids, the level reached and the report.
- **`Report`**: the level and the list of losses. One report per distinct source ACL, shared by every file that has that ACL, and never modified after it is made.

## Packages

| Package | Job |
| --- | --- |
| `aclmap` | `Translator`, `Config`, `System`, `Source`, `Result`, `Policy`, `Report`, `Tally`, the `Resolver` interface, principals, the cache, sentinel errors |
| `aclmap/posixacl` | the POSIX ACL attribute value, the text of `getfacl`, validity, the mode an ACL stands for |
| `aclmap/nfs4acl` | the NFSv4 ACL in XDR, with and without the 4.1 flag word, the text of `nfs4_getfacl` |
| `aclmap/ntsd` | self-relative security descriptors and SIDs, SDDL, the generic-rights mapping for files |
| `aclmap/idmap` | resolvers: `Table`, `Func`, `Chain`, `Cache` |
| `aclmap/sidmapresolver` | a resolver that asks SSSD or winbind through `sidmap`: `New`, `WithPrivateGroups`, `WithKindOf` |
| `aclmap/linuxfs` | the Linux endpoint. By path: a `Plan` with `Read`, `Apply` and `Copy`. By descriptor, under it: `Probe` and `Declare`, and `System`, `Read`, `ReadACL` and `Write` on a `Mount` |
| `aclmap/objmeta` | an ACL as object metadata: `Encode`, `Decode`, `Record.Source` |
| `aclmap/aclmaptest` | reference access checks for the three models, for tests of a translation |
| `aclmap/examples` | working code for a mover: a tree copy, a bucket round trip, ACL bytes read by the caller |

```mermaid
flowchart LR
    linuxfs["linuxfs"] --> root["aclmap"]
    objmeta["objmeta"] --> root
    idmap["idmap"] --> root
    sidmapresolver["sidmapresolver"] --> root
    sidmapresolver --> sidmap["sidmap<br/>another module"]
    examples["examples"] --> linuxfs
    examples --> objmeta
    root --> posixacl["posixacl"]
    root --> nfs4acl["nfs4acl"]
    root --> ntsd["ntsd"]
```

`aclmaptest` is left out of the picture: it imports the three codecs and nothing else.

Three rules shape this layout:

- **The codec packages are leaves.** Each owns its wire-level types, imports only the standard library and does no I/O. Each can be used by itself.
- **The `Resolver` interface lives in the root**, in the package that uses it. `idmap` and `sidmapresolver` provide implementations.
- **One package reaches outside.** `sidmapresolver` is the only package that imports another module, and no other package of this module imports it, `examples` apart. A program that brings its own resolver compiles none of it.
- **`aclmaptest` does not import the translator.** Its access checks are written from the specifications and share no code with what they check.

There is no command. The library is the product, and what a dry run would print is `aclmap.Tally`.

## Data model

### Two families, three formats

| Format | Family | Shape |
| --- | --- | --- |
| POSIX ACL | entries | up to one entry per user or group, each with `rwx`; an access ACL and, on directories, a default ACL; owner, group and mode are held outside the ACL |
| NFSv4 ACL | ordered entry list | type (allow, deny, audit, alarm), flags, a 32-bit mask and a principal per entry |
| Windows security descriptor | ordered entry list | owner SID, group SID, control flags, a DACL and optionally a SACL, each a list of entries |

The two families are not forced into one type. A POSIX ACL keeps its own type all the way through, because its evaluation rule, its mask and the difference between "no ACL" and "a minimal ACL" do not survive a detour through an entry list. libarchive keeps the families apart for the same reason: "NFSv4 should never mix with POSIX.1e" ([archive_acl.c](https://github.com/libarchive/libarchive/blob/master/libarchive/archive_acl.c)).

NFSv4 ACLs and Windows DACLs do share one internal form inside the translator: an ordered list of entries with a type, the inheritance flags, a mask in the bit layout both use, and a principal. That list is not part of the API.

### Types

- **`posixacl.ACL`**, **`nfs4acl.ACL`**, **`ntsd.SD`**: one value type per format, each in its codec package, with entries a caller can read and build.
- **`Principal`**: a small comparable value. A namespace (special, Unix, SID, NFSv4 name), a kind (user, group, unknown), and an id or a name. It can be compared with `==` and used as a map key.
- **`Source`** and **`Result`**: plain structs of bytes and numbers, described above. The translator's API speaks bytes, not parsed ACLs, so that a repeated ACL is never parsed twice.

Each format has one canonical serialisation: POSIX entries in the kernel's sorted order, NFSv4 entries in their own order, which is significant, and descriptors with their parts in one fixed order. The encoders always write it.

### What the bytes look like

**POSIX ACL** (`system.posix_acl_access`, `system.posix_acl_default`): a little-endian 32-bit version, 2, then 8 bytes per entry: tag, permissions, id. The size is always `4 + 8n`. This value was read from a file on ext4, Linux 6.8, and is split into entries here:

```text
$ getfacl -n report.txt                $ getfattr -n system.posix_acl_access -e hex report.txt
user::rw-
user:1001:r--                          02 00 00 00                version 2
group::r--                             01 00 06 00 ff ff ff ff    owner         rw-
group:2001:r--                         02 00 04 00 e9 03 00 00    user 1001     r--
mask::r--                              04 00 04 00 ff ff ff ff    owning group  r--
other::---                             08 00 04 00 d1 07 00 00    group 2001    r--
                                       10 00 04 00 ff ff ff ff    mask          r--
                                       20 00 00 00 ff ff ff ff    other         ---
```

A file with no ACL has no such attribute at all (`ENODATA`). That is the normal state of most files, and it is not the same thing as a three-entry ACL.

**NFSv4 ACL** (`system.nfs4_acl`): XDR, every word big-endian and 32 bits wide. A count, then per entry: type, flags, mask, length of the principal, and the principal as UTF-8 padded to a multiple of four bytes. `system.nfs4_dacl` puts one flag word in front. The entry `A::OWNER@:rwatTnNcCy` alone is 24 bytes after the count:

```text
00 00 00 01    one entry
00 00 00 00    type: allow
00 00 00 00    flags: none
00 16 01 9f    mask
00 00 00 06    principal is 6 bytes
4f 57 4e 45 52 40 00 00    "OWNER@" and padding
```

**Windows security descriptor**, self-relative form: a 20-byte header (revision, control flags and four offsets), then the owner SID, the group SID, the SACL and the DACL in any order. The decoder follows the offsets; the encoder always writes one fixed order. SDDL is its text form: `O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;;0x1200a9;;;WD)` is a 100-byte descriptor with two entries.

## Codecs

One shape for all three packages:

```go
func Decode(v *T, src []byte) error               // reuses the slices already in v
func Append(dst []byte, v *T) ([]byte, error)     // appends the canonical bytes
```

Parsing security descriptors and ACLs is where other projects have had memory-safety bugs, so the bounds rules are fixed and tested:

- Every count is checked against the bytes that remain before anything is allocated.
- Every offset and size is checked against the buffer.
- Hard caps: 15 SID sub-authorities, 64 KiB per value, a count no larger than the remaining bytes can hold.
- Malformed input returns the package's `ErrInvalid` and never panics.
- One fuzz target per decoder and per text parser.

Per package:

- **`posixacl`**: the version 2 attribute value. An ACL with no entries is "no ACL". `Valid` applies the kernel's rules and `Sort` its order. `EquivMode` reports whether an ACL says nothing beyond a mode, `Mode` gives the mode it stands for, and `FromMode` the ACL of a mode. `Parse` and `Format` read and write the text of `getfacl`.
- **`nfs4acl`**: `Decode` for the plain entry array and `DecodeFlagged` for the 4.1 form with its leading flag word; the special principals, `name@domain` strings and numeric strings; `Parse` and `String` for the text of `nfs4_getfacl`.
- **`ntsd`**: descriptors with their parts in any order on input; allow, deny, audit and alarm entries with their SIDs, and the object and callback types with their extra data kept as bytes; SIDs in binary and string form; `ParseSDDL` and `SDDL`; `MapGeneric` for the generic rights.

`posixacl` was compared with the Linux kernel (values the kernel returns, values it accepts, the text `getfacl` prints) and `ntsd` with Samba's own codec, where Samba's Python bindings are installed.

## Naming the two ends

A model in the abstract is not enough to translate for, because servers differ in what they keep and in how they read it. So each end of a translation is named by a **`System`**: a model and the few facts about the place that change the bytes.

| System | Model | For |
| --- | --- | --- |
| `POSIX` | POSIX ACL | local Linux file systems, NFSv3 |
| `NFSv4` | NFSv4 ACL without flags | servers that keep NFSv4 ACLs, through the `acl` attribute (`system.nfs4_acl`) |
| `NFSv41` | NFSv4 ACL with the flag word | the same, through the `dacl` attribute (`system.nfs4_dacl`) |
| `LinuxNFSServer` | NFSv4 ACL, read and written the way that server means it | the Linux NFS server, which keeps POSIX ACLs |
| `SMB` | self-relative security descriptor | NTFS and SMB servers that keep descriptors |
| `AnySystem` | whatever each source names | `From` only: sources that arrive labelled, as records from a bucket do |

A `System` is a small comparable struct, so two of them can be compared with `==` and printed. Two of its fields adjust how identities are written: `NumericIDs` writes uids and gids as NFSv4 numeric strings, and `UnixSIDs` writes a uid or gid that has no SID as Samba's `S-1-22` form.

```go
tr, err := aclmap.New(aclmap.Config{
	From:      aclmap.SMB,   // where the ACLs are read
	To:        aclmap.NFSv4, // where they are written
	Resolver:  ids,
	Policy:    aclmap.Policy{},
	CacheSize: 0, // 0 is the default size; a negative number turns the cache off
})
```

Three rules keep the naming honest:

- **Nothing is guessed from bytes.** The three formats could be told apart by their first bytes most of the time, and the library does not try. An ACL is read as what the caller said it is, or the call fails.
- **A source may say where it is from, and is held to it.** `Source.System` left empty means the translator's `From`. A source that names another system fails with `ErrUnsupported`: a translator made for NFSv4 that is handed a descriptor says so instead of misreading it. A translator made with `From: AnySystem` takes every source and requires each to name its system.
- **A result says what it is for.** `Result.System` is the translator's `To`, and `Mount.Write` of `linuxfs` refuses a result made for another system than the mount's.

Who names the system depends on who read the ACL:

| The ACL was read by | The system comes from |
| --- | --- |
| `linuxfs` | `Mount.System()`, which `Probe` found out where the mount shows it, and `Declare` was told where it does not (an NFSv4 mount) |
| the mover's own client (SMB, NFS, Windows) | the mover, which knows what it asked for: a descriptor is `SMB`, the `acl` attribute `NFSv4`, the `dacl` attribute `NFSv41` |
| `objmeta` | the record, which was labelled when the object was written |

## Translation

The rules are in [translation.md](translation.md). This section covers the machinery around them.

**`Policy`** is a plain struct, because the same settings apply to every call. Its zero value is the default: never wider.

```go
type Policy struct {
	Compatible  bool   // POSIX group entries in the order the Linux NFS server writes
	Widen       Widen  // named opt-ins: WidenImplicit, WidenChildren, WidenWindowsOpen
	Require     Level  // fail what ends below this level
	SpecialBits bool   // carry set-user-id, and set-group-id and sticky of files
}
```

**The three paths** inside `Translate`:

| Source | Destination | Path |
| --- | --- | --- |
| POSIX ACL, or only a mode | NFSv4, Windows | the POSIX class order rebuilt with allow and deny entries |
| NFSv4, Windows | POSIX ACL | each POSIX entry gets what the source certainly gives its requesters |
| NFSv4 | Windows, and back | entry by entry: same bits, same flags, principals mapped |

A source from a server that keeps POSIX ACLs (`LinuxNFSServer` as `From`) is first taken back to the POSIX ACL behind it and then follows the first row. A destination of that kind (`LinuxNFSServer` as `To`) is reached through a POSIX ACL as well.

Rules that hold for every pair:

- **Same model on both sides means no translation.** The canonical bytes pass through and identities are not remapped.
- **The mode is derived.** It is computed from the translated ACL by the destination's own rule and returned with the result.
- **Trivial results are flagged.** When the translated ACL says nothing beyond the mode, `Result.Trivial` is set.
- **Nothing is truncated.** A result that exceeds a destination limit fails with `ErrTooLarge`. Cutting an allow entry narrows access and cutting a deny entry widens it, so neither is done.
- **Context beyond the entries counts.** A sticky directory and an ACL read from a server that keeps POSIX ACLs mean something different from what their entries say, and both are translated for what they mean.

## Identity

An ACL that is translated correctly but names the wrong principals is wrong, so the translator never guesses.

```go
// Resolve stores the answer for in[i] in out[i]. A principal with no
// mapping is not an error: its Mapping stays zero. An error means the
// service could not be asked.
type Resolver interface {
	Resolve(ctx context.Context, to Namespace, in []Principal, out []Mapping) error
}
```

Order for one principal:

1. it is already in the destination's namespace: taken as it is;
2. its value encodes an id (`S-1-22-1-<uid>`, `S-1-5-88-1-<uid>`, an NFSv4 numeric string): decoded;
3. the destination system says `NumericIDs`: the id is written as a number;
4. the caller's resolver;
5. the destination system says `UnixSIDs`: the `S-1-22` SID for what the resolver did not map;
6. otherwise it has no mapping, and the rule for the entry decides: an allow is left out and reported, a deny fails the translation.

- **One batch per ACL.** The resolver gets every principal of one ACL in a single call, each question once. On the way to Windows it is asked back about the SIDs it answered with (see the next point but one): once for ids and once for NFSv4 names, about each SID once in each, and the second call leaves out what the first found. Counted over generated ACLs, one translation calls the resolver once or twice, three times on the way to Windows, and four times from a Linux NFS server to Windows, whose entries are first read with ids. Because each distinct ACL is translated once, that is also per distinct ACL.
- **"No mapping" and "could not ask" are different answers.** The second fails the translation with `ErrUnavailable`, and that failure is never cached.
- **Answers are checked.** An answer has to name one user or one group. The wrong namespace, a user where a group was asked for, a SID that spells out a gid as the answer for a user (`S-1-22-2-<gid>`) or the reverse, a malformed SID or name, a role (`EVERYONE@`, `S-1-1-0`, `S-1-3-4` and the like) and the id that means "no id" (4294967295) all count as no mapping. A resolver that answered "everyone" for a user would otherwise turn that user's entry into an entry for everybody.
- **A SID is asked about twice**, once as a user and once as a group, because a SID does not say which it is. Windows lets a group own a file, and Samba can give one SID a uid and a gid. An entry for such a SID is written for the user, for the group, or for both, and the owner of a descriptor that is a group gets, as a group, the rights Windows gives an owner.
- **A SID that is a user and a group at once** is no answer for a user. Samba gives a group a uid beside its gid so that the group can own files, and an entry written for the SID of that uid would reach every member of the group. So an answer of the other kind than was asked for counts as no mapping, and for every user the resolver is asked the other way round whether the SID is also a group. It is asked for an id and for an NFSv4 name both, whichever of the two the source had: a group can be known by its gid alone, or by its name alone. What comes back counts only when it names a group. For a group it is asked only when the answer did not say what the SID is. A SID that spells out an id is one principal's by its form and is not asked about. The entry of such a principal is treated as unmapped and reported as `principal-ambiguous`; when it owns the object the translation fails with `ErrUnmappable`. At a destination with `UnixSIDs` the entry is written for the SID that stands for the id, and an owner still stops the translation. A resolver therefore says what kind of principal a SID is where it knows, and asked about a SID as a group it answers only where the SID is a group.
- **Two principals of one ACL never share a name.** If the resolver gives two different principals the same name at the destination, the destination could not tell them apart, and an entry meant for one would also decide for the other. Neither gets the name: their entries are treated as unmapped and reported as `principal-ambiguous`. An answer that is not used for another reason still counts as having given its name, so the name does not stay with whichever of the two happened to pass. When the owner or the owning group is one of them, the translation fails with `ErrUnmappable`. Principals of different namespaces with one answer (a uid and the NFSv4 name of the same user) are one identity and are not a clash; a user and a group with one name are.
- **Nothing is made up.** The library never puts `nobody`, 65534 or S-1-0-0 in the place of a principal it cannot map. Every principal of a result is one the source named, the resolver's answer for one, or a special principal.

- **A user and her private group are one requester.** Hosts that give every user a group of their own, with the number of the uid and that user as its one member, have one SID for the two; SSSD presents users that way where a domain has private groups. Read by the rule above, that is a SID with two faces, and nothing owned by `alice:alice` could be named at a Windows destination. So an answer can say that a group is a private group (`Mapping.PrivateGroup`). The group then shares the SID of its user: the owning group of a file is written and read back as that SID, and an entry of a Windows ACL for the SID becomes an entry for the user and not a second one for the group. The word is taken only for an answer about a group, two private groups never share one SID, and a private group never shares one with a group that is not. The resolver vouches for the group having one member, and the translator cannot check it. Where the group has more, the others are reached neither by what its entries give nor by what they deny: they lose the first and escape the second, which can be more than they had at the source, and no report says so. The reports are worded for any membership, so on such a host a report can name a loss for a requester that cannot exist there.

Package `sidmapresolver` answers from the identity service of the host. It turns a `sidmap.Resolver` (SSSD or winbind) into a `Resolver`: a uid or a gid on the way to SIDs, a SID on the way to ids, and no NFSv4 names. A stopped service is an error (`ErrUnavailable`), never a missing user. A SID that the service calls a uid and a gid at once is a user with a private group under `WithPrivateGroups`, which is how SSSD means it, and only where the service also gives that gid the same SID; `WithKindOf` takes the caller's word for hosts where it can be a group's; without either it has two faces. It keeps no state: wrap the `sidmap.Resolver` in `sidmap.WithCache`.

Package `idmap` has four resolvers: `Table`, a fixed set of identities that `ParseTable` reads from text; `Func`, an adapter for a function that maps one principal at a time; `Chain`, which asks several in order; and `Cache`, which remembers answers, the "no mapping" ones too, and never an error. A table is for tests, for mappings that are fixed, and for the accounts a directory does not know, such as root: `idmap.Chain{sidmapresolver.New(ids), table}`.

## Cache and the per-file path

Translation is a pure function of the source bytes, the system they are from, whether the object is a directory, the destination, the policy, and the mode and owner where the pair of models uses them. A `Translator` is made for one destination and one policy, so the cache key holds the rest.

- **Lookup**: a 64-bit hash of the key finds the entry and a comparison of the bytes confirms it, so a hash collision cannot hand one ACL the translation of another.
- **On a hit**: no parsing, no allocation and no lock. The first two are asserted with `testing.AllocsPerRun`, so a regression fails the tests. A lookup also writes to nothing that another worker reads, so workers do not slow each other down: on the 8-core machine this was measured on, eight workers did 7.7 times the lookups of one (`BenchmarkTranslateHitParallel`). The bytes of the result are shared with the cache and must not be modified.
- **The key holds what the result can depend on.** The owner and group are part of it wherever they can matter: a Windows destination, an NFSv4 source on its way to anything but a server that keeps NFSv4 ACLs, a source from a Linux NFS server, and a POSIX ACL that names any user or group, since an entry for the id of the owner is the owner's and that cannot be seen without looking. The permission bits of the mode are part of it only for a source that is nothing but a mode and for a source from a Linux NFS server; the special bits always are. Two files that differ in anything else share an entry.
- **Owner and group are added per file.** The owner and group a result names are not kept in the cache. They are filled in for each answer, so two files that share an entry still get their own.
- **One translation per ACL.** Workers that ask for the same new ACL at the same time wait for one of them. A worker stops waiting when its own context ends, and a resolver that panics takes down its own caller only.
- **Failures are remembered too**, except `ErrUnavailable` and a cancelled context, which say nothing about the ACL.
- **Bounded.** `Config.CacheSize` sets the number of distinct ACLs held (65,536 when left at 0; a negative number turns the cache off). When the cache is full, the entry that has been there longest goes. Only adding an entry and dropping one take a lock, which is once per distinct ACL. `Translator.Stats` gives hits, misses, evictions and entries.

## Linux endpoint

On Linux every ACL is an extended attribute, so `linuxfs` reads and writes raw bytes with `fgetxattr` and `fsetxattr`. A `Mount` stands for one mounted file system: what it keeps and in which attribute.

`Probe` finds that out from two things, and from nothing else: the file system type that `fstatfs` reports, and which ACL attribute the mount answers to. It goes by the answers, not by kernel or server versions.

| File system type | Attributes asked for, in this order | The first that answers makes it |
| --- | --- | --- |
| NFS (`0x6969`, the same for every version) | `system.nfs4_dacl`, `system.nfs4_acl`, `system.posix_acl_access` | an NFSv4 mount for the first two, for which `Probe` returns `linuxfs.ErrDeclare`; `POSIX` for the third |
| cifs and smb3 (`0xFF534D42`, `0xFE534D42`) | `system.cifs_ntsd`, `system.cifs_acl` | `SMB` |
| anything else | `system.posix_acl_access` | `POSIX` |

An attribute "answers" when reading it gives a value, `ENODATA`, or a refusal of permission; `EOPNOTSUPP` means the file system does not have it. A mount that has none of them keeps no ACLs, which is remembered and is not an error: `Read` then returns the mode alone. An SMB mount is the exception. Its modes are made by the client from its mount options, so one that shows no security descriptor has nothing to read, and `Probe` refuses it with `ErrUnsupported`.

- **NFSv3 and NFSv4 are told apart by the attribute.** Both report the same file system type. An NFSv4 mount has the NFSv4 attributes and no POSIX ACL attribute; an NFSv3 mount carries POSIX ACLs through its side protocol and has no NFSv4 attribute.
- **What a client cannot see is not guessed.** A server that keeps POSIX ACLs and shows them as NFSv4 ACLs, as the Linux NFS server does, answers like any other NFSv4 server, and an ACL written for the one can give more than it should on the other. So `Probe` returns no mount for an NFSv4 mount, and the mover names the server with `Declare`: `aclmap.NFSv4` or `aclmap.NFSv41` for a server that keeps NFSv4 ACLs, `aclmap.LinuxNFSServer` for one that keeps POSIX ACLs. `Declare` asks the mount one question, whether it has the attribute of the system it was told, and fails if it has not. It refuses every system that `New` would refuse.
- **What a mount hides is not seen.** An NFSv3 mount made with `noacl` shows only modes. `HasACLs` is false and `Read` returns the mode alone, whose group bits are the mask of an ACL that cannot be read.
- **By descriptor only.** `Read`, `ReadACL` and `Write` take an open file descriptor; there is no path API, so an ACL cannot be read from or written through a symbolic link.
- **One read, no size probe.** `Read` does one `fstat` and reads the ACL into the caller's buffer of `linuxfs.BufferSize` bytes, which holds the largest value twice: an access ACL and a default ACL. On NFS and cifs a size probe would be a second round trip. `ReadACL` is the same without the `fstat`, for a mover that has the file's status already.
- **No ACL is not an error.** `ENODATA` gives a source with no bytes, which the translator reads as "the mode is all there is".
- **An object of another file system is refused.** A mount below the tree answers to other attributes, or to none. On a mount with ACLs, an object that does not know the attribute of the mount (`EOPNOTSUPP`) fails with `linuxfs.ErrOtherFileSystem`; read as "no ACL", its mode would pass for all it has. A `Write` that meets such an object changes nothing on an SMB mount. Elsewhere it sets the mode to the owner's bits, which opens nothing, and its error says that what this closes on a file system the `Mount` was not made for cannot be known. On a mount without ACLs `Read` and `Write` compare the device of the object with the one `Probe` saw. Two file systems that keep the same kind of ACL look alike, so a mover keeps each `Mount` to the mount it was made on.
- **`Write` leaves exactly the ACL of the result.** It writes the ACL even when the result is trivial, removes the default ACL of a directory when the result has none, and makes the special bits of the object those of the result, with one `fchmod` before the ACL where they differ. That `fchmod` carries the owner's permission bits only: the group bits of `Result.Mode` are the mask, which can be more than the owning group gets, and they arrive with the ACL.
- **`Write` checks what it is given.** A result made for another system than the mount's is refused with `ErrUnsupported` before anything is written: a POSIX ACL does not go into `system.nfs4_acl`, and a result made for a server that keeps NFSv4 ACLs does not go to a mount declared as a Linux NFS server. One `fstat` says what the object is, and a result made for a file is not written to a directory, nor the reverse.
- **`Write` checks what it did.** Linux drops the set-group-id bit without an error when the caller is not in the group of the object. A result that carries special bits is looked at again, and a bit that did not stay is `linuxfs.ErrModeNotKept`.
- **`Write` fails closed.** When it fails after it has changed the object, it leaves the object closed to everyone but its owner, and the error says what it did. On a POSIX file system, and on one without ACLs, that is an `fchmod` to the owner's bits, and for a directory with POSIX ACLs a default ACL for the owner alone as well, so that what is created in it afterwards does not inherit the ACL the directory had; if that second step fails, the error says that too. On an NFSv4 mount it is an ACL of one entry for the owner, since a server may keep named entries through a `chmod`, and one entry leaves a directory nothing to hand down. If the server refuses that entry too, the `fchmod` is all that is left. The error then claims "closed" only for a file on a server that keeps POSIX ACLs; of a directory it says that the directory itself is closed and that whatever it hands down to new objects, from before the write or from the result, is not taken away, because no call that is left does that. On an SMB mount one call sets the whole descriptor. After a refusal the object has the descriptor it had. After any other failure, such as a connection that broke, it has the old one or the new one, and the error says that it is not known which.
- **No error calls an object closed that may not be.** A file system may keep no mode per file: FAT takes an `fchmod`, returns no error where it is mounted to stay quiet, and goes on showing what its mount options make. So wherever `Write` closes an object by its mode, it looks at the mode afterwards. An object that still shows a bit for group or others fails with `linuxfs.ErrModeNotKept`, with the mode it shows and the word that it is as open as its mount makes it, because nothing `Write` could do closes it. When the look itself fails, the error says that how the object was left is not known.
- **The owner is the mover's.** `Write` does not change the owner or the group on a POSIX or NFSv4 mount. On an SMB mount the descriptor carries both, and `system.cifs_ntsd` sets them with the entries. Kernels before Linux 5.6 have `system.cifs_acl` in its place, which sets the entries and leaves owner and group as the mount made them; `Mount.Attribute` says which one a mount has. `WriteEntries` writes through `system.cifs_acl` on every kernel, for a mover whose account may not give files away: the server is asked to set the entries and nothing else.

### A plan, by path

`Mount` and `Translator` are the parts. A `Plan` puts them together for a program that has paths and wants one call per file:

```go
plan, err := linuxfs.NewPlan(aclmap.Config{From: aclmap.NFSv4, To: aclmap.POSIX, Resolver: ids})
res, err := plan.Copy(ctx, srcPath, dstPath)   // Read, then Apply
```

- **A path is looked up once, and nothing is opened.** The plan takes an `O_PATH` descriptor with `O_NOFOLLOW`. That is a handle on the file and not an open of it: no read permission is needed, an NFSv4 server sees no OPEN and no CLOSE, a pipe does not block and a device is not touched. Everything after that goes through the handle, by its name under `/proc/self/fd`, so the object that was looked at is the object that is read or written. A symbolic link, a pipe, a socket or a device is `linuxfs.ErrNotFileOrDir`.
- **The ends are named, then checked.** The plan keeps a `Mount` for every file system it comes to, found by device number and separately for each end. The first object of a file system is asked whether it has the kind of ACL the plan names for that end; if not, the call fails with `aclmap.ErrUnsupported` and says what to name. A file system without ACLs passes as `aclmap.POSIX` with modes alone.
- **`Apply` refuses before it changes.** It translates first. Then it looks at the copy: a file for a file, a directory for a directory, a result that fits the mount. Only then does it change the owner, and only where the copy has another one; after a change it looks again, because Linux clears the set-id bits on a change of owner. Then it writes as `Mount.Write` does. Where the owner cannot be changed the error is `linuxfs.ErrOwner`, and the copy keeps the ACL it had.
- **The calls.** At the source: the lookup, `fstat`, one `getxattr`, `close`. At the destination: the lookup, `fstat`, one `setxattr`, `close`, and `fchownat` with a second `fstat` where the owner differs. A directory with POSIX ACLs has two attributes at each end.
- **A bucket is an end.** With `To: aclmap.AnySystem` a plan reads and does not apply, and what it reads goes into object metadata with `objmeta`. With `From: aclmap.AnySystem` it applies sources that each name their own system, and does not read.

A plan needs `/proc`. It trusts the directories above the last part of a path, as every call that takes a path does.

## Object metadata

No network calls. `Encode` adds key/value pairs to the map the mover passes to its own upload; `Decode` reads the map the mover got back from a download or a head request. `Options` picks the dialect, the size limit and the prefix of sidecar keys. When an ACL does not fit, `Encode` returns a `Sidecar`: a key and a body for the mover to store as an object of its own. When the metadata the object already has leaves no room even for the reference to it, `Encode` fails with `ErrNoRoom` and writes nothing. An object that carries no permissions at all gives `ErrNoRecord` when a source is asked for.

| What | When | Where |
| --- | --- | --- |
| owner, group and mode | always, for a POSIX or NFSv4 source | the key names other tools read on that store |
| the ACL as it was read | when it fits | one more key |
| a reference to the ACL | when it does not | one more key; the ACL is stored once per distinct ACL as an object of its own, named by its SHA-256 |

| Dialect | Owner, group, mode keys | Mode form | Limit used |
| --- | --- | --- | --- |
| `S3` | `file-owner`, `file-group`, `file-permissions` | seven octal digits, with the file type | 2,000 bytes, with the `x-amz-meta-` prefixes counted |
| `GCS` | `goog-reserved-posix-uid`, `-gid`, `-mode` | three octal digits | 8,192 bytes |
| `AzureBlob` | `posix_owner`, `posix_group`, `permissions` | decimal `st_mode` | 8,000 bytes |

- **The source is recorded, not a translation.** What goes into the bucket is the ACL as it was read, labelled with the system it was read from. It is translated when the data lands on a file system, for that file system.
- **The origin is written down, not worked out.** `Encode` refuses a source that does not name its system. `Decode` gives the label back in `Source.System`, and a translator made with `From: AnySystem` goes by it, so one translator restores a bucket that was filled from SMB shares, NFSv4 servers and local disks alike. An object that carries only the store's own keys for owner, group and mode, as other tools write them, is read as a mode and nothing more.
- **Everything read back is untrusted.** Whoever can write an object can write its metadata, and the record is not signed. Every value is checked for form and length, a sidecar must match its digest, a record is read only in the dialect it was written in, and the ACL itself goes through the same decoder as one read from a file system. A mode key that can be read two ways is not read: in the `AzureBlob` spelling a decimal number without a file type, such as `700`, may be octal digits typed by hand, and is refused. The set-user-id bit and the set-group-id bit of a file come back only when both sides asked for them, and never from the store's keys alone.
- **The mode in the keys is safe by itself.** Tools that know no ACLs apply the three keys and nothing else. The mode `stat` shows for a file with an ACL has the mask where the group bits are, so applied alone it would give the owning group more than it had. For such a file the keys show the bits of the owner entry only, and the record keeps the real mode. An NFSv4 ACL that only allows to `OWNER@`, `GROUP@` and `EVERYONE@` shows the mode its entries come to, never more than the mode of the source; any other NFSv4 ACL shows what its entries give the owner for certain. The entries are read where they stand: nothing is translated when a record is written. Two special bits are held back where a key would say more than the source did: the set-group-id bit of a file that ran with its group (the source had `x` for the group) whose key shows no `x` for the group, whether `Encode` worked the key out or took it from a `Baseline`, and, in the `GCS` spelling, whose three digits have no place for the sticky bit, the write bits of group and others on a sticky directory. `ModeOnly` returns what the keys show.
- **A changed object is noticed.** When the owner, group or mode keys no longer say what they said when the record was written, and the record holds more than the keys do (an ACL, or other values than the keys showed), the record is stale and `Source` fails with `ErrStale`. The mover then decides: the keys as they are now (`ModeOnly`), or the record as it was written (clear `Stale` and call `Source`). A record that holds only what the keys have no place for, such as "this is a directory with the set-group-id bit", is not stale: the changed key counts, and the directory keeps its two bits.
- **A descriptor has no mode to show.** For a security descriptor the three keys are written only when the mover gives them. `BaselineFor` makes them from a translation of the descriptor for a POSIX file system.
- **The native grants of an object store are ignored.** They name cloud accounts, not file identities.

## Applying the result

`Mount.Write` of `linuxfs` writes the ACL and, where the result carries special bits, the mode. The rest is the mover's, in this order. `Plan.Apply` does the last two steps before the times itself, owner and then ACL; creating the object and writing its data stay with the mover.

```mermaid
flowchart LR
    c["create"] --> d["data"] --> o["owner<br/>and group"] --> a["Write:<br/>mode bits, ACL"] --> t["times"]
```

- Work on the descriptor that was used to create the object. Never open by path again to apply metadata.
- Create with access that lets the mover finish. A restrictive ACL at creation can lock the mover out of its own file.
- Set the owner before the ACL. Changing the owner can clear set-user-id and set-group-id. `Result.UID` and `Result.GID` say who it is for every POSIX or NFSv4 destination: the ACL says "the owner" and means that one. An object that cannot get that owner should not get the ACL. Where a result names no owner or no group, the id is 4294967295, which `chown` leaves alone, and never 0.
- Never `chmod` after the ACL: the file system rewrites the ACL to fit the mode.
- Finish directories after their children, deepest first, so that a restrictive ACL cannot lock the mover out.
- Write every object's full ACL. Nothing relies on the destination handing entries down from a parent.

## Reports

```go
type Loss struct {
	Effect Effect    // Exact, Stricter, Wider, Lost
	Reason Reason
	Entry  int       // position in the source ACL, from 1; 0 for the ACL as a whole
	Who    Principal
	Rights uint32    // the rights concerned
}

type Report struct {
	Level  Level     // Widened, Conservative, Equivalent, Lossless
	Losses []Loss
}
```

A line prints as `stricter bits-narrowed entry=3 who=group:eng@example.com rights=wa`. The reasons: `ace-dropped`, `bits-narrowed`, `principal-unmapped`, `principal-ambiguous`, `principal-substituted`, `flag-not-representable`, `type-not-representable`, `right-not-representable`, `mask-not-preserved`, `inheritance-narrowed`, `entries-manufactured`, `order-not-canonical`, `implicit-right`, `groups-not-additive`, `sticky-not-preserved`, `special-bits-not-carried`, `generic-rights-unmapped`, `open-rights-missing`, `open-rights-added`.

`Tally` counts the outcomes of a run: objects per level, per reason and per distinct ACL, and failures per kind of error. A dry run is the mover's scan feeding `Translate` and `Tally` without writing anything.

## Errors

Sentinel errors, checked with `errors.Is`:

| Error | Meaning |
| --- | --- |
| `ErrInvalid` | a malformed ACL, or a source that lacks what the destination needs |
| `ErrUnsupported` | a system the library does not know, a source from another system than the translator was made for, or a result that is not for this mount |
| `ErrUnmappable` | a principal has no mapping or shares its name with another, and leaving its entry out would give somebody more |
| `ErrNotRepresentable` | the destination cannot say it without widening, or `Policy.Require` is not met |
| `ErrTooLarge` | the result exceeds a destination limit |
| `ErrUnavailable` | the resolver could not be asked |

A translation whose context ended returns the error of that context instead.

## Verification

The guarantee is "never wider", so the tests are built around checking exactly that.

- **Reference evaluators**, one per model, each written from its specification: [acl(5)](https://man7.org/linux/man-pages/man5/acl.5.html), [RFC 8881 section 6.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1) and MS-DTYP section 2.5.3.2. They are deliberately naive and share no code with the translator. The POSIX one was compared with the decisions of the Linux kernel, with real opens as real uids, and the Windows one with Samba's access check. The kernel comparison needs root and runs in a container; without root it is skipped.
- **Property tests**: for a generated source ACL S and its translation D, every requester of a generated universe and every set of measured rights, "D allows" implies "S allows". Both directions when the level says equivalent. The universe has the owner, members of every combination of the groups an ACL names, named users, and someone who is none of them.
- **Small-scope enumeration**: every POSIX ACL over a small set of users and groups, through every destination.
- **Children**: a file and a directory created in a translated directory, directly and below directories created there, compared in the same way with what they inherit on both sides. Where a side keeps POSIX ACLs, the new object is made with every creation mode that gives the group all it gives others: `aclmaptest.Created` builds the ACL such an object gets from a default ACL and a mode, by the rule of acl(5), and was compared with what the running kernel makes of the same pair on real directories.
- **Identities**: resolvers that leave principals out, that give two principals one name, that give a SID a uid and a gid, and that answer with roles or malformed names. Each is compared with a resolver that gives no answer at all for the same principals: the two must agree.
- **Worked cases**: [testdata/cases.md](../testdata/cases.md) holds translations written out in full, each checked on every run.
- **Codec tests**: byte-exact round trips on values from real systems, and the encoder never emits what the decoder rejects.
- **Fuzzing** of every decoder and text parser, of `Translate` and of `objmeta.Decode`.
- **The Linux NFS server**: a transcription of its two mapping routines was compared with the library on a million generated ACLs in each direction. The transcription follows GPL code and is not in this repository, so that comparison cannot be rerun from here.
- **Real files**: `linuxfs` writes ACLs to a local file system and reads them back through the kernel and through `getfacl`. The `examples` package copies a tree and sends files through a bucket kept in a directory, and compares the permissions that arrive.
- **Planted faults**: single edits that break one rule each were applied to copies of the code, by the reviewers and by the authors, and the tests run against every copy. Where a copy passed, a test was added, or the edit was found to change nothing a caller can see, or it is a limit written down in the README. This is a record of what was done and not a check that runs with the tests: the list of edits is not in this repository.
- **Independent review**: reviewers with no part in writing the code looked for results wider than their sources, most of them also by breaking one rule at a time to see whether a test notices. Each defect they found in the code has a test now, or is listed as a limit. The answers to the last review have not been reviewed.

Not done: nothing has run against a live NFSv4 server, SMB server, Windows host or object store. The NFS and cifs paths of `linuxfs` are tested against a model of what those mounts answer.

## Cost

No published measurement was found that isolates the cost of ACL preservation, so the budget is set in **operations per file**, which can be counted exactly.

| Endpoint | Reading | Writing |
| --- | --- | --- |
| Local Linux file system | `fstat` and 1 `fgetxattr`, 2 for a directory | `fstat` and 1 `fsetxattr`, 2 for a directory. When the result carries special bits: 1 `fstat` more, and 1 `fchmod` when the object does not have them yet |
| NFSv4 mount | `fstat` and 1 `fgetxattr` | `fstat` and 1 `fsetxattr`; the same two more for special bits |
| cifs mount | `fstat` and 1 `fgetxattr` | `fstat` and 1 `fsetxattr` |
| Object store | 0: the record arrives with the object. One more request per distinct ACL when it is a sidecar | 0: the record rides on the upload. One more request per distinct ACL when it is a sidecar |

Giving the object its owner is one more call, made by the mover before `Write`.

In the process, per file: one hash over the raw source bytes, one lookup and one byte comparison. Decoding, identity mapping, translation and encoding run once per distinct ACL. Neither `linuxfs` nor a cache hit allocates.

## Designed, not built

These parts of the design have no code yet.

- **Direct SMB endpoint.** A narrow interface (query and set security on a name) that an adapter implements with a Go SMB2 client. Open, query and close travel as one compound request; asking with a 64 KiB buffer removes the retry for large descriptors.
- **Windows endpoint.** `NtQuerySecurityObject` and `NtSetSecurityObject` on a handle opened with backup semantics. Never `SetNamedSecurityInfo`, which propagates to the children of the object on every call.
- **The side copy.** When a translation ends below lossless, the original can travel with the data in a `user.` attribute, to be trusted on the way back only while a digest of the destination ACL still matches. Object metadata already carries the original.
- **Plan and audit runs.** A dry run that reports per distinct ACL, and a read-back after the copy that compares decisions, not bytes.
- **Adapters in nested modules**: an SMB2 client, a lookup of SIDs over an SMB session. Nested, so that importing the core pulls in none of them.
- **More systems**: Samba on POSIX ACLs, ZFS, ONTAP, OneFS, Azure Files, ADLS. Each differs in what it keeps.
- **Audit and alarm entries** between models, and remapping identities when both ends use the same model.

## Open questions

- **A deny that covers rights the destination grants by construction.** A Windows deny entry made with the "Full control" box includes reading attributes and reading the ACL, which POSIX always grants. The default fails such objects on a POSIX destination; `WidenImplicit` proceeds and reports them. Whether that default is right needs counts from real trees.
- **The owner's right to the ACL on NFSv4 servers.** The translator takes it that the owner of an object may always read and change its ACL, as ZFS does. A server that goes strictly by the entries would be stricter than the translator assumes in one corner. This needs a check against real servers.
- **Sticky directories on NFSv4 servers.** The entries written for one rely on the server applying the sticky bit as RFC 8881 describes. Not measured on any server.
- **OWNER RIGHTS that only new objects inherit.** The translator and its reference check take it that such an entry leaves the owner's standing right to read and change the ACL of the directory itself, as Samba's access check has it. Not checked on Windows.
- **Generic rights in a stored entry.** MS-DTYP has the access check ignore them, and a server that maps them when it checks cannot be ruled out. They are read the careful way round: an allow gives nothing by them, and a deny takes away everything they stand for. Both are reported. What each server really does is not measured.
- **A SID of unknown kind.** A SID with no mapping is read as a group, the careful choice. A resolver that can say "this is a user, and it has no uid" would allow less loss.
- **A uid and a gid with one SID, on the way to Windows.** Samba can map one SID to both. Coming from Windows this is handled: the SID's entries are written for the user and for the group. Going to Windows, the two POSIX principals get one name, which the library reports as ambiguous and leaves out, or refuses when the owner is one of them. A user and her private group are the one pair that is carried, on the word of the resolver. For the others, merging them when their entries agree would lose less. Until then, for data on Samba, the descriptor Samba keeps is the better source than the POSIX ACL it derives.
- **Who owns a new object.** The checks of inheritance take it that a new object is owned by the user who creates it. Windows can make a group the owner (for members of Administrators, by policy). What members of that group may then do to the new object is outside what an ACL says, and outside what the translation is checked for.
- **`Everyone` and anonymous sessions.** Windows leaves anonymous logons out of `Everyone` by default; `EVERYONE@` and POSIX "other" include whoever the server lets in. The translation treats the three as the same set.
- **Overflow for destinations with small limits**: ADLS Gen2 with 28 usable entries, XFS v4 with 25.
- **Deny elimination by group membership.** Samba removes deny entries using a snapshot of current group membership. It depends on data the library does not have and can drift wider when membership changes, so it is not used. Whether to offer it behind a caller-supplied membership function is open.
- **Which Go SMB2 client to build the adapter on**, and a batch call in `sidmap`.
- **Licences of test data.** The library is under the MIT licence. The reference implementations are GPL, so the mapping code is written from the specifications and the IETF drafts, with the kernel and Samba as references for behaviour, not as code to port. No test file is copied from those projects; whether any could be is open.

If you have an answer or a preference for any of these, open an issue.
