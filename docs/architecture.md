# aclmap architecture

How the library is meant to be built. This is a design, not a description of existing code: nothing here is implemented yet. Points that are not decided are collected under [Open questions](#open-questions). The translation rules themselves are in [translation.md](translation.md).

- [Scope](#scope)
- [The path of one ACL](#the-path-of-one-acl)
- [Packages](#packages)
- [Data model](#data-model)
- [Codecs](#codecs)
- [Translation](#translation)
- [Identity](#identity)
- [Cache and the per-file path](#cache-and-the-per-file-path)
- [Endpoints](#endpoints)
- [Applying the result](#applying-the-result)
- [Lossless return: the side copy](#lossless-return-the-side-copy)
- [Reports: loss, plan and audit](#reports-loss-plan-and-audit)
- [Errors](#errors)
- [Verification](#verification)
- [Performance model](#performance-model)
- [Open questions](#open-questions)

## Scope

The library does three jobs and nothing else:

1. **Read** the source's security information at the lowest cost the endpoint allows.
2. **Translate** it for the destination under a stated guarantee, with a report of every loss.
3. **Write** it at the lowest cost.

The mover calls it once per object, from its own workers, with its own descriptors.

| Stays with the mover | Done by aclmap |
| --- | --- |
| Tree walk, scheduling, retries | Reading and writing ACL bytes on a descriptor or handle it is given |
| Opening and creating files | Decoding and encoding the three formats |
| Copying data | Translating between models |
| Concurrency | Mapping identities, through a resolver the caller supplies |
| The object-store client | Building and parsing the metadata that carries an ACL on an object |
| The job database | The loss report, the dry run and the audit |

Constraints the design holds itself to:

- **Pure Go.** It builds with `CGO_ENABLED=0`.
- **Few dependencies.** The packages that do no I/O import only the standard library. The operating-system endpoints import `golang.org/x/sys`. Anything that needs a third-party client (an SMB client, an LSA client, `sidmap`) lives in a nested module, so importing the core pulls in none of it.
- **No goroutines of its own.** Every call is synchronous and runs on the caller's worker.
- **No paths.** Endpoints take an open descriptor or handle.

## The path of one ACL

```mermaid
flowchart TD
    get["endpoint.Get(fd)<br/>raw bytes, mode, uid, gid"] --> triv{"nothing beyond<br/>the mode?"}
    triv -- yes --> skip["Result: trivial<br/>skip or clear the ACL"]
    triv -- no --> look{"raw bytes<br/>seen before?"}
    look -- yes --> hit["cached Result<br/>no parsing, no allocation"]
    look -- no --> dec["decode (codec)<br/>map principals (Resolver)<br/>translate (Profile, Policy)"]
    dec --> ok{"level reached<br/>meets Policy.Require?"}
    ok -- no --> fail["error:<br/>ErrNotRepresentable"]
    ok -- yes --> enc["encode (codec)<br/>store in the cache"]
    enc --> set["endpoint.Set(fd, result)<br/>or objmeta.Encode"]
    hit --> set
```

Three values cross the API:

- **`Source`**: what an endpoint read. The model, the raw bytes, whether the object is a directory, and the mode, uid and gid from the mover's own `stat`. Nothing in it is parsed until a cache miss.
- **`Result`**: what to write. The destination bytes, the mode to set before them, whether the ACL is trivial (nothing beyond the mode, so the write can be skipped), whether an existing ACL has to be cleared, the level reached, the report, and the origin (model and digest of the source).
- **`Report`**: the level and the list of losses. One immutable report per distinct source ACL, shared by every file that has that ACL.

## Packages

| Package | Module | Imports | Job |
| --- | --- | --- | --- |
| `aclmap` | root | standard library | model types, `Translator`, `Policy`, `Profile`, `Report`, the `Resolver` interface, the table of well-known principals, the cache, sentinel errors |
| `aclmap/posixacl` | root | standard library | POSIX ACL attribute codec, `getfacl` text form, validity, mode equivalence |
| `aclmap/nfs4acl` | root | standard library | NFSv4 XDR codec (`acl`, `dacl`, `sacl`), the nfs4-acl-tools text form |
| `aclmap/ntsd` | root | standard library | self-relative security descriptor and SID codec, SDDL |
| `aclmap/idmap` | root | standard library | resolver implementations: static tables, offline algorithmic rules, chaining, cache, pre-resolution |
| `aclmap/linuxfs` | root | `golang.org/x/sys/unix` | Linux endpoints by file descriptor: local file systems, NFS and cifs mounts, mount detection, probes |
| `aclmap/winfs` | root | `golang.org/x/sys/windows` | Windows endpoint by handle |
| `aclmap/smbacl` | root | standard library | direct-SMB endpoint logic behind a narrow interface; no SMB client inside |
| `aclmap/objmeta` | root | standard library | object-metadata carrier: produces and consumes key/value maps; no network calls |
| `aclmap/aclmaptest` | root | standard library | fakes, generators and the three reference evaluators, for embedders' tests |
| `aclmap/cmd/aclmap` | root | through `linuxfs` | small diagnostic command: dump, convert, plan, verify |
| `aclmap/sidmapresolver` | nested | `sidmap` | adapter from `sidmap.Resolver` to `aclmap.Resolver` |
| `aclmap/smbacl/gosmb2` | nested | one Go SMB2 client | adapter that implements the `smbacl` interfaces |
| `aclmap/lsaresolver` | nested | an LSARPC client | SID and name lookup over an SMB session |

```mermaid
flowchart LR
    cmd["cmd/aclmap"] --> linuxfs["linuxfs"]
    gosmb2["smbacl/gosmb2<br/>(nested module)"] --> smbacl["smbacl"]
    sidmapresolver["sidmapresolver<br/>(nested module)"] --> root["aclmap"]
    lsaresolver["lsaresolver<br/>(nested module)"] --> root
    linuxfs --> root
    winfs["winfs"] --> root
    smbacl --> root
    objmeta["objmeta"] --> root
    idmap["idmap"] --> root
    aclmaptest["aclmaptest"] --> root
    root --> posixacl["posixacl"]
    root --> nfs4acl["nfs4acl"]
    root --> ntsd["ntsd"]
```

Two rules shape this layout:

- **The codec packages are leaves.** Each owns its wire-level types, imports only the standard library and does no I/O. The root package converts between those types and the canonical form. Putting the root types into codec signatures would be an import cycle, since the translator calls the codecs.
- **The `Resolver` interface lives in the root**, in the package that uses it. `idmap`, `sidmapresolver` and `lsaresolver` provide implementations.

## Data model

### Two families, three formats

| Format | Family | Shape |
| --- | --- | --- |
| POSIX ACL | entries | up to one entry per user or group, each with `rwx`; an access ACL and, on directories, a default ACL; owner, group and mode are held outside the ACL |
| NFSv4 ACL | ordered ACE list | type (allow, deny, audit, alarm), flags, a 32-bit mask and a principal per entry |
| Windows security descriptor | ordered ACE list | owner SID, group SID, control flags, a DACL and optionally a SACL, each a list of ACEs |

The two families are not forced into one type. A POSIX ACL keeps its own type because its evaluation rule, its mask and the difference between "no ACL" and "a minimal ACL" do not survive a detour through an ACE list. libarchive keeps the families apart for the same reason: "NFSv4 should never mix with POSIX.1e" ([archive_acl.c](https://github.com/libarchive/libarchive/blob/master/libarchive/archive_acl.c)).

### Types

- **`Principal`**: a small comparable value with a class (well-known, synthetic, directory, unrepresentable), a kind (user, group, both, unknown), a namespace (SID, uid, gid, NFSv4 name, special who) and the value. Numeric ids are stored inline and strings are interned, so an ACE is a fixed-size struct and comparing two principals is one word.
- **`ACE`**, for the NFSv4 and Windows family: type, flags, 32-bit mask, principal, plus the raw trailing bytes of ACE types the library does not interpret, so they are written back unchanged.
- **`ACL`**, the canonical form: owner, group, control flags (protected, auto-inherited and defaulted, each for the DACL and the SACL; present; a null DACL as an explicit flag), the access ACE list, a separate audit ACE list, and the revision byte as read. Flag and mask bits the library does not know are kept verbatim.
- **`PosixACL`**: access entries, default entries, "has an access ACL" and "has a default ACL" as explicit states, the mode with its special bits, owner uid and gid.
- **`Origin`**, on every decoded value: model, variant (for example `nfs4_acl` versus `nfs4_dacl`), a SHA-256 digest of the canonical re-serialisation, and optionally the bytes. Returning to the origin model writes the original back instead of translating twice.

Each model has one canonical serialisation for hashing and comparison: descriptors re-serialised in one fixed component order, POSIX entries in the kernel's sorted order, NFSv4 ACEs in their own order, which is significant.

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

**NFSv4 ACL** (`system.nfs4_acl`): XDR, every word big-endian and 32 bits wide. A count, then per ACE: type, flags, mask, length of the principal, and the principal as UTF-8 padded to a multiple of four bytes. `system.nfs4_dacl` and `system.nfs4_sacl` put one flag word in front. The ACE `A::OWNER@:rwatTnNcCy` alone is 24 bytes after the count:

```text
00 00 00 01    one ACE
00 00 00 00    type: allow
00 00 00 00    flags: none
00 16 01 9f    mask
00 00 00 06    principal is 6 bytes
4f 57 4e 45 52 40 00 00    "OWNER@" and padding
```

**Windows security descriptor**, self-relative form: a 20-byte header (revision, control flags and four offsets), then the owner SID, the group SID, the SACL and the DACL in any order. Decoders follow the offsets; the encoder always writes one fixed order. SDDL is its text form: `O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;;0x1200a9;;;WD)` is a 100-byte descriptor with two ACEs.

## Codecs

One shape for all three packages:

```go
func Decode(v *T, src []byte) error               // reuses the slices already in v
func Append(dst []byte, v *T) ([]byte, error)     // no allocation when dst has room
```

Parsing security descriptors and ACLs is where other projects have had memory-safety bugs, so the bounds rules are written down before the code:

- Every count is checked against the bytes that remain before anything is allocated.
- Every offset and size is checked against the buffer.
- Hard caps: 15 SID sub-authorities, 64 KiB per ACL, an ACE count no larger than the remaining bytes can hold.
- Output size is computed from the output, never from the input.
- Malformed input returns `ErrInvalid` and never panics.
- One fuzz target per decoder and per text parser.

Per package:

- **`posixacl`**: the version 2 attribute value. A header-only value is "no ACL". The validity and ordering rules are the kernel's. The encoder always emits sorted order. `EquivMode` reports whether an ACL says nothing beyond a mode. The `getfacl` text form in and out.
- **`nfs4acl`**: the plain ACE array and the 4.1 form with its leading flag word; the special principals, `name@domain` strings and numeric strings; the nfs4-acl-tools text form in and out.
- **`ntsd`**: self-relative descriptors with components in any order on input; allow, deny, audit and alarm ACEs parsed; object, callback, label and other types kept as raw ACEs; SID binary and string forms; SDDL in and out.

## Translation

The rules are in [translation.md](translation.md). This section covers the machinery around them.

**`Profile`** describes what a destination keeps. A model in the abstract is not enough, because servers differ: the Linux NFS server accepts only the part of NFSv4 that fits in a POSIX ACL, Samba keeps a descriptor verbatim only with certain modules, and some services keep no ACL at all. A profile records:

- the model and variant to write;
- the ACE types and flags the destination accepts, and whether it can store deny entries, audit entries and unknown principals;
- entry and byte limits;
- the form of principals: SID, uid and gid, `name@domain`, numeric string;
- the rights the model grants by construction, which no ACL can withhold;
- the form of a trivial ACL on that system, and which rights count as `w`.

Built-in profiles cover the common systems. Endpoint probes fill in or correct a profile at run time.

**`Policy`** is a plain struct, because the same settings apply to every call. Its zero value is the default: conservative, nothing widened, no fallbacks.

```go
type Policy struct {
	Require       Level     // fail objects that end below this level
	Compatible    bool      // reproduce the destination's own reference mapping
	Emitter       Emitter   // MinimalDeny (default) or ComplementaryDeny
	Owner         Unmapped  // Fail (default) or UseFallback
	Allow         Unmapped  // KeepRawElseDrop (default), Drop, Fail
	Deny          Unmapped  // KeepRawElseFail (default), Fail
	FallbackUser  Principal
	FallbackGroup Principal
	Audit         bool      // carry audit ACEs
	SpecialBits   bool      // restore setuid, setgid, sticky
	Widen         Widen     // named opt-ins, a bit set; empty by default
	SideCopy      SideCopy  // Auto (default), Always, Never
}
```

Rules that hold for every pair:

- **Same model on both sides means no translation.** Principals are remapped if the two ends do not share an identity namespace; otherwise the canonical bytes pass through.
- **The mode is derived data.** It is computed from the translated ACL by the destination's own rule and returned with the result, so the mover sets it before the ACL.
- **Trivial ACLs are detected on both sides.** On the source, a test on the raw bytes. On the destination, per profile: is the result what this system would synthesise from the mode alone? A trivial result means "skip the ACL write", plus "clear what is there" when the destination object can already hold an ACL from its parent or from an earlier run.
- **Nothing is truncated silently.** A result that exceeds the profile's limit returns `ErrTooLarge`. Cutting an allow entry narrows access and cutting a deny entry widens it, so neither is done without being asked.

## Identity

Resolution order for a principal:

1. the table of well-known principals (`EVERYONE@` and Everyone, and so on);
2. synthetic values that encode an id (`S-1-22-1-<uid>`, `S-1-5-88-1-<uid>`, NFSv4 numeric strings);
3. the caller's static table;
4. the cache;
5. offline algorithmic rules;
6. live resolvers, in batches where the backend allows;
7. the policy for what is left.

```go
// Resolve fills out[i] for in[i]. A principal that cannot be mapped gets a
// Status, not an error. The error return means the backend could not be asked
// at all; that result is never cached.
type Resolver interface {
	Resolve(ctx context.Context, to Namespace, in []Principal, out []Mapping) error
}
```

- **Batch-first, with a status per item**: mapped, well-known, synthetic, unknown, unrepresentable. "Unknown" and "the directory service is down" are different answers and are never confused. `sidmap` already makes this distinction with `ErrNotFound` and `ErrUnavailable`.
- **Built-in backends**: static tables (reading rsync `--usermap` and `--groupmap` syntax, idmapd `[Static]` and CSV), Samba's `idmap_rid` rule and its inverse, `idmap_autorid` given a dump of the range table, and SSSD's algorithmic rule for a single domain.
- **Resolved ahead of the copy.** The dry run collects the distinct principals of a tree, `Preresolve` looks them up once, and the resolved mapping can be exported as a static table so that a later incremental run gives the same answers. The per-file path never waits on a directory service.
- **Cache**: positive and negative entries, bounded, with duplicate concurrent lookups collapsed. A generation number changes when the mapping changes and is part of the translation cache key.
- **Nothing is squashed silently.** An unmapped owner or group fails unless a fallback was configured and validated before the copy starts. An unmapped allow entry is kept raw where the destination stores unknown principals, otherwise dropped and recorded. An unmapped deny entry is kept raw or fails the object. Capability, logon, label and service SIDs are "not representable elsewhere", not failed lookups.

## Cache and the per-file path

Translation is a pure function of the source bytes, whether the object is a directory, the owner, group and mode where the result depends on them, the destination profile, the policy and the identity-mapping generation.

- **Key**: a 64-bit hash of those inputs. A hit is confirmed by comparing the raw source bytes.
- **Value**: the destination bytes ready to write, the mode, the trivial and clear flags, the level, the shared report and the origin digest.
- **On a hit**: no allocation and no parsing. The result's bytes alias cache memory and are read-only by contract. This is asserted in ordinary tests with `testing.AllocsPerRun`, so a regression fails CI.
- **Before hashing**: a missing attribute on a POSIX source is trivial at once; an NFSv4 or descriptor source runs the trivial test on the bytes.
- **Owner and group are kept out of the key where possible.** A descriptor that differs only in its owner would otherwise be a new entry, so the DACL part is hashed and cached by itself and the owner and group are patched into the output per file.
- **Bounded, with a constant-cost miss.** Adverse trees exist: home directories, per-file explicit entries. The cache is sharded to keep lock contention low, and its counters (hits, misses, distinct values, evictions) feed the reports.
- **Safe for concurrent use.** A miss for the same key is computed once.

A fast non-cryptographic hash serves the in-memory cache. SHA-256 is used only for digests that are persisted.

## Endpoints

### Linux: `linuxfs`

On Linux every ACL is exposed as an extended attribute, so the endpoint reads and writes raw bytes with `fgetxattr` and `fsetxattr` and never starts `getfacl`, `setfacl` or any other program.

| Mount | Attribute | Carries |
| --- | --- | --- |
| Local file system, NFSv3 | `system.posix_acl_access`, `system.posix_acl_default` | POSIX ACL |
| NFSv4 | `system.nfs4_dacl`, falling back to `system.nfs4_acl`; `system.nfs4_sacl` for audit | NFSv4 ACL |
| cifs | `system.smb3_ntsd`, falling back to `system.cifs_ntsd` and `system.cifs_acl` | Windows security descriptor |

- **By descriptor only.** `Get`, `Set` and `Clear` take an open file descriptor; there is no path API. Applying metadata by path is a symlink race. ACLs are never applied to symbolic links.
- **Detect the file system once per mount**, from the `fstatfs` magic number and `/proc/self/mountinfo`, cached by device number.
- **Probe features instead of checking kernel versions.** The endpoint asks which attribute names answer and remembers the result for the mount. "No ACL support here" is remembered too, after which nothing more is attempted on that mount. An optional write probe in a scratch file the mover designates finds out what the server really keeps and corrects the profile.
- **One read into a 64 KiB buffer, no size probe.** 64 KiB is the limit for an attribute value, for an NFSv4 ACL through the Linux client and for a descriptor. On NFS and cifs a size probe is a second full round trip.
- **cifs**: read on the descriptor the mover already has open for reading, which costs one round trip where a read by path costs three.
- **NFSv4**: a zero-length set is invalid, so "clear" means writing the trivial ACL. Any `stat` the mover needs is done before the ACL write, because the write invalidates the client's caches.
- **Errors become sentinels.** `ENODATA` is "no ACL visible", `EOPNOTSUPP` is `ErrUnsupported`, and permission errors carry a hint about the capability that is missing.

### Direct SMB: `smbacl`

The package defines the narrow interface it needs, and an adapter module implements it with one Go SMB2 client.

```go
type Share interface {
	QuerySecurity(ctx context.Context, name string, info uint32, buf []byte) ([]byte, error)
	SetSecurity(ctx context.Context, name string, info uint32, sd []byte) error
}
```

- **One compound request per operation**: open, query or set, close, sent together. A batch call for the names of one directory is an optional extension.
- **Always ask with a 64 KiB output buffer**, which removes the retry for large descriptors.
- **Owner, group and DACL by default.** The SACL needs a privilege and is asked for only after a per-session probe.
- **Share probe, once**: write a test descriptor (an explicit deny, an inherit-only entry, a SID that resolves nowhere, the protected and auto-inherited bits), read it back, and classify the share as verbatim, lossy or partial. The answer becomes the destination profile.
- **The control flags are kept alive on a set**: the protected or unprotected bits are passed according to the descriptor.

### Windows: `winfs`

- Works on handles the mover opened with backup semantics and the access rights the operation needs.
- Uses `NtQuerySecurityObject` and `NtSetSecurityObject` on the open handle. It never uses `SetNamedSecurityInfo`, which propagates to the object's children on each call.
- Privileges are process state, so they are enabled only through an explicit helper that reports which were granted. The fidelity that can be reached follows from the answer: setting an owner needs the restore privilege, the SACL needs the security privilege.

### Object stores: `objmeta`

No network calls. `Encode` adds key/value pairs to the map the mover passes to its own upload; `Decode` reads the map the mover got back from a download or a head request.

| Layer | When | What is stored |
| --- | --- | --- |
| 1 | always | owner, group and mode, under the key names most tools read on that store |
| 2 | when it fits | the full ACL record inline in one more key |
| 3 | otherwise | a digest key on the object; the record is stored once per distinct ACL as a separate object under a reserved prefix |
| 4 | opt-in | a manifest per prefix, for stores with no usable metadata |

- S3 allows 2 KB of user metadata per object in total, which is why layer 3 exists.
- Everything read back is untrusted input: bounds are checked, special bits are dropped unless asked for, ownership is applied only on request, and ids pass through the caller's mapping.
- The native grants of an object store are ignored by default. They name cloud accounts, not file identities.

## Applying the result

The rules a mover has to follow around the library's calls. The Linux endpoint provides a helper that does them in order.

```mermaid
flowchart LR
    c["create<br/>with open access"] --> d["data"] --> o["owner<br/>and group"] --> m["mode and<br/>special bits"] --> a["ACL"] --> s["side copy"] --> t["times"]
```

- Operate on the descriptor or handle that was used to create the object. Never re-open by path to apply metadata, and never follow symbolic links.
- Create with access that lets the mover finish. A restrictive ACL at creation can lock the mover out of its own file.
- Never `chmod` after the ACL. If the mode still differs after the ACL was set, that is reported.
- Changing the owner can take away the mover's own access and can clear setuid and setgid, so the owner is set first and the special bits are checked afterwards.
- Directories are finalised after their children, deepest first, so that a restrictive ACL cannot lock the mover out.
- Every object gets its full ACL written explicitly, inherited entries included. Nothing relies on the destination propagating from a parent.
- When the source has no ACL and the destination object has one, it is cleared.

## Lossless return: the side copy

When a translation ends below lossless, the original can travel with the data.

- **Content**: the canonical source bytes, or only their digest when a shared table holds the bytes, plus a digest of the destination ACL as written.
- **Trust rule**: on the way back the side copy is used only if that digest still matches the ACL now on the object. If someone changed the ACL at the destination, the side copy is ignored and the present ACL is translated. Samba's `vfs_acl_xattr` works the same way.
- **Carriers**: on an object store, the metadata record itself. On a local Linux file system, one `user.` attribute. On a network file system, the same attribute at the price of one more round trip per file. Or nothing at the destination at all: the mover stores the origin digest per file in its own job database and the library hands over each distinct original once.
- **Default**: written when the level reached is below lossless, on object stores and local file systems; off on network file systems unless the caller turns it on.

## Reports: loss, plan and audit

```go
type Loss struct {
	Reason Reason    // AceDropped, BitsNarrowed, PrincipalUnmapped, FlagNotRepresentable, ...
	Effect Effect    // Exact, Stricter, Wider, Lost
	ACE    int       // index in the source ACL; -1 for the ACL as a whole
	Who    Principal
	Bits   uint32    // rights affected
}

type Report struct {
	Level  Level
	Losses []Loss
}
```

Reason codes: ACE dropped, bits narrowed, principal unmapped, principal substituted, flag not representable, ACE type not representable, mask not preserved, inheritance narrowed, entries manufactured, order not canonical, implicit right at destination, value side-recorded, destination limit. Each has a stable text name for machine-readable output.

- **During the copy**: a tally counts files per report and per reason and prints one summary line, with detail for exceptions only. Reporting per file would slow small-file transfers.
- **Plan (dry run)**: the mover feeds the source ACLs during its scan. The library translates each distinct ACL once, resolves each distinct principal once, and reports per distinct ACL the level, the losses and the number of files, plus unmapped principals with counts, entry types that will be dropped, and the number of distinct ACLs with the expected cache hit rate.
- **Audit (after the copy)**, in rising cost: results collected during the copy; sampled read-back; full read-back, which is one read per file and a hash comparison with the expected value from the cache. Comparison is made in canonical form or through the evaluators, never on raw bytes or SDDL text, because servers reorder entries and rewrite flags. Equal, stricter and wider are reported separately; only wider is a security finding.
- **Incremental runs**: the origin digest is what the mover stores per file. Comparing it on the next run detects an ACL-only change without trusting timestamps.

## Errors

Sentinel errors, checked with `errors.Is`:

| Error | Meaning |
| --- | --- |
| `ErrInvalid` | malformed ACL |
| `ErrUnsupported` | no ACL support at this endpoint; wraps `errors.ErrUnsupported` |
| `ErrUnmappable` | a principal cannot be mapped and the policy says to fail |
| `ErrNotRepresentable` | the required level cannot be reached |
| `ErrTooLarge` | the ACL exceeds the destination limit |
| `ErrUnavailable` | a resolver or endpoint could not be reached |

## Verification

The guarantee is "never wider", so the tests are built around checking exactly that.

- **Three reference evaluators**, one per model, each a direct transcription of its specification: [acl(5)](https://man7.org/linux/man-pages/man5/acl.5.html), [RFC 8881 section 6.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1) and MS-DTYP section 2.5.3.2. They are deliberately naive and separate from production code.
- **Property tests**: for a generated source ACL S, its translation D, every requester t in a generated universe and every right r of the destination model, "D allows t to do r" implies "S allows t to do r". Both directions when the report says equivalent. Byte equality after the return trip when it says lossless. The universe always includes the owner, a member of the owning group who is not the owner, the owner who is also in a denied group, a named user who is also in a named group, a user in two groups with conflicting entries, and everyone else.
- **Exhaustive small-scope enumeration**: every POSIX ACL with two named users and two named groups, and every NFSv4 or Windows ACL of up to three ACEs over five principals and three rights, through every translation.
- **Codec tests**: byte-exact round trips on values captured from real systems; decode, encode, decode is a fixed point; the encoder never emits what the decoder rejects.
- **Fuzzing** of every decoder and text parser: no panic, bounded memory, bounded time on any input.
- **Differential tests against real implementations**: the Linux NFS server for POSIX and NFSv4 in both directions; Samba for descriptors and POSIX ACLs; the kernel as the POSIX oracle, with real opens as real uids; Windows `AuthzAccessCheck` as the descriptor oracle. The assertions are that the output is accepted by the real system, that it is never wider than the source, and that where it is stricter than the reference the difference is explained by a named fixture. Never byte equality with a reference.
- **Apply-side tests**: a symbolic link swapped in between create and set; a restrictive ACL on a directory with children still to write; a stale ACL at the destination.

| Tier | Environment | What it proves |
| --- | --- | --- |
| every commit, no privileges | unit, property, enumeration and fuzz-regression tests | codecs and translation logic |
| every commit, Linux with sudo | loopback ext4, XFS and btrfs with ACLs; real test uids | POSIX read and write paths; the kernel as oracle |
| every commit or nightly | the Linux NFS server exporting a loopback file system, mounted over NFSv4 on localhost | the NFSv4 attribute path; differential against the server |
| nightly | Samba in a container, reached through a cifs mount and through the direct SMB adapter | descriptor paths both ways; differential against Samba |
| nightly, Windows | NTFS, the native calls, Authz | the Windows endpoint; the descriptor oracle |
| nightly, FreeBSD | ZFS with NFSv4 ACLs | native NFSv4 ACL semantics |
| manual, before releases | NAS simulators; real object stores | vendor behaviour |

Known holes: no upstream Linux file system stores NFSv4 ACLs natively, so that model is tested on FreeBSD and through Samba's module. Vendor NAS behaviour is tested by hand only. macOS is not covered.

## Performance model

No published measurement was found that isolates the cost of ACL preservation, and no study counts how many distinct ACLs real trees hold. The budgets are therefore set in **operations per file**, which can be counted exactly, and every time or throughput figure is left to the project's own benchmarks.

| Endpoint | Reading the source | Writing the destination |
| --- | --- | --- |
| Local Linux file system | 1 `fgetxattr` on the mover's descriptor, 2 for a directory | 1 `fsetxattr`, 2 for a directory with a default ACL; 0 when the result is trivial and there is nothing to clear |
| NFSv4 kernel mount | 1 `fgetxattr`: one more round trip when the ACL is not in the client's cache | 1 `fsetxattr`: one more round trip |
| cifs mount | 1 `fgetxattr` on the descriptor open for reading: one more round trip | 1 `fsetxattr`: three more round trips, because the kernel opens by path |
| Direct SMB | 1 compound request per file, or 1 per batch of names | 1 set on the open handle, or 1 compound request |
| Windows | 1 query on the open handle | 1 set on the open handle |
| Object store | 0: the record arrives with the object; one more request per distinct ACL when the record is a pointer | 0: the record rides on the upload; one more request per distinct ACL when the record is a pointer |

In the process, per file: on a cache hit one hash over the raw source bytes, one lookup and one byte comparison. Decoding, identity mapping, translation and encoding run once per distinct ACL.

On by default:

- memoised translation keyed by the raw source bytes;
- the trivial-ACL short-circuit on both sides;
- no size probe;
- the mover's descriptor reused;
- one probe per mount or share, remembered;
- identities resolved ahead of the copy;
- byte-identical output for identical input, so destinations that store each distinct ACL once keep doing so;
- changed-ACL detection by digest on incremental runs.

Opt-in, because each has a way to go wrong:

- **Skipping writes that inheritance would make redundant.** No existing tool does this and there is no field experience with it.
- **Security at create time** (the security descriptor carried on the SMB create request). It saves the one write, but servers ignore it for names that already exist and send nothing back to say so.
- **The side copy on network file systems**: one more round trip per file.
- **Audit entries**: they need a privilege, enlarge every read, and many destinations cannot store them.
- **Read-back after every set**: one more read per file.

Benchmarks: micro-benchmarks for each codec and for the hit and miss paths; a tree generator that controls the number of distinct ACLs; and a macro-benchmark in which the same binary copies the same tree with and without ACL preservation, so that the ACL cost is the difference. The headline metric is added round trips per file, counted exactly from system-call and protocol counters, because it is robust on shared CI hardware where wall time is not.

## Open questions

- **POSIX ACLs whose group entries do not nest.** Which placement of deny entries loses least while never widening. To be settled with the exhaustive enumeration.
- **A deny that covers rights the destination grants by construction.** A Windows deny entry made with the "Full control" box includes reading attributes and reading the ACL, which POSIX always grants. The current default fails such objects on a POSIX destination. The alternative is to proceed and report those bits. This needs counts from real trees.
- **Whether the canonical form carries file masks**, as richacl did, to hold a POSIX mask inside the ACE form.
- **A null DACL on NFSv4 and POSIX destinations**, and how `OWNER@` and `GROUP@` are best written to Windows. The reference implementations each do it differently.
- **Overflow policy for destinations with small limits**: ADLS Gen2 with 28 usable entries, XFS v4 with 25.
- **Deny elimination by group membership.** Samba removes deny entries using a snapshot of current group membership. It depends on data the library does not have and can drift wider when membership changes, so it is not used; whether to offer it behind a caller-supplied membership function is open.
- **The side-copy record**: attribute name, exact format, and its size on file systems where all of a file's attributes must fit in one block.
- **The in-memory hash and string interning**: to be decided by benchmark.
- **Descriptors on the hit path** when the DACL is cached apart from owner and group: locating the DACL means reading the header offsets, so "no parsing on a hit" needs exact wording there.
- **Whether the root module can avoid `golang.org/x/sys`** by calling the few system calls through the standard `syscall` package.
- **Which Go SMB2 client to build the adapter on.** Two candidates exist; the choice is made after trying both against Samba and Windows.
- **A batch call in `sidmap`** for the adapter.
- **Licences.** The project's own, and those of test data. The reference implementations are GPL, so the mapping code is to be written from the specifications and the IETF drafts, with the kernel and Samba as references for behaviour, not as code to port.

If you have an answer or a preference for any of these, open an issue.
