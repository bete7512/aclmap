# Translation rules

What `aclmap` will do for each pair of permission models, and what each direction loses. This is the part of the design most in need of review: if you know one of these systems well and something here is wrong, please open an issue.

These rules come from the protocol specifications, an expired IETF draft, and the source of the systems that already translate internally: the Linux NFS server, Samba, illumos, Cygwin. Nothing here has been run against a live server yet. One [first check](#a-first-check) was done by enumeration.

- [Words used](#words-used)
- [How each model decides a request](#how-each-model-decides-a-request)
- [The pairs at a glance](#the-pairs-at-a-glance)
- [POSIX to NFSv4](#posix-to-nfsv4)
- [NFSv4 to POSIX](#nfsv4-to-posix)
- [NFSv4 and Windows](#nfsv4-and-windows)
- [POSIX and Windows](#posix-and-windows)
- [Inheritance](#inheritance)
- [Mode bits and trivial ACLs](#mode-bits-and-trivial-acls)
- [A first check](#a-first-check)
- [Reference tables](#reference-tables)
- [Sources](#sources)

## Words used

Every effect of a translation is one of four things:

| Word | Meaning |
| --- | --- |
| **Exact** | the destination makes the same decision as the source |
| **Stricter** | the destination denies something the source allowed |
| **Wider** | the destination allows something the source denied |
| **Lost** | information that does not change a decision today but cannot be recovered, such as the value of a POSIX mask |

A whole translation reaches one of three levels: **lossless** (the original can be given back unchanged), **equivalent** (every decision is exact) or **conservative** (some decisions are stricter, none is wider).

**Wider never happens under the default policy.** That is the direction the standards require of servers. The NFSv4 specification says a server "should err in the direction of more restricted access" ([RFC 8881 section 6.2.1.3.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1.3.1)), and the mapping draft says "It is better to return errors than to break any such guarantees" ([draft-ietf-nfsv4-acl-mapping-05](https://www.ietf.org/archive/id/draft-ietf-nfsv4-acl-mapping-05.txt)).

A separate, opt-in **compatible** policy reproduces what the destination's own reference implementation would compute, including the corners where those implementations widen. It exists so that a migration can match what users would get from the server itself, and its report marks every wider item.

## How each model decides a request

The translation problems all come from the difference between these two procedures.

**POSIX ACL** ([acl(5)](https://man7.org/linux/man-pages/man5/acl.5.html)). The first step that matches decides, and nothing after it is looked at:

1. The requester is the owner: the owner entry decides.
2. The requester has a named-user entry: that entry decides, limited by the mask.
3. The requester is in the owning group or in any named group of the ACL: access is granted if **one** of those entries, limited by the mask, contains **all** the rights asked for. Otherwise it is denied.
4. Otherwise the other entry decides.

**NFSv4 ACL** ([RFC 8881 section 6.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1)) and **Windows DACL**. The entries are read in order, and only those whose principal matches the requester count:

1. An allow entry grants the rights it lists that are still undecided.
2. A deny entry that lists a right still undecided ends the check: denied.
3. The check succeeds as soon as every right asked for has been granted. Rights left undecided at the end are denied.

So in POSIX a user's groups are alternatives, while in NFSv4 and Windows they add up. POSIX has no deny entries, but its class order acts like one: an owner entry of `r--` keeps the owner from writing even when the group has `rw-`. And NFSv4 and Windows have rights that POSIX has no entry for at all: who may read or change the ACL, change the owner, delete, or read attributes.

## The pairs at a glance

```mermaid
flowchart LR
    P["POSIX ACL"]
    N["NFSv4 ACL"]
    W["Windows<br/>security descriptor"]
    P <-- "to NFSv4: equivalent*<br/>back: conservative" --> N
    N <-- "equivalent<br/>both ways" --> W
    P <-- "to Windows: equivalent*<br/>back: conservative" --> W
```

\* with one exception, described under [POSIX to NFSv4](#posix-to-nfsv4).

| Direction | Best level | Why |
| --- | --- | --- |
| POSIX to NFSv4 | equivalent, with one exception | deny entries can reproduce the POSIX class order; the exception is a user in several groups asking for several rights |
| NFSv4 to POSIX | conservative | rights beyond `rwx`, the order of deny entries and single-flag inheritance do not fit |
| NFSv4 to Windows, and back | equivalent | same mask bits, entry types and inheritance flags; the losses are in principals and in types only one side has |
| POSIX to Windows | equivalent, with the same exception | as POSIX to NFSv4, plus the question of deny order in Windows tools |
| Windows to POSIX | conservative | the lossiest pair |

Each of these is the best the two models allow. A particular server can keep less, and identity mapping decides whether the names mean anything at the other end.

## POSIX to NFSv4

The only published algorithm is the IETF draft "Mapping Between NFSv4 and Posix Draft ACLs", which expired in 2007 without becoming an RFC ([draft-05](https://www.ietf.org/archive/id/draft-ietf-nfsv4-acl-mapping-05.txt)). The Linux NFS server implements it with the smallest number of deny entries ([nfs4acl.c](https://github.com/torvalds/linux/blob/master/fs/nfsd/nfs4acl.c)).

**Rights.** `r` becomes `READ_DATA`. `w` becomes `WRITE_DATA` and `APPEND_DATA`, plus `DELETE_CHILD` on a directory. `x` becomes `EXECUTE`. Every allow entry also carries `READ_ATTRIBUTES`, `READ_ACL` and `SYNCHRONIZE`, and the owner's carries `WRITE_ATTRIBUTES` and `WRITE_ACL`, because POSIX gives those to everyone and to the owner without any entry.

**Order.** With `eff(e)` as an entry's permissions limited by the mask:

```text
1. OWNER@            deny   what the owner lacks but any later entry grants
                     allow  the owner's permissions
2. each named user   deny   what eff(user) lacks but a group entry or other grants
                     allow  eff(user)
3. GROUP@            allow  eff(owning group)
   each named group  allow  eff(group)
4. GROUP@            deny   what eff(owning group) lacks but other grants
   each named group  deny   what eff(group) lacks but other grants
5. EVERYONE@         allow  the other permissions
```

The deny entries in steps 1 and 2 rebuild the POSIX rule that the first matching class decides. The group denies come after all the group allows "since a user can be in more than one group", as the kernel source puts it. A default ACL goes through the same steps, with the three flags file-inherit, directory-inherit and inherit-only on every entry.

**Example.** No deny entry is needed here, because no later class has more than an earlier one:

```text
user::rw-                 A::OWNER@:rwatTcCy
user:bob:r--              A::bob@example.com:rtcy
group::r--                A::GROUP@:rtcy
group:audit:r--           A:g:audit@example.com:rtcy
mask::r--                 A::EVERYONE@:tcy
other::---
```

**The exception.** The draft names it: "if a requester that is a member of more than one group listed in the ACL requests multiple bits simultaneously, the POSIX algorithm requires all of the bits to be granted simultaneously by one of the group ACEs". NFSv4 adds the groups together instead.

```text
user::rw-                 A::OWNER@:rwatTcCy
group::---                A::GROUP@:tcy
group:eng:r--             A:g:eng@example.com:rtcy
group:qa:-w-              A:g:qa@example.com:watcy
mask::rw-                 A::EVERYONE@:tcy
other::---
```

A user in both eng and qa who opens the file for reading and writing is refused by POSIX, since no single group entry grants both, and allowed by NFSv4. Asking for read alone or write alone gives the same answer on both sides.

**When it is exact.** The exception can only arise when two group entries each grant something the other lacks. When the permission sets of the group entries nest, each containing the next, the translation is exact for every requester. That is a cheap test on the source ACL.

What `aclmap` does:

- **Group sets nest**: the order above. Level: equivalent.
- **Group sets do not nest, default policy**: deny entries are placed between the group entries, which is stricter for users in several groups, and the report says so. The exact placement is an [open question](architecture.md#open-questions).
- **Group sets do not nest, compatible policy**: the order above, as the Linux NFS server emits it, with the wider case reported.

**Lost.** The mask is applied, not kept: its value, and the permissions named entries had before masking, are gone. The draft chose this deliberately: "the added complexity and fragility of such a mapping is not worth the small benefit of preserving the mask information". So is the fact that the source had no ACL at all. A second emitter, in the order illumos uses, pairs every allow with a complementary deny and puts the mask in as deny entries. It is exactly reversible and available as an option for Unix-only destinations. It is not the default, because Windows tools reorder it.

## NFSv4 to POSIX

There is no exact translation in general. The draft states the goal: "this mapping takes an NFSv4 ACL to the unique most permissive POSIX ACL that is no more permissive than the given NFSv4 ACL", and "the server must not accept ACLs that appear to make [a file] more secure than it really is".

**Which ACL an entry goes to.** An entry with neither inherit flag goes to the access ACL. An entry with both file-inherit and directory-inherit goes to the default ACL, and to the access ACL as well unless it is inherit-only.

**The state machine**, as in the Linux NFS server. It runs once for the access ACL and once for the default ACL, and keeps an allowed set and a denied set for the owner, the owning group, other, and each named user and group it meets:

```text
allow(e, m): e.allowed |= m & ~e.denied          the first mention of a right wins
deny(e, m):  e.denied  |= m & ~e.allowed

for each entry, in order, with mask m:
  OWNER@     allow: allow(owner, m)    deny: deny(owner, m)
  user u     allow: allow(u, m)        deny: deny(u, m), then deny the same to the owner
  GROUP@     allow: allow(group, m)    deny: deny(group, m), then deny the same to the owner
                                             and to every named user and named group
  group g    allow: allow(g, m)        deny: deny(g, m), then deny the same to the owner, the
                                             owning group, every named user and named group
  EVERYONE@  allow or deny: applied to all of the above and to other

a user or group met for the first time starts with what EVERYONE@ was allowed so far,
and with what EVERYONE@ or any group was denied so far
```

A deny on a group spreads to everyone who might be in that group, because the POSIX ACL cannot name the intersection.

**Rights on the way out.** `r` is granted when `READ_DATA` is allowed. `w` only when `WRITE_DATA` and `APPEND_DATA` are both allowed, and `DELETE_CHILD` too on a directory. `x` when `EXECUTE` is allowed. In the words of the kernel source, "the mode bit mapping below is pessimistic". The mask is the union of what named users and groups were allowed, so it never takes anything away.

**Example: a partial write right.** The qa group may overwrite but not append. POSIX has one `w` for both, so qa does not get it:

```text
A::OWNER@:rwatTcCy              user::rw-
A:g:eng@example.com:rwatcy      group::r--
A:g:qa@example.com:rwtcy        group:eng:rw-
A::EVERYONE@:rtcy               group:qa:r--
                                mask::rw-
                                other::r--

stricter  entry 3, group qa: WRITE_DATA without APPEND_DATA; w not granted
```

**Example: a deny on a group.** Members of qa may not write, members of eng may. Someone in both may not, because the deny comes first. POSIX cannot say "eng, unless also in qa", so eng loses write:

```text
A::OWNER@:rwatTcCy              user::rw-
D:g:qa@example.com:wa           group::r--
A:g:eng@example.com:rwatcy      group:eng:r--
A::EVERYONE@:rtcy               group:qa:r--
                                mask::r--
                                other::r--

stricter  entry 3, group eng: write and append not granted
```

**Where `aclmap` is stricter than the Linux NFS server.** The server's mapping is safe for the read, write and execute rights, but it widens in two other places, and `aclmap` does not follow it there:

| Source feature | Linux NFS server | aclmap, default policy |
| --- | --- | --- |
| A deny of a right POSIX cannot withhold: `READ_ACL`, `READ_ATTRIBUTES`, `DELETE`, or `WRITE_ACL` for the owner | ignored silently | reported, and the object fails unless the caller opted in |
| An allow entry with only one of file-inherit and directory-inherit | the other flag is turned on, which widens for the other kind of object | the entry loses its inheritance (stricter), reported |
| A deny entry with only one of the two flags | the other flag is turned on (stricter) | the same, reported |
| `NO_PROPAGATE`, `INHERITED_ACE`, audit and alarm entries | the whole ACL is rejected | inheritance narrowed or the flag dropped, and reported. Audit and alarm entries cannot be stored in a POSIX ACL; that is reported too |

**Lost.** Every right outside `rwx` given to or withheld from someone other than the owner; the adding-up of rights across entries of different principals; deny entries that cannot be folded exactly; the ACL flags. Level: conservative. Lossless only with a [side copy](architecture.md#lossless-return-the-side-copy).

## NFSv4 and Windows

This pair is mostly re-encoding. The 14 mask bits, the four entry types and the four inheritance flags have the same values on both sides ([RFC 8881 section 6.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1), [MS-DTYP ACCESS_MASK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7a53f60e-e730-4dfe-bbe9-b21b62eb790b), [MS-DTYP ACE_HEADER](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/628ebb1d-c509-4ea0-a10f-77ef97ca4586)). The [reference tables](#reference-tables) list them.

**The procedure:**

1. Expand generic rights (`GENERIC_READ` and so on) with the file mapping. They cannot be stored on the NFSv4 side.
2. Copy the common mask bits and the four inheritance flags.
3. Move the inherited flag and the two audit flags to their positions on the other side; the values differ.
4. Map the ACL-level flags (protected, auto-inherited, defaulted) to the control bits of the descriptor and back.
5. Map the principals.

**What is not the same:**

- Bits `0x08` and `0x10` have one value and two meanings: NFSv4 named attributes on one side, Windows extended attributes on the other.
- `0x20` on a directory is traverse. Windows users normally hold a privilege that bypasses the traverse check, so directory traverse is not equivalent.
- `SYNCHRONIZE` is not interpreted by an NFSv4 server but matters to Windows opens. Whether to add it is a property of the destination profile.
- `WRITE_RETENTION` and `WRITE_RETENTION_HOLD` exist only in NFSv4.1. `ACCESS_SYSTEM_SECURITY`, `MAXIMUM_ALLOWED` and the generic bits exist only on Windows.
- Object, callback (conditional), mandatory-label and the other Windows-only entry types have no NFSv4 form. An allow-like one is dropped and reported. A deny-like one fails the object or is kept raw.
- A Windows descriptor can have no DACL at all, which grants everything. Going to NFSv4 that becomes an explicit allow-everything entry for `EVERYONE@`, with a report entry.

**Principals:**

| Windows | NFSv4 | Note |
| --- | --- | --- |
| Everyone (S-1-1-0) | `EVERYONE@` | exact |
| CREATOR OWNER, CREATOR GROUP | inherit-only `OWNER@`, `GROUP@` | equivalent only at the moment a child is created |
| the current owner SID, the current group SID | `OWNER@`, `GROUP@` | Windows has no dynamic "current owner". Going to Windows, `OWNER@` becomes the owner SID, plus an inherit-only CREATOR OWNER entry when the entry is inheritable. Exact until ownership changes, and reported for that reason |
| Authenticated Users (S-1-5-11) | `AUTHENTICATED@`, where the destination accepts it | never mapped to `EVERYONE@` by default: that would widen to anonymous users, so it is a named opt-in |
| any other SID | `name@domain` or a numeric string | through the identity layer |

SIDs that encode something else (the `S-1-5-88` SIDs that carry a Unix uid, gid or mode, Samba's `S-1-22` SIDs for unmapped Unix ids) are decoded, never copied as ordinary principals.

**Unmappable principals.** Samba's NFSv4 module drops an entry whose SID cannot be mapped, whatever its type. Dropping an allow entry is safe. Dropping a deny entry widens, so `aclmap` drops and records the first and fails on the second, unless the destination can store the raw value.

## POSIX and Windows

**POSIX to a Windows DACL.** As for NFSv4, with one more constraint: Windows tools expect deny entries before allow entries (the "canonical order"), although the access check itself honours any order.

- When no later class has more than an earlier one, and the group sets nest, an allow-only DACL in canonical order is exact. Plain modes such as `750` and `644` are of this kind.
- Otherwise deny entries are placed where the POSIX class order needs them, as Cygwin does. Cygwin's comment on that order: it "works on all supported versions of Windows. Only the GUIs aren't able (or willing) to deal with that order" ([acl.cc](https://github.com/cygwin/cygwin/blob/main/winsup/cygwin/sec/acl.cc)). The report notes that the DACL is not in canonical order.
- A default ACL becomes inherit-only entries for CREATOR OWNER, CREATOR GROUP and the named principals.
- The sticky bit on a directory limits `DELETE_CHILD` to the owner.
- uids and gids become SIDs through the identity layer.

Lost unless a side record is written: the mask value and the setuid, setgid and sticky bits. Not exact: the same multi-group exception as above.

**A Windows DACL to POSIX.** The lossiest pair. The path is the NFSv4-to-POSIX state machine above, after the re-encoding. What it does not do is as important as what it does:

- Samba maps rights optimistically: any write-class bit is enough for `w`. `aclmap` requires every right that `w` stands for at the destination.
- Samba removes deny entries using a snapshot of current group membership. That depends on data the library does not have, and it can drift wider when membership changes later. It is not used.
- Samba keeps the full descriptor in an extended attribute beside the approximate POSIX ACL and trusts it only while a hash still matches ([vfs_acl_common.c](https://github.com/samba-team/samba/blob/master/source3/modules/vfs_acl_common.c)). `aclmap`'s side copy follows that model.

**Which rights count as `w`.** The reference implementations do not agree:

| Rule | Used by |
| --- | --- |
| any write-class bit is enough | Samba, ksmbd, Cygwin for foreign ACLs |
| `WRITE_DATA` and `APPEND_DATA` together | Microsoft SFU, RFC 8881, the Linux NFS server |
| `WRITE_DATA` alone | ZFS, FreeBSD when computing the mode |
| the full set including `WRITE_EA` and `WRITE_ATTRIBUTES` | the Linux cifs client |

A translator that never widens has to require every write-class right the destination expands `w` into. That is why the rule sits in the destination profile.

## Inheritance

A POSIX default ACL corresponds exactly to entries with both file-inherit and directory-inherit, plus inherit-only when the entry is not also in the access ACL.

| NFSv4 or Windows inheritance | POSIX result |
| --- | --- |
| file-inherit, directory-inherit and inherit-only | default ACL only: exact |
| file-inherit and directory-inherit | access and default ACL: exact |
| file-inherit only, or directory-inherit only | not expressible. Widening to both is wider for an allow and stricter for a deny; dropping the inheritance is the reverse |
| no-propagate | not expressible |
| the inherited flag, protected, auto-inherited | lost unless recorded on the side |

- A default ACL is one complete ACL. Translating a few inheritable entries therefore manufactures owner, group and other default entries, and these are reported.
- CREATOR OWNER, an inheritable `OWNER@` and the default owner entry are equivalent only at the moment a child is created.
- A copy tool sets an explicit ACL on every object and carries the inherited flag and the protected and auto-inherited state. It does not rely on the destination propagating anything from a parent.

## Mode bits and trivial ACLs

- **The mode is computed, not copied.** After a translation the mode is derived from the new ACL by the destination's own rule and applied before the ACL. `chmod` after the ACL is never issued, because what `chmod` does to an existing ACL ranges from masking it to discarding it, depending on the system.
- **A trivial ACL** says nothing beyond the mode. Detecting one means the ACL write can be skipped, which is the main performance lever. The trivial form differs per system in entry order and in which extra rights it carries, so the test belongs to the destination profile.
- **Special bits** (setuid, setgid, sticky) are restored only on request.

## A first check

Before this document was written, the two mapping routines of the Linux NFS server were transcribed and compared, decision by decision, with direct implementations of the two access checks described [above](#how-each-model-decides-a-request). It covers files only, with the read, write, append and execute rights and no inheritance flags.

**POSIX to NFSv4**, every POSIX ACL with up to two named users and up to two named groups: 3,359,232 ACLs. Each was checked for 48 requesters (owner or not, one of the named users or neither, every combination of group membership) and every set of `r`, `w`, `x`.

- No decision was stricter.
- 1,710,720 ACLs were exact for every requester. They are exactly the ACLs whose group permission sets nest.
- The other 1,648,512 had at least one wider decision. Every wider decision was for a requester who is neither the owner nor a named user, belongs to at least two of the ACL's groups, and asks for at least two rights.

A run with up to three named groups gave the same result.

**NFSv4 to POSIX**, allow and deny entries over `OWNER@`, `GROUP@`, `EVERYONE@`, named users and named groups:

| Scope | ACLs | Exact | Stricter somewhere | Wider somewhere |
| --- | --- | --- | --- | --- |
| up to 3 entries, 2 users, 2 groups, write and append as separate rights | 9,305,310 | 2,058,873 | 7,246,437 | 0 |
| up to 4 entries, 1 user, 2 groups, write and append together | 50,386,980 | 15,077,300 | 35,309,680 | 0 |

So on these rights the state machine never grants more than its source, and it is often stricter.

What this does not show: directories, inheritance, the rights beyond read, write, append and execute, where the table [above](#nfsv4-to-posix) lists the known widenings, and the kernel itself, since this was a transcription. The transcription is not part of this repository. The project's own reference evaluators and enumeration tests will repeat and extend the check.

## Reference tables

### Mask bits

| Value | NFSv4 | Windows | Note |
| --- | --- | --- | --- |
| `0x00000001` | READ_DATA / LIST_DIRECTORY | FILE_READ_DATA / FILE_LIST_DIRECTORY | identical |
| `0x00000002` | WRITE_DATA / ADD_FILE | FILE_WRITE_DATA / FILE_ADD_FILE | identical |
| `0x00000004` | APPEND_DATA / ADD_SUBDIRECTORY | FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY | identical |
| `0x00000008` | READ_NAMED_ATTRS | FILE_READ_EA | same bit, different facility |
| `0x00000010` | WRITE_NAMED_ATTRS | FILE_WRITE_EA | same bit, different facility |
| `0x00000020` | EXECUTE | FILE_EXECUTE / FILE_TRAVERSE | traverse is normally bypassed on Windows |
| `0x00000040` | DELETE_CHILD | FILE_DELETE_CHILD | identical |
| `0x00000080` | READ_ATTRIBUTES | FILE_READ_ATTRIBUTES | identical |
| `0x00000100` | WRITE_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | identical |
| `0x00000200` | WRITE_RETENTION | none | NFSv4.1 only |
| `0x00000400` | WRITE_RETENTION_HOLD | none | NFSv4.1 only |
| `0x00010000` | DELETE | DELETE | identical |
| `0x00020000` | READ_ACL | READ_CONTROL | identical |
| `0x00040000` | WRITE_ACL | WRITE_DAC | identical |
| `0x00080000` | WRITE_OWNER | WRITE_OWNER | identical |
| `0x00100000` | SYNCHRONIZE | SYNCHRONIZE | not interpreted by an NFSv4 server |
| `0x01000000` | none | ACCESS_SYSTEM_SECURITY | not allowed in a DACL entry |
| `0x02000000` | none | MAXIMUM_ALLOWED | request only |
| `0x10000000` | none | GENERIC_ALL | expanded before storing |
| `0x20000000` | none | GENERIC_EXECUTE | expanded before storing |
| `0x40000000` | none | GENERIC_WRITE | expanded before storing |
| `0x80000000` | none | GENERIC_READ | expanded before storing |

### Entry types and flags

| Type | NFSv4 | Windows |
| --- | --- | --- |
| 0 | allow | allow |
| 1 | deny | deny |
| 2 | audit | audit, in the SACL |
| 3 | alarm | alarm, reserved |
| `0x04` to `0x13` | none | compound, object, callback, mandatory label, resource attribute, scoped policy |

| Flag | NFSv4 value | Windows value | Translation |
| --- | --- | --- | --- |
| file-inherit (object-inherit) | `0x01` | `0x01` | copy |
| directory-inherit (container-inherit) | `0x02` | `0x02` | copy |
| no-propagate | `0x04` | `0x04` | copy |
| inherit-only | `0x08` | `0x08` | copy |
| successful access (audit) | `0x10` | `0x40` | move |
| failed access (audit) | `0x20` | `0x80` | move |
| identifier is a group | `0x40` | none: the SID's type decides | NFSv4 only |
| inherited | `0x80` | `0x10` | move |

### ACL-level flags

| Meaning | NFSv4.1 ACL flag | Windows control bit, DACL / SACL |
| --- | --- | --- |
| auto-inherited | `0x1` | `0x0400` / `0x0800` |
| protected | `0x2` | `0x1000` / `0x2000` |
| defaulted | `0x4` | `0x0008` / `0x0020` |
| present | none | `0x0004` / `0x0010` |

### Well-known principals

| Meaning | POSIX | NFSv4 | Windows |
| --- | --- | --- | --- |
| current owner | owner entry | `OWNER@` | no exact SID |
| owning group | owning-group entry | `GROUP@` | no exact SID |
| everyone | other entry, approximately: it excludes the owner and the groups | `EVERYONE@` | S-1-1-0 |
| creator owner | owner entry of a default ACL, approximately | none in RFC 8881 | S-1-3-0 |
| creator group | group entry of a default ACL, approximately | none in RFC 8881 | S-1-3-1 |
| authenticated users | none | `AUTHENTICATED@` | S-1-5-11 |
| anonymous | none | `ANONYMOUS@` | S-1-5-7 |
| superuser | uid 0 | no special name | no single SID |
| unknown | 65534 | `nobody` | S-1-0-0; never a silent default |

Only owner, group and everyone exist on all three.

## Sources

- NFSv4.1: [RFC 8881](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1), sections 6.2 to 6.4
- The mapping draft: [draft-ietf-nfsv4-acl-mapping-05](https://www.ietf.org/archive/id/draft-ietf-nfsv4-acl-mapping-05.txt)
- Linux NFS server: [fs/nfsd/nfs4acl.c](https://github.com/torvalds/linux/blob/master/fs/nfsd/nfs4acl.c)
- Samba, NFSv4 ACLs: [nfs4_acls.c](https://github.com/samba-team/samba/blob/master/source3/modules/nfs4_acls.c)
- Samba, POSIX ACLs: [posix_acls.c](https://github.com/samba-team/samba/blob/master/source3/smbd/posix_acls.c)
- illumos: [acl_common.c](https://github.com/illumos/illumos-gate/blob/master/usr/src/common/acl/acl_common.c)
- Cygwin: [acl.cc](https://github.com/cygwin/cygwin/blob/main/winsup/cygwin/sec/acl.cc)
- Linux cifs client: [cifsacl.c](https://github.com/torvalds/linux/blob/master/fs/smb/client/cifsacl.c)
- Windows: [MS-DTYP ACCESS_MASK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7a53f60e-e730-4dfe-bbe9-b21b62eb790b), [ACE_HEADER](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/628ebb1d-c509-4ea0-a10f-77ef97ca4586), [SECURITY_DESCRIPTOR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7d4dac05-9cef-4563-a058-f108abecce1d)
