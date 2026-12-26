# Translation rules

What `aclmap` does for each pair of permission models, and what each direction loses. This is the part most in need of review: if you know one of these systems well and something here is wrong, please open an issue.

The rules come from the protocol specifications, an expired IETF draft, and the behaviour of the systems that already translate internally: the Linux NFS server, Samba, illumos, Cygwin. Every example on this page is the output of the library, with names written in place of numeric ids and SIDs, and [testdata/cases.md](../testdata/cases.md) has nearly eighty more that the tests run. Nothing has been run against a live NFSv4 or SMB server yet.

- [Words used](#words-used)
- [How each model decides a request](#how-each-model-decides-a-request)
- [The pairs at a glance](#the-pairs-at-a-glance)
- [POSIX to NFSv4](#posix-to-nfsv4)
- [NFSv4 to POSIX](#nfsv4-to-posix)
- [NFSv4 and Windows](#nfsv4-and-windows)
- [POSIX and Windows](#posix-and-windows)
- [Inheritance](#inheritance)
- [Sticky directories](#sticky-directories)
- [Servers that keep POSIX ACLs](#servers-that-keep-posix-acls)
- [Principals](#principals)
- [Mode bits and trivial ACLs](#mode-bits-and-trivial-acls)
- [A first check](#a-first-check)
- [Reference tables](#reference-tables)
- [Sources](#sources)

## Words used

Every difference between a source and its translation is one of four things:

| Word | Meaning |
| --- | --- |
| **exact** | no decision changes; the line is a note |
| **stricter** | the destination refuses something the source allowed |
| **wider** | the destination allows something the source refused |
| **lost** | the destination model has no place for it: a right it does not have, a flag, the value of a mask |

A whole translation reaches one of four levels:

| Level | Meaning |
| --- | --- |
| **lossless** | nothing was translated: the same model on both sides, or a source that is only a mode |
| **equivalent** | every requester gets the same answer for every right both models have |
| **conservative** | somebody lost something, nobody gained anything |
| **widened** | somebody gained something |

**Widened never happens under the default policy.** That is the direction the standards require of servers. The NFSv4 specification says a server "should err in the direction of more restricted access" ([RFC 8881 section 6.2.1.3.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1.3.1)), and the mapping draft says "It is better to return errors than to break any such guarantees" ([draft-ietf-nfsv4-acl-mapping-05](https://www.ietf.org/archive/id/draft-ietf-nfsv4-acl-mapping-05.txt)).

Where any result would be wider, the translation fails. Four opt-ins change that, one kind of difference each, and every wider item is marked in the report:

| Opt-in | Accepts |
| --- | --- |
| `Policy.Compatible` | POSIX group entries written in the order the Linux NFS server and the usual tools use, also where that lets a member of several groups combine their rights |
| `WidenImplicit` | a source that withholds a right the destination gives to everyone, or to every owner |
| `WidenChildren` | a directory whose entries for new objects cannot be carried, so that new objects get the destination's defaults |
| `WidenWindowsOpen` | NFSv4 entries that get, on the way to Windows, the rights a Windows program asks for along with reading, writing or running a file ([below](#what-a-windows-program-asks-for)) |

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

Four details matter as much as the two procedures:

- **Linux and the empty mask.** Linux reads a POSIX ACL only when the group bits of the mode, which hold the mask, are not all zero. With a mask of `---`, named users and groups are judged by the other entry. acl(5) does not say so; the running kernel does, and the tests compare with it.
- **The owner and the ACL.** On POSIX the owner may always change the mode and the ACL. On Windows the owner may read and change the DACL unless the DACL has an entry for OWNER RIGHTS. For NFSv4 the translator takes it that the owner may do both whatever the entries say, as ZFS does and as a server that keeps POSIX ACLs must.
- **The sticky bit.** In a sticky directory, whoever may write can remove or rename only what they own. That is in the mode, not in the ACL.
- **Servers that keep POSIX ACLs.** The Linux NFS server shows an NFSv4 ACL and decides by the POSIX ACL behind it.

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
| NFSv4 to POSIX | conservative; equivalent when the source says only what a POSIX ACL can | rights beyond `rwx`, the order of deny entries and single-flag inheritance do not fit |
| NFSv4 to Windows, and back | equivalent | same mask bits, entry types and inheritance flags; the losses are in principals and in types only one side has |
| POSIX to Windows | equivalent, with the same exception | as POSIX to NFSv4; a sticky directory is conservative |
| Windows to POSIX | conservative; equivalent for simple DACLs | the lossiest pair |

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

The deny entries in steps 1 and 2 rebuild the POSIX rule that the first matching class decides. The group denies come after all the group allows "since a user can be in more than one group", as the kernel source puts it. A deny entry is written only when it has something to deny.

**Example.** No deny entry is needed here, because no later class has more than an earlier one. Level: equivalent.

```text
user::rw-                 A::OWNER@:rwatTcCy
user:bob:r--              A::bob@example.com:rtcy
group::r--                A::GROUP@:rtcy
group:audit:r--           A:g:audit@example.com:rtcy
mask::r--                 A::EVERYONE@:tcy
other::---
```

**The exception.** The draft names it: "if a requester that is a member of more than one group listed in the ACL requests multiple bits simultaneously, the POSIX algorithm requires all of the bits to be granted simultaneously by one of the group ACEs". NFSv4 adds the groups together instead. Take this ACL:

```text
user::rw-
group::---
group:eng:r--
group:qa:-w-
mask::rw-
other::---
```

A user in both eng and qa who opens the file for reading and writing is refused by POSIX, since no single group entry grants both. Written in the order above, NFSv4 would allow it. The exception can only arise when two group entries each grant something the other lacks. When the permission sets of the group entries nest, each containing the next, the order above is exact for every requester.

What `aclmap` does when they do not nest:

```text
default policy                         Policy.Compatible

A::OWNER@:rwatTcCy                     A::OWNER@:rwatTcCy
A:g:eng@example.com:rtcy               A::GROUP@:tcy
D:g:eng@example.com:wa                 A:g:eng@example.com:rtcy
A:g:qa@example.com:watcy               A:g:qa@example.com:watcy
A::GROUP@:tcy                          A::EVERYONE@:tcy
A::EVERYONE@:tcy

conservative                           widened
stricter groups-not-additive           wider groups-not-additive
         rights=wa                              rights=rwa
```

- **Default.** The groups are written from the largest permission set to the smallest, each followed at once by a deny of what later entries would add. A member of several groups is then judged by the first of them: here a member of both reads and does not write. Nobody gets more than POSIX gave, and members of several groups can get less.
- **`Policy.Compatible`.** The order the Linux NFS server writes. A member of both groups can read and write.
- **To the Linux NFS server** the compatible order is always used and nothing is reported, because that server decides by the POSIX ACL it stores.

One pair of entries always has the same members: the owning group and a named entry for the gid of the owning group. When one of the two holds everything the other does, they count as one entry, the larger, and no deny goes between them. When neither does, they are two groups that do not nest, like any other two.

**The mask** is applied, not kept: named users and groups get their permissions limited by it, and the report says what it hid (`lost mask-not-preserved`). The draft chose this deliberately: "the added complexity and fragility of such a mapping is not worth the small benefit of preserving the mask information".

**The empty mask.** With `mask::---` and something in `other`, Linux does not read the ACL, so a named user gets what other has. The entry list judges that user by its own entry, which gives nothing. The result is stricter and says so (`stricter mask-not-preserved`).

**Default ACLs** go through the same steps, with file-inherit, directory-inherit and inherit-only on every entry. See [Inheritance](#inheritance).

## NFSv4 to POSIX

There is no exact translation in general. The draft states the goal: "this mapping takes an NFSv4 ACL to the unique most permissive POSIX ACL that is no more permissive than the given NFSv4 ACL".

**One entry per principal.** The POSIX ACL gets the owner, the owning group and other, and one named entry for every user and group the source names. An entry that names the file's own owner or owning group counts for the owner or the owning-group entry.

**First mention decides, pessimistically.** For each POSIX entry and each right, the source entries are read in order:

- entries that **certainly** apply to that entry's requesters: its own, and those for `EVERYONE@`;
- entries that **might** apply: any group entry, since anyone can be a member of a group. For the other entry no group counts: other is, by definition, whoever is in none of them.

The right is granted only if the first certain mention is an allow, and no entry that might apply denies it before that. So a deny on a group spreads to everyone who might be in that group, because the POSIX ACL cannot name the intersection.

**Rights on the way out.** `r` is granted when `READ_DATA` is. `w` only when `WRITE_DATA` and `APPEND_DATA` both are, and `DELETE_CHILD` too on a directory. `x` when `EXECUTE` is. In the words of the kernel source, "the mode bit mapping below is pessimistic". The mask is the union of the named and group entries, so it never takes anything away. The mask of a default ACL holds what other has as well; [Inheritance](#inheritance) says why.

**Example: a partial write right.** The qa group may overwrite but not append. POSIX has one `w` for both, so qa does not get it:

```text
A::OWNER@:rwatTcCy              user::rw-
A:g:eng@example.com:rwatcy      group::r--
A:g:qa@example.com:rwtcy        group:eng:rw-
A::EVERYONE@:rtcy               group:qa:r--
                                mask::rw-
                                other::r--

conservative
stricter bits-narrowed entry=3 who=group:qa@example.com rights=w
```

**Example: a deny on a group.** Members of qa may not write, members of eng may. Someone in both may not, because the deny comes first. POSIX cannot say "eng, unless also in qa", so eng loses write:

```text
A::OWNER@:rwatTcCy              user::rw-
D:g:qa@example.com:wa           group::r--
A:g:eng@example.com:rwatcy      group:eng:r--
A::EVERYONE@:rtcy               group:qa:r--
                                mask::r--
                                other::r--

conservative
stricter bits-narrowed entry=3 who=group:eng@example.com rights=wa
```

**Rights a POSIX file system gives regardless.** Everyone may read the attributes and the ACL of a file, and its owner may change them. A source entry that merely does not grant one of these changes nothing. A source entry that **denies** one cannot be honoured:

```text
D::EVERYONE@:t
A::OWNER@:rwatTcCy
A::EVERYONE@:rcy

aclmap: not representable at the destination: entry 1 denies t to EVERYONE@,
which a POSIX file system gives regardless
```

With `WidenImplicit` the translation proceeds and the entry is reported as `wider implicit-right`. A deny of `READ_ACL` or `WRITE_ACL` that reaches only the owner is no such case: the owner keeps both at the source as well.

**Where `aclmap` differs from the Linux NFS server.** The server's own mapping is safe for the read, write and execute rights. In other places it widens or rejects, and `aclmap` does neither silently:

| Source feature | Linux NFS server | aclmap, default policy |
| --- | --- | --- |
| A deny of a right POSIX cannot withhold | ignored silently | the translation fails, unless the caller opted in |
| An allow entry with only one of file-inherit and directory-inherit | the other flag is turned on, which widens for the other kind of object | the entry is not inherited (stricter), reported |
| A deny entry with only one of the two flags | the other flag is turned on (stricter) | the same |
| No-propagate, the inherited mark | the whole ACL is rejected | inheritance narrowed or the mark dropped, and reported |
| Audit and alarm entries | the whole ACL is rejected | cannot be stored in a POSIX ACL; reported as lost |

**Lost.** Every right outside `rwx` given to someone other than the owner (`lost right-not-representable`); the adding-up of rights across entries of different principals; deny entries that cannot be folded exactly; the ACL flags.

## NFSv4 and Windows

This pair is mostly re-encoding. The 14 mask bits, the four entry types and the four inheritance flags have the same values on both sides ([RFC 8881 section 6.2.1](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1), [MS-DTYP ACCESS_MASK](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7a53f60e-e730-4dfe-bbe9-b21b62eb790b), [MS-DTYP ACE_HEADER](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/628ebb1d-c509-4ea0-a10f-77ef97ca4586)). The [reference tables](#reference-tables) list them.

**The procedure:**

1. Expand generic rights (`GENERIC_READ` and so on) with the file mapping, in what new objects inherit. They cannot be stored on the NFSv4 side. See [generic rights](#generic-rights) for an entry that has them for the object itself.
2. Copy the common mask bits and the four inheritance flags, entry by entry, in the same order.
3. Move the inherited flag to its position on the other side; the values differ.
4. Map the ACL-level flags (protected, auto-inherited, defaulted) to the control bits of the descriptor and back.
5. Map the principals.

```text
A::OWNER@:rwatTcCy              O:<alice>G:<staff>D:P
D:g:qa@example.com:wa             (A;;0x160187;;;<alice>)
A:g:eng@example.com:rwatcy        (D;;0x6;;;<qa>)
A::EVERYONE@:rtcy                 (A;;0x120087;;;<eng>)
                                  (A;;0x120081;;;WD)

equivalent
exact principal-substituted entry=- who=OWNER@ rights=-
exact order-not-canonical entry=- who=- rights=-
```

**What is not the same:**

- Bits `0x08` and `0x10` have one value and two meanings: NFSv4 named attributes on one side, Windows extended attributes on the other.
- `0x20` on a directory is traverse. Windows users normally hold a privilege that bypasses the traverse check, so directory traverse is not equivalent.
- `SYNCHRONIZE` is not interpreted by an NFSv4 server but matters to Windows opens. Going to Windows it is added to every allow entry and taken out of every deny entry.
- An NFSv4 client asks for a data right alone, and a Windows program asks for a set of rights at once. An entry that is enough over NFS can be too little on Windows; see [What a Windows program asks for](#what-a-windows-program-asks-for).
- `WRITE_RETENTION` and `WRITE_RETENTION_HOLD` exist only in NFSv4.1. They are dropped and reported.
- Object, callback (conditional), mandatory-label and the other Windows-only entry types have no NFSv4 form. An allow-like one is dropped and reported. A deny-like one fails the translation.
- A null DACL grants everything. Going to NFSv4 it becomes one allow entry for `EVERYONE@`, with a report line. A descriptor with no DACL at all says nothing about access and is refused as invalid.
- A source with no ACL flags is written to Windows as a protected DACL. Its ACL is complete as it stands, and only a protected DACL stays that way when a parent changes.
- Audit and alarm entries are not carried in this version; they are reported as lost.
- An entry for new objects to inherit belongs on a directory. An NFSv4 ACL or a descriptor that has one, on a source that is not said to be a directory, is refused as invalid: far more often that is a directory whose `IsDir` was left false, which would lose what its children inherit without a word, than a file that carries such an entry. A CREATOR OWNER or CREATOR GROUP entry with no inheritance flag is passed over, on a file and on a directory: nobody is the creator of what exists.

**Principals:**

| Windows | NFSv4 | Note |
| --- | --- | --- |
| Everyone (S-1-1-0) | `EVERYONE@` | exact |
| CREATOR OWNER, CREATOR GROUP | inherit-only `OWNER@`, `GROUP@` | equivalent only at the moment a child is created. An entry for one of them with no inheritance flag matches nobody and is passed over |
| OWNER RIGHTS (S-1-3-4) | `OWNER@` | see below |
| the owner SID, the group SID | themselves, as names | Windows has no dynamic "current owner". Going to Windows, `OWNER@` becomes the owner SID, plus an inherit-only CREATOR OWNER entry when the entry is inheritable. Exact until ownership changes, and noted in the report for that reason |
| Authenticated Users (S-1-5-11) and the other roles | `AUTHENTICATED@` and so on | one to one. Never mapped to `EVERYONE@`: that would widen to anonymous users |
| any other SID | `name@domain` or a numeric string | through the resolver |

SIDs that encode something else (the `S-1-5-88` SIDs that carry a Unix uid or gid, Samba's `S-1-22` SIDs for Unix ids) are decoded, never copied as ordinary principals.

**OWNER RIGHTS.** A DACL with an entry for OWNER RIGHTS takes away the owner's standing right to read and change the DACL: the owner then has only what the entries give. An NFSv4 server and a POSIX file system let the owner change the ACL regardless. So unless the entries give the owner both rights anyway, the translation fails; with `WidenImplicit` it proceeds and reports `wider implicit-right` with the right handed back.

### What a Windows program asks for

A Windows program does not ask to "read the data". It asks for generic read, which is a set of rights, and the open is refused if one of them is missing ([File Access Rights Constants](https://learn.microsoft.com/en-us/windows/win32/fileio/file-access-rights-constants)):

| A program asks for | which is the data right | and along with it |
| --- | --- | --- |
| generic read | `READ_DATA` (`r`) | `READ_ATTRIBUTES` (`t`), `READ_EA` (`n`), `READ_CONTROL` (`c`) |
| generic write | `WRITE_DATA` and `APPEND_DATA` (`w`, `a`) | `WRITE_ATTRIBUTES` (`T`), `WRITE_EA` (`N`), `READ_CONTROL` (`c`) |
| generic execute | `EXECUTE` (`x`) | `READ_ATTRIBUTES` (`t`), `READ_CONTROL` (`c`) |

Each also has `SYNCHRONIZE`, which is added anyway. An NFSv4 client asks for the data right alone, so NFSv4 ACLs are often written without the rest. `A::bob@example.com:r` lets bob read the file over NFS. Carried right for right it becomes `0x100001` on Windows, and a program that opens the file there to read it is refused. The usual form `rtcy` is short as well: it has no `n`, which is `READ_EA` on Windows.

The translation does not add rights on its own, so by default the entry arrives as it is and the report says what it is short of:

```text
exact open-rights-missing entry=2 who=user:bob@example.com rights=tnc
```

`exact`, because nothing differs from the source. `Report.Has(aclmap.OpenRightsMissing)` is how a mover counts such files in a dry run.

With `Policy{Widen: aclmap.WidenWindowsOpen}` the entry gets the rights, and the line becomes `wider open-rights-added` for the same entry and rights. What is added is narrow:

- Only the rights of the table. No data right is ever added, and write without append (or append without write) gets nothing, because generic write would be refused all the same.
- No right that an entry of the ACL denies to anybody. Such a right is left alone in every entry: an allow that got it could overrule a deny that comes later.
- Nothing the principal has anyway: by an entry for `EVERYONE@`, by another entry of its own, or, for the owner and `READ_CONTROL`, by being the owner.
- Entries that new objects inherit are treated the same way, for what is created later. A new object belongs to whoever makes it, so there only `OWNER@` counts as the owner. An inherited entry that names today's owner gets `READ_CONTROL` like anybody's.

One thing the translator cannot see is a right that comes by a group, because an ACL does not say who is in which group. An entry for a user may be named although one of her groups gives her the rest.

A POSIX ACL is never short: `r`, `w` and `x` become the whole sets on the way to Windows. The same goes for an ACL read from the Linux NFS server, which is a POSIX ACL underneath. This comes from the definitions of the generic rights and was not tried on a live Windows or Samba server.

## POSIX and Windows

**POSIX to a Windows DACL.** As for NFSv4, entry for entry, with these differences:

- The owner and the owning group are written as their SIDs, which must exist.
- `r` also carries `FILE_READ_EA`, and `w` also `FILE_WRITE_EA` and `FILE_WRITE_ATTRIBUTES`, so that the entries read as the generic rights Windows tools show: `user::rw-` on a file is `0x16019f`, a plain `r--` is `FR`.
- Deny entries are placed where the POSIX class order needs them, as Cygwin does. Windows tools expect all denies first (the "canonical order"), although the access check itself honours any order. Cygwin's comment on its own order: it "works on all supported versions of Windows. Only the GUIs aren't able (or willing) to deal with that order" ([acl.cc](https://github.com/cygwin/cygwin/blob/main/winsup/cygwin/sec/acl.cc)). The report notes when a DACL is not in canonical order.
- A default ACL becomes inherit-only entries for CREATOR OWNER, CREATOR GROUP and the named principals.
- The DACL is protected, so that nothing is inherited on top of it.

Mode `0644` becomes `D:P(A;;0x16019f;;;<owner>)(A;;FR;;;<group>)(A;;FR;;;WD)`. Not exact: the same multi-group exception as above, and [sticky directories](#sticky-directories).

**A Windows DACL to POSIX.** The lossiest pair. The path is the one under [NFSv4 to POSIX](#nfsv4-to-posix), after [generic rights](#generic-rights) are dealt with. The owner and the group come from the descriptor and must map to a uid and a gid: a POSIX ACL cannot be built without knowing whose it is.

```text
O:<alice>G:<staff>D:                 user::rwx
  (A;;FA;;;<alice>)                  group::r--
  (A;;0x1200a9;;;<eng>)              group:eng:r-x
  (A;;FR;;;WD)                       mask::r-x
                                     other::r--

equivalent
lost right-not-representable entry=1 who=<alice> rights=do
```

Full control includes "delete" and "take ownership", which a POSIX ACL has no entry for; that is the `lost` line. A deny made with the "Full control" box is another matter: it denies reading attributes and reading the ACL too, which a POSIX file system gives to everybody, so such a DACL is refused unless `WidenImplicit` is set.

What the translation does not do is as important as what it does:

- Samba maps rights optimistically: any write-class bit is enough for `w`. `aclmap` requires every right that `w` stands for.
- Samba removes deny entries using a snapshot of current group membership. That depends on data the library does not have, and it can drift wider when membership changes later. It is not used.

**Which rights count as `w`.** The reference implementations do not agree:

| Rule | Used by |
| --- | --- |
| any write-class bit is enough | Samba, ksmbd, Cygwin for foreign ACLs |
| `WRITE_DATA` and `APPEND_DATA` together | Microsoft SFU, RFC 8881, the Linux NFS server |
| `WRITE_DATA` alone | ZFS, FreeBSD when computing the mode |
| the full set including `WRITE_EA` and `WRITE_ATTRIBUTES` | the Linux cifs client |

`aclmap` uses the second, and `DELETE_CHILD` as well on a directory.

## Inheritance

A POSIX default ACL corresponds exactly to entries with both file-inherit and directory-inherit, plus inherit-only when the entry is not also in the access ACL.

| NFSv4 or Windows inheritance | POSIX result |
| --- | --- |
| file-inherit, directory-inherit and inherit-only | default ACL only: exact |
| file-inherit and directory-inherit | access and default ACL: exact |
| an allow with file-inherit only, directory-inherit only, or no-propagate | not in the default ACL; what new objects lose is reported |
| a deny with any of these | in the default ACL: denying more is never wider |
| the inherited mark, protected, auto-inherited | lost |

- **A directory whose source hands anything down always gets a default ACL**, even one that grants nothing. At the source a new object gets the inherited entries and nothing else; without a default ACL it would get whatever mode the creating program asks for.
- **Losses are computed for the children**, not only for the directory: what a file and a directory created there no longer get, directly and further down. Here new files no longer give eng the right to read, which the source's file-inherit entry did:

```text
A::OWNER@:rwaxDtTcCy             user::rwx              default:user::---
A:fg:eng@example.com:rtcy        group::---             default:group::---
A:fdg:qa@example.com:rxtcy       group:eng:r--          default:group:qa:r-x
A::EVERYONE@:tcy                 group:qa:r-x           default:mask::r-x
                                 mask::r-x              default:other::---
                                 other::---

conservative
stricter inheritance-narrowed entry=2 who=group:eng@example.com rights=r
stricter bits-narrowed entry=3 who=group:qa@example.com rights=rx
```

  The second line is about owners: a member of qa who creates a file here was able to read it through the inherited qa entry, and is now judged by the owner entry of the default ACL alone.
- **The mode a new object is created with counts too**, at a destination that keeps POSIX ACLs. A new object gets the default ACL with its mask cut down to the group bits of that mode, and when nothing is left of the mask Linux does not read the ACL of the new object at all ([the empty mask](#how-each-model-decides-a-request)): the users and groups it names are then judged by what the mode leaves for others. So the mask of a default ACL made here holds everything the named and group entries hold, and what other has. Nothing is then left of the mask only where nothing is left for others either, for every mode that gives the group all it gives others, and those are the modes programs create with: 0600, 0644, 0664, 0666, 0755, 0777 and the like. A mode that gives others a bit it withholds from the group, such as 0604, is outside that. Where such a mode gives the group nothing, no default ACL can change what Linux does with it. For the rest of them (0624 is one) a mask of `rwx` could, but every new file would then show group bits that its group does not have, and tools that know no ACLs take those bits for the group's rights; so that mask is not written.
- **The Linux NFS server makes the mask itself**, from the named and group entries alone. So on the way to that server, in a default ACL that names a user or a group, other gives up what it has beyond those entries, and the report says so (`stricter bits-narrowed`). What the entries hold as well, it keeps. It keeps everything when the source was a POSIX default ACL with the same mask the server makes, since new objects were read the same way there, and in a default ACL that names nobody, which has no mask on either side.
- CREATOR OWNER, an inheritable `OWNER@` and the owner entry of a default ACL are equivalent only at the moment a child is created.
- **When nothing inheritable can be carried** between NFSv4 and Windows, because the entries name principals with no mapping, new objects would get the destination's defaults. The translation fails unless `WidenChildren` is set.
- **That is checked for four kinds of new object, not one**: files made in the directory, directories made in it, and files and directories made further down. An entry marked for files only reaches the files; one marked no-propagate stops after the first level. So a directory can keep entries for its own children and still have nothing left for its grandchildren. Take a source with two inheritable entries, one for eng that goes all the way down and one for qa that stops after one level. If eng has no mapping, objects made in the directory still inherit the qa entry, but objects below them inherit nothing and would get the destination's defaults. The translation fails and names the entry that was the last one those objects would have inherited.
- A copy tool sets an explicit ACL on every object. It does not rely on the destination handing anything down from a parent.

## Sticky directories

In a directory with the sticky bit, such as `/tmp`, everyone who may write can add entries, but only the owner of the directory removes or renames what others own. The bit is in the mode, and it changes what the same ACL means. A translation that ignored it would write `DELETE_CHILD` for everyone who has `w`, and let them remove each other's files.

`Source.Mode` therefore counts for a directory, and `Result.Mode` carries the bit whatever the policy says.

| Direction | What is written |
| --- | --- |
| POSIX to NFSv4 | only the owner gets `DELETE_CHILD`. Everyone else gets `w` as "add file" and "add subdirectory". With the sticky bit in the mode, the server lets them remove what they own ([RFC 8881 section 6.2.1.3.2](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2.1.3.2)). Level unaffected |
| POSIX to the Linux NFS server | as for any directory: that server keeps a POSIX ACL and applies the bit itself |
| POSIX to Windows | the same entries as for NFSv4. Windows has no sticky bit, so nobody but the owner removes anything: `stricter sticky-not-preserved` |
| NFSv4 to POSIX | `w` for anyone but the owner needs only the two add rights. An allow of `DELETE_CHILD` to them is reported: at the destination they remove what they own |
| NFSv4 to Windows | `DELETE_CHILD` is taken out for anyone but the owner, on the directory itself; what the entry hands down to new directories, which are not sticky, is kept |

```text
mode 1777, no ACL          to NFSv4                    to Windows

                           A::OWNER@:rwaxDtTcCy        (A;;0x1601ff;;;<owner>)
                           A::GROUP@:rwaxtcy           (A;;0x1201bf;;;<group>)
                           A::EVERYONE@:rwaxtcy        (A;;0x1201bf;;;WD)

                           lossless, mode 1777         conservative
                                                       stricter sticky-not-preserved
```

How each NFSv4 server applies the sticky bit has not been measured. Some also let a requester remove a file it may write.

## Servers that keep POSIX ACLs

The Linux NFS server stores a POSIX ACL and shows it as an NFSv4 ACL. It does not decide by the entries it shows. Under the POSIX rule a member of several groups gets what one of its entries holds, so the entries, read as written, can say more than the server allows.

- **Writing to one** (`aclmap.LinuxNFSServer` as the destination): the translation goes to the POSIX ACL the server will keep, and writes it in the one form the server reads back unchanged.
- **Reading from one** (`aclmap.LinuxNFSServer` as the source): the ACL is taken back to the POSIX ACL behind it, by the method the server itself applies to the ACLs it is sent, and translated from there.
- **The mask comes from the mode.** The server shows every entry as its mask leaves it, so the mask is not among the entries. With an ACL the group bits of the mode are the mask, and `Source.Mode` is used for it when it can be the mode of this ACL: its owner and other bits fit the entries and its group bits hold all the entries show. A file that was given mode 0660 after its ACL was set then arrives at a POSIX destination with mode 0660 and the same mask, and a member of the owning group still gets what the group entry says and no more. Without a mode that fits, the mask is the one the server would make: all the named and group entries hold together. A default ACL has no mode, and its mask shows nowhere: the result gets the mask of every default ACL made here ([Inheritance](#inheritance)), and where other has something the entries do not, the report says that new objects may be judged more strictly than at the source (`stricter mask-not-preserved`).
- **What the mask hides stays at the server.** An entry that has more than the mask allows is shown without the rest, to every client. Those bits cannot be carried.

Nothing a client can see tells such a server from one that keeps NFSv4 ACLs, so the caller has to say. The same five entries mean two things:

```text
A::OWNER@:rwatTcCy
A::GROUP@:tcy
A:g:eng@example.com:rtcy
A:g:qa@example.com:watcy
A::EVERYONE@:tcy

read from a server that decides by them:        a member of eng and qa reads and writes
read from a server that keeps POSIX ACLs:       a member of both reads, or writes, not both at once
```

Taken from the second kind to the first, the groups are fenced as under [POSIX to NFSv4](#posix-to-nfsv4) and the result is conservative. Taken from the first kind to the first, the entries pass through unchanged.

Named the wrong way round, as `aclmap.NFSv4` for a server that keeps POSIX ACLs, a result can be wider at that server than its source was, and nothing on the client shows it. That is why `linuxfs.Probe` returns `linuxfs.ErrDeclare` for every NFSv4 mount and leaves the naming to `linuxfs.Declare`.

## Principals

The translator never guesses an identity and never substitutes `nobody`. It asks the caller's resolver, and it checks what comes back.

### No mapping

What happens to an entry whose principal has no name at the destination depends on what leaving it out would do:

| Entry | Left out | Reported as |
| --- | --- | --- |
| an allow, NFSv4 or Windows | yes | `stricter principal-unmapped` with what its principal loses, or `exact` when another entry gives the same |
| a deny, NFSv4 or Windows | no: the translation fails | `ErrUnmappable` |
| a POSIX named entry that holds no less than what would decide in its place | yes | the same two |
| a POSIX named entry that holds less | no: left out, its user would get what other has | `ErrUnmappable` |

The owner and group of a Windows source need ids at a POSIX destination, where the ACL is built around them. Going to NFSv4 the ACL does not depend on them, so it is written, and the result says that it has no owner to go with it.

### Answers that are not an identity

An answer has to name one user or one group. Anything else counts as no answer, and the entry is handled by the table above:

| Answer | Why it is not taken |
| --- | --- |
| a role or special name: `EVERYONE@`, `OWNER@`, `S-1-1-0` (Everyone), `S-1-5-11` (Authenticated Users), `S-1-3-4` (OWNER RIGHTS) and the like | an entry for one user would become an entry for many |
| a SID that is not known to name one account or one group | the same. The library goes by a list of what an account looks like, and what the list does not know is no answer: an account or group of a domain or a machine (`S-1-5-21-…`), a built-in group (`S-1-5-32-…`), the system and the two service accounts (`S-1-5-18`, `19`, `20`), a service, an application pool or a virtual machine (`S-1-5-80`, `82`, `83`), an account of Microsoft Entra ID (`S-1-12-1-…`), and the SIDs that stand for a uid or gid (`S-1-22-…`, `S-1-5-88-…`) |
| the id 4294967295 | it means "no id" to the kernel, and `chown` reads it as "leave unchanged" |
| a user where a group was asked about, or the reverse | the entry would be read by the wrong rule |
| a name that is empty, too long, begins or ends with `@`, holds a control character or a colon, or begins or ends with a blank; a SID that does not parse | the destination would reject it or read it as something else |
| an answer in another namespace than the one asked for | it cannot be written |

### Roles

`AUTHENTICATED@`, `INTERACTIVE@` and the like name whoever holds a role at the moment of asking. Between NFSv4 and Windows they are carried one to one. A POSIX ACL has no entry for one, and no id says who holds it. An allow for a role is therefore left out and reported like the first row of the table (`ace-dropped`). A deny for a role cannot be left out, so it counts against every entry of the POSIX ACL: anyone may hold the role.

### A SID is a user, a group, or both

A SID does not say whether it names a user or a group, so the resolver is asked about each SID twice, once as a user and once as a group.

| The resolver knows the SID as | Its entries are written for |
| --- | --- |
| a user | the user |
| a group | the group |
| both (Samba's `ID_TYPE_BOTH`, or a group that owns files) | the user and the group, one entry each |
| neither | nobody: it has no mapping, and is read as a group for what the source decides, which is the careful choice, since anyone may be a member, the owner included |

**A group that owns the object.** Windows lets a group be the owner; files made by an administrator are often owned by `BUILTIN\Administrators`. Every member of that group is then an owner, with the right to read and change the ACL. NFSv4 and POSIX have one owner, a user. So when the owner SID of a descriptor is a group:

- going to NFSv4, an entry is added in front that gives the group the right to read and write the ACL, and the report lists it as `entries-manufactured`;
- an OWNER RIGHTS entry, which limits what being the owner gives, is written for the group as well as for the owner;
- going to POSIX, no entry can let a group change the ACL, so its members lose that right, and the report says so: `lost right-not-representable who=sid:S-1-5-32-544 rights=C`.

The object still needs a user as its owner at the destination. When the resolver knows the owner SID as a group only, a POSIX destination has nobody to build the ACL around and the translation fails with `ErrUnmappable`. An NFSv4 result is written, and says that it has no owner to go with it. Either way the mover's resolver is where to say which user stands for such a group, `root` for instance.

### Two principals, one name

A resolver can give two principals of one ACL the same name at the destination: two SIDs mapped to one uid, or a uid and a gid mapped to one SID. The destination cannot tell them apart, so an entry written for one would decide for the other as well, and an entry that denies the first would deny the second.

- Neither gets the name. Their entries are treated as if they had no mapping, by the table above, and the report gives the reason as `principal-ambiguous`.
- When the owner or the owning group of the object is one of the two, the translation fails with `ErrUnmappable`. The ACL is built around the owner, and an owner without a name of its own cannot be left out.
- Two principals from different namespaces with one answer are one identity and not a clash: the uid 1000 that owns a file and `alice@example.com` in its ACL both arriving at alice's SID is what a mapping is for. A user and a group arriving at one name are a clash, also across namespaces.
- A user that one NFSv4 ACL names once by number and once by name, `1001` and `bob@example.com`, is not that case. Both are names the server gave. A server keeps ids and gives each id one form within an answer, so two forms mean two users to that server: one it has a name for and one it has none for. When the resolver gives both the same id, they are a clash like any other.

The check covers the principals of the one ACL being translated: those its entries name, the owner and the owning group. A principal that appears nowhere in it cannot be noticed.

### A SID with two faces

Going to Windows, the answer for a uid can be a SID that is also a group's: Samba gives a group a uid beside its gid, so that the group can own files. An entry written for that SID would be an entry for the group and reach every member. So an answer is taken for a user only when the SID is not a group's as well:

- A resolver that knows what a SID is says so with the kind of its answer. An answer of the other kind than was asked for is no answer: a group's SID given for a user, or a user's given for a group.
- **For a user** the resolver is then asked the other way round whether that SID is also a group, whatever kind its answer had. A resolver made of a table of users and a table of groups says "a user" in good faith, because the table that answered knows no groups; the second question reaches the one that does. It is asked for an id and for an NFSv4 name both, whichever form the source used: a group can be known by its gid alone, or by its name alone. What comes back counts only when it names a group.
- **For a group** it is asked whether the SID is also a user only when the answer did not say what the SID is. "A group" is taken at its word.
- A SID that spells out an id (`S-1-22-1-<uid>`, `S-1-22-2-<gid>` and the two `S-1-5-88` forms) is one principal's by its form. It is no answer for the other kind, and nothing is asked back about it.
- A SID that turns out to be both counts as no answer.

The entry is then handled like one without a mapping, with the reason `principal-ambiguous`. When that principal owns the object or is its owning group, the translation fails with `ErrUnmappable`. A destination declared with `UnixSIDs` gets the entry for the SID that stands for the id; an owner stops the translation there too, because that SID would make the owner an id the destination knows as the group as well.

Two things follow for whoever writes a resolver:

- **Say what a SID is, where you know.** A resolver that states no kinds loses the mapping of a group whose SID is also a user's, because nothing then tells the group's own uid from a person's login. One that says "a group" keeps it.
- **Answer the question that was asked.** Asked for the id of a SID as a group, answer only where the SID is a group. The package relies on that second question to find the SIDs with two faces.

These questions cost up to two more calls of the resolver for one translation toward Windows, one for the ids and one for the NFSv4 names; each distinct ACL is translated once.

## Generic rights

`GENERIC_READ`, `GENERIC_WRITE`, `GENERIC_EXECUTE` and `GENERIC_ALL` are not rights of a file. They stand for file rights, and they are replaced by them when an entry is attached to an object: a new object that inherits an entry gets the file rights in their place ([MS-DTYP 2.5.3.4.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/5dbe73ba-61a2-4483-8628-9c43ed8c3cd5)). Afterwards nothing looks at them: "the Access Check algorithm does not map generic rights to object-specific rights for ACE structures" ([MS-DTYP 2.4.3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7a53f60e-e730-4dfe-bbe9-b21b62eb790b), [2.5.3.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/4f1bbcbb-814a-4c70-a11e-2a5b8779a6f9)). Samba's check reads the bits as they are stored as well.

- **In an entry that only new objects inherit** they are where they belong: `(A;OICIIO;GA;;;CO)` is on most Windows directories. They are read as the file rights they stand for.
- **In an entry for the object itself** a stored descriptor should not have them. In one that does, the entry gives nothing by them and denies nothing by them on a server that checks the bits as they are stored, and a server that reads them some other way cannot be ruled out.
- Such an entry is read the careful way round. An allow counts for its other bits only; a deny counts for everything the generic rights stand for. The report names each one: `stricter generic-rights-unmapped` for a plain allow or deny. An entry of a type only Windows has, on its way to another model, is left out under the line for its type, `stricter type-not-representable`, which holds the generic rights with the rest.
- A descriptor that goes to another SMB server is rewritten for such an allow and otherwise goes across as it is. That server would turn the generic rights into file rights as it stores the descriptor, and the entry would give what it did not give at the source. "An allow" is every entry type that gives something: the plain one and the compound, object, callback and callback-object types. A denying entry with generic rights goes across unchanged, since the server can only make it deny more, and is reported. A plain allow with nothing left after that is left out, unless it is for OWNER RIGHTS, which counts by being there. An entry of one of the other allowing types stays with an empty mask: the SID of an entry for a kind of object is in a body the package does not read, so it may be such an entry. An entry for CREATOR OWNER or CREATOR GROUP is never one for the object itself, and goes across as it is.

A program that builds descriptors by hand, from SDDL for instance, and means the generic rights for the object itself says so with the file rights: `FA`, `FR`, `FW` and `FX` in SDDL, or `ntsd.MapGeneric` on the mask.

## Mode bits and trivial ACLs

- **The mode is computed, not copied.** `Result.Mode` is derived from the translated ACL: the owner, the group class (the mask where there is one) and other. A POSIX file system and the Linux NFS server show exactly these bits once the ACL is written. A server that keeps NFSv4 ACLs works out its own summary.
- **Never `chmod` after the ACL.** What `chmod` does to an existing ACL ranges from masking it to discarding it, depending on the system.
- **A trivial ACL** says nothing beyond the mode. `Result.Trivial` flags it, so a mover can set the mode and skip the ACL where it knows the object has none.
- **A mode set before the ACL carries the owner's bits only.** The group bits of `Result.Mode` are those of the whole group class, which for a POSIX ACL is the mask and can be more than the owning group gets. Set by a `chmod` before the ACL is written, they would be what the owning group has until it is. `Mount.Write` of `linuxfs` sets the special bits with the owner's bits and lets the ACL bring the rest.
- **Special bits.** The sticky and the set-group-id bit of a directory are always carried: both change what the ACL means, and the ACL is written on the understanding that the directory has them. The set-user-id bit, and the set-group-id and sticky bits of what is not a directory, are carried only with `Policy.SpecialBits`.

## A first check

Before any code was written, the two mapping routines of the Linux NFS server were transcribed and compared, decision by decision, with direct implementations of the two access checks described [above](#how-each-model-decides-a-request). It covers files only, with the read, write, append and execute rights and no inheritance flags.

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

So on these rights the server's routine never grants more than its source, and it is often stricter.

Since then the library itself has been compared with the same transcription, on a million generated ACLs in each direction: what it writes for that server is never wider than its source once the server has stored it, and what it reads from that server decides as the server does. The transcription follows GPL code and is not part of this repository. The library's own tests use reference evaluators written from the specifications.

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
| `0x10000000` | none | GENERIC_ALL | see [generic rights](#generic-rights) |
| `0x20000000` | none | GENERIC_EXECUTE | see [generic rights](#generic-rights) |
| `0x40000000` | none | GENERIC_WRITE | see [generic rights](#generic-rights) |
| `0x80000000` | none | GENERIC_READ | see [generic rights](#generic-rights) |

The letters in the examples are those of `nfs4_getfacl`: `r` read data, `w` write data, `a` append, `x` execute, `d` delete, `D` delete child, `t` read attributes, `T` write attributes, `n` read named attributes, `N` write named attributes, `c` read ACL, `C` write ACL, `o` write owner, `y` synchronize.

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
| successful access (audit) | `0x10` | `0x40` | not carried in this version |
| failed access (audit) | `0x20` | `0x80` | not carried in this version |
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
