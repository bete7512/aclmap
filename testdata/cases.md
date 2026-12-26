# Translation cases

Each block below is one translation and the result it must give: the ACL, the level, the mode and the report. `go test` runs every one of them (`TestCases` in `rules_test.go`).

A case names its two ends, `from` and `to`, the way the library prints a system: `posix`, `nfs4`, `nfs4.1`, `linux-nfs-server`, `smb`. Where it matters it also gives the object and the policy. The ACLs are written in the text form of their model: `getfacl`, `nfs4_getfacl`, SDDL. Unless a case says otherwise the object is a file owned by uid 1000 and gid 100, and every case uses this identity table:

```text
u1000  alice@example.com   S-1-5-21-1-2-3-1000
u1001  bob@example.com     S-1-5-21-1-2-3-1001
g100   staff@example.com   S-1-5-21-1-2-3-513
g2001  eng@example.com     S-1-5-21-1-2-3-2001
g2002  qa@example.com      S-1-5-21-1-2-3-2002
g2003  audit@example.com   S-1-5-21-1-2-3-2003
u4000  admins@example.com  S-1-5-32-544
g4000  admins@example.com  S-1-5-32-544
u5000  dana@example.com    S-1-5-21-1-2-3-5000
p5000  -                   S-1-5-21-1-2-3-5000
```

```case
name: posix-to-nfs4
from: posix
to: nfs4
source:
  user::rw-
  user:1001:r--
  group::r--
  group:2003:r--
  mask::r--
  other::---
want:
  A::OWNER@:rwatTcCy
  A::bob@example.com:rtcy
  A::GROUP@:rtcy
  A:g:audit@example.com:rtcy
  A::EVERYONE@:tcy
level: equivalent
mode: 0640
```

```case
name: posix-mode-to-nfs4
from: posix
to: nfs4
object: file mode=0460
want:
  D::OWNER@:wa
  A::OWNER@:rtTcCy
  A::GROUP@:rwatcy
  A::EVERYONE@:tcy
level: lossless
mode: 0460
trivial: true
```

```case
name: posix-to-nfs4-groups-do-not-nest
from: posix
to: nfs4
source:
  user::rw-
  group::---
  group:2001:r--
  group:2002:-w-
  mask::rw-
  other::---
want:
  A::OWNER@:rwatTcCy
  A:g:eng@example.com:rtcy
  D:g:eng@example.com:wa
  A:g:qa@example.com:watcy
  A::GROUP@:tcy
  A::EVERYONE@:tcy
level: conservative
mode: 0660
report:
  stricter groups-not-additive entry=- who=- rights=wa
```

```case
name: posix-to-nfs4-groups-compatible
from: posix
to: nfs4
policy: compatible
source:
  user::rw-
  group::---
  group:2001:r--
  group:2002:-w-
  mask::rw-
  other::---
want:
  A::OWNER@:rwatTcCy
  A::GROUP@:tcy
  A:g:eng@example.com:rtcy
  A:g:qa@example.com:watcy
  A::EVERYONE@:tcy
level: widened
mode: 0660
report:
  wider groups-not-additive entry=- who=- rights=rwa
```

```case
name: posix-to-nfs4-owning-group-named
from: posix
to: nfs4
source:
  user::rw-
  group::r--
  group:100:rw-
  mask::rw-
  other::---
want:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A:g:staff@example.com:rwatcy
  A::EVERYONE@:tcy
level: equivalent
mode: 0660
```

```case
name: posix-to-nfs4-owning-group-named-apart
from: posix
to: nfs4
source:
  user::rwx
  group::r--
  group:100:-w-
  mask::rwx
  other::---
want:
  A::OWNER@:rwaxtTcCy
  A::GROUP@:rtcy
  D::GROUP@:wa
  A:g:staff@example.com:watcy
  A::EVERYONE@:tcy
level: conservative
mode: 0760
report:
  stricter groups-not-additive entry=- who=- rights=wa
```

```case
name: posix-to-nfs4-mask
from: posix
to: nfs4
source:
  user::rw-
  user:1001:rw-
  group::r--
  mask::r--
  other::---
want:
  A::OWNER@:rwatTcCy
  A::bob@example.com:rtcy
  A::GROUP@:rtcy
  A::EVERYONE@:tcy
level: equivalent
mode: 0640
report:
  lost mask-not-preserved entry=- who=- rights=wa
```

```case
name: posix-dir-to-nfs4
from: posix
to: nfs4
object: dir
source:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::r-x
  default:group:2001:rwx
  default:mask::rwx
  default:other::---
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:rxtcy
  A:fdig:eng@example.com:rwaxDtcy
  A:fdi:EVERYONE@:tcy
level: equivalent
mode: 0750
```

```case
name: nfs4-to-posix-partial-write
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  A:g:eng@example.com:rwatcy
  A:g:qa@example.com:rwtcy
  A::EVERYONE@:rtcy
want:
  user::rw-
  group::r--
  group:2001:rw-
  group:2002:r--
  mask::rw-
  other::r--
level: conservative
mode: 0664
report:
  stricter bits-narrowed entry=3 who=group:qa@example.com rights=w
```

```case
name: nfs4-to-posix-group-deny
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  D:g:qa@example.com:wa
  A:g:eng@example.com:rwatcy
  A::EVERYONE@:rtcy
want:
  user::rw-
  group::r--
  group:2001:r--
  group:2002:r--
  mask::r--
  other::r--
level: conservative
mode: 0644
report:
  stricter bits-narrowed entry=3 who=group:eng@example.com rights=wa
```

```case
name: nfs4-to-posix-round-trip
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  A::bob@example.com:rtcy
  A::GROUP@:rtcy
  A:g:audit@example.com:rtcy
  A::EVERYONE@:tcy
want:
  user::rw-
  user:1001:r--
  group::r--
  group:2003:r--
  mask::r--
  other::---
level: equivalent
mode: 0640
```

```case
name: nfs4-to-posix-deny-implicit
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  D:g:qa@example.com:rtc
  A::EVERYONE@:rtcy
error: not-representable
```

```case
name: nfs4-to-posix-deny-implicit-widened
from: nfs4
to: posix
policy: widen-implicit
source:
  A::OWNER@:rwatTcCy
  D:g:qa@example.com:rtc
  A::EVERYONE@:rtcy
want:
  user::rw-
  group::---
  group:2002:---
  mask::r--
  other::r--
level: widened
mode: 0644
report:
  wider implicit-right entry=2 who=group:qa@example.com rights=tc
  stricter bits-narrowed entry=3 who=EVERYONE@ rights=r
```

```case
name: nfs4-dir-to-posix
from: nfs4
to: posix
object: dir
source:
  A:fd:OWNER@:rwaxDtTcCy
  A:fd:GROUP@:rxtcy
  A:fdg:eng@example.com:rwaxDtcy
  A:fd:EVERYONE@:tcy
want:
  user::rwx
  group::r-x
  group:2001:rwx
  mask::rwx
  other::---
  default:user::rwx
  default:group::r-x
  default:group:2001:rwx
  default:mask::rwx
  default:other::---
level: equivalent
mode: 0770
```

```case
name: nfs4-dir-to-posix-file-inherit
from: nfs4
to: posix
object: dir
source:
  A::OWNER@:rwaxDtTcCy
  A:f:GROUP@:rtcy
  A::EVERYONE@:tcy
want:
  user::rwx
  group::r--
  other::---
  default:user::---
  default:group::---
  default:other::---
level: conservative
mode: 0740
trivial: false
report:
  stricter inheritance-narrowed entry=2 who=GROUP@ rights=r
```

```case
name: nfs4-to-posix-unmapped-allow
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  A::carol@example.com:rtcy
  A::EVERYONE@:tcy
want:
  user::rw-
  group::---
  other::---
level: conservative
mode: 0600
trivial: true
report:
  stricter principal-unmapped entry=2 who=user:carol@example.com rights=r
```

```case
name: nfs4-to-posix-unmapped-deny
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  D::carol@example.com:r
  A::EVERYONE@:rtcy
error: unmappable
```

```case
name: nfs4-to-linux-nfs-server
from: nfs4
to: linux-nfs-server
source:
  A::OWNER@:rwatTcCy
  D:g:qa@example.com:wa
  A:g:eng@example.com:rwatcy
  A::EVERYONE@:rtcy
want:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A:g:eng@example.com:rtcy
  A:g:qa@example.com:rtcy
  A::EVERYONE@:rtcy
level: conservative
mode: 0644
report:
  stricter bits-narrowed entry=3 who=group:eng@example.com rights=wa
```

```case
name: smb-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;0x1301bf;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-513)(A;;0x1200a9;;;S-1-5-21-1-2-3-2001)
want:
  user::rwx
  group::r-x
  group:2001:r-x
  mask::r-x
  other::---
level: equivalent
mode: 0750
owner: 1000:100
report:
  lost right-not-representable entry=1 who=sid:S-1-5-21-1-2-3-1000 rights=d
```

```case
name: smb-to-posix-deny-full-control
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(D;;FA;;;S-1-5-21-1-2-3-2002)(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;WD)
error: not-representable
```

```case
name: smb-dir-to-nfs4.1
from: smb
to: nfs4.1
object: dir
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:PAI(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;S-1-5-21-1-2-3-513)(A;;0x1200a9;;;WD)
want:
  # acl-flags: 0x3
  A:fd:alice@example.com:rwaxdDtTnNcCoy
  A:fdi:OWNER@:rwaxdDtTnNcCoy
  A:fdg:staff@example.com:rxtncy
  A::EVERYONE@:rxtncy
level: equivalent
owner: 1000:100
```

```case
name: smb-generic-allow-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;GA;;;S-1-5-21-1-2-3-1001)(A;;FR;;;WD)
want:
  user::rwx
  group::r--
  other::r--
level: conservative
owner: 1000:100
mode: 0744
trivial: true
report:
  lost right-not-representable entry=1 who=sid:S-1-5-21-1-2-3-1000 rights=do
  stricter generic-rights-unmapped entry=2 who=sid:S-1-5-21-1-2-3-1001 rights=rwaxdDtTnNcCoy
  lost flag-not-representable entry=- who=- rights=-
```

```case
name: smb-generic-deny-to-nfs4
from: smb
to: nfs4
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(D;;GW;;;S-1-5-21-1-2-3-1001)(A;;0x12019f;;;WD)
want:
  A::alice@example.com:rwaxdDtTnNcCoy
  D::bob@example.com:waTNcy
  A::EVERYONE@:rwatTnNcy
level: conservative
owner: 1000:100
report:
  stricter generic-rights-unmapped entry=2 who=sid:S-1-5-21-1-2-3-1001 rights=waTNcy
  lost flag-not-representable entry=- who=- rights=-
```

```case
name: smb-generic-dir-to-nfs4
from: smb
to: nfs4
object: dir
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(A;OICI;GRGX;;;S-1-5-21-1-2-3-2001)
want:
  A:fd:alice@example.com:rwaxdDtTnNcCoy
  A:fdig:eng@example.com:rxtncy
level: conservative
owner: 1000:100
report:
  stricter generic-rights-unmapped entry=2 who=sid:S-1-5-21-1-2-3-2001 rights=rxtncy
  lost flag-not-representable entry=- who=- rights=-
```

```case
name: smb-generic-dir-to-smb
from: smb
to: smb
object: dir
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(A;OICI;GRGX;;;S-1-5-21-1-2-3-2001)
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(A;OICIIO;GRGX;;;S-1-5-21-1-2-3-2001)
level: conservative
report:
  stricter generic-rights-unmapped entry=2 who=sid:S-1-5-21-1-2-3-2001 rights=rxtncy
```

```case
name: smb-generic-inherit-only-to-smb
from: smb
to: smb
object: dir
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(A;OICIIO;GA;;;CO)(A;OICIIO;GRGX;;;S-1-5-21-1-2-3-2001)
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1000)(A;OICIIO;GA;;;CO)(A;OICIIO;GRGX;;;S-1-5-21-1-2-3-2001)
level: lossless
```

```case
name: nfs4-to-smb
from: nfs4
to: smb
source:
  A::OWNER@:rwatTcCy
  A:g:eng@example.com:rtcy
  A::EVERYONE@:tcy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x160187;;;S-1-5-21-1-2-3-1000)(A;;0x120081;;;S-1-5-21-1-2-3-2001)(A;;0x120080;;;WD)
level: equivalent
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  exact open-rights-missing entry=2 who=group:eng@example.com rights=n
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-to-smb-deny-after-allow
from: nfs4
to: smb
source:
  A::OWNER@:rwatTcCy
  A:g:eng@example.com:rtcy
  D:g:qa@example.com:r
  A::EVERYONE@:rtcy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x160187;;;S-1-5-21-1-2-3-1000)(A;;0x120081;;;S-1-5-21-1-2-3-2001)(D;;0x1;;;S-1-5-21-1-2-3-2002)(A;;0x120081;;;WD)
level: equivalent
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  exact open-rights-missing entry=2 who=group:eng@example.com rights=n
  exact open-rights-missing entry=4 who=EVERYONE@ rights=n
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact order-not-canonical entry=- who=- rights=-
```

```case
name: posix-mode-to-smb
from: posix
to: smb
object: file mode=0640
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-513)(A;;0x120080;;;WD)
level: equivalent
trivial: false
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: posix-mode-to-smb-deny
from: posix
to: smb
object: file mode=0604
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;0x120080;;;S-1-5-21-1-2-3-513)(D;;0x9;;;S-1-5-21-1-2-3-513)(A;;FR;;;WD)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
  exact order-not-canonical entry=- who=- rights=-
```

```case
name: posix-to-posix
from: posix
to: posix
source:
  user::rw-
  user:1001:r--
  group::r--
  mask::r--
  other::---
want:
  user::rw-
  user:1001:r--
  group::r--
  mask::r--
  other::---
level: lossless
mode: 0640
```

```case
name: smb-generic-allow-with-nothing-left-to-smb
from: smb
to: smb
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;GR;;;S-1-5-21-1-2-3-1001)(A;;GR;;;S-1-3-4)
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x0;;;OW)
level: conservative
report:
  stricter generic-rights-unmapped entry=2 who=sid:S-1-5-21-1-2-3-1001 rights=rtncy
  stricter generic-rights-unmapped entry=3 who=OWNER@ rights=rtncy
```

```case
name: smb-creator-generic-to-smb
from: smb
to: smb
object: dir
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;OICI;GA;;;CO)
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)(A;OICI;GA;;;CO)
level: lossless
```

```case
name: posix-sticky-dir-to-nfs4
from: posix
to: nfs4
object: dir mode=1777
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxtcy
  A::EVERYONE@:rwaxtcy
level: lossless
mode: 1777
trivial: true
```

```case
name: posix-sticky-dir-acl-to-nfs4
from: posix
to: nfs4
object: dir mode=1770
source:
  user::rwx
  group::r-x
  group:2001:rwx
  mask::rwx
  other::---
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A:g:eng@example.com:rwaxtcy
  A::EVERYONE@:tcy
level: equivalent
mode: 1770
```

```case
name: posix-sticky-dir-to-linux-nfs-server
from: posix
to: linux-nfs-server
object: dir mode=1777
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxDtcy
  A::EVERYONE@:rwaxDtcy
level: lossless
mode: 1777
trivial: true
```

```case
name: posix-sticky-dir-to-smb
from: posix
to: smb
object: dir mode=1777
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601ff;;;S-1-5-21-1-2-3-1000)(A;;0x1201bf;;;S-1-5-21-1-2-3-513)(A;;0x1201bf;;;WD)
level: conservative
report:
  stricter sticky-not-preserved entry=- who=- rights=D
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: nfs4-sticky-dir-to-posix
from: nfs4
to: posix
object: dir mode=1777
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxtcy
  A::EVERYONE@:rwaxtcy
want:
  user::rwx
  group::rwx
  other::rwx
level: equivalent
mode: 1777
trivial: true
```

```case
name: nfs4-sticky-dir-explicit-delete-to-posix
from: nfs4
to: posix
object: dir mode=1777
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxDtcy
  A::EVERYONE@:rwaxDtcy
want:
  user::rwx
  group::rwx
  other::rwx
level: conservative
mode: 1777
trivial: true
report:
  stricter bits-narrowed entry=2 who=GROUP@ rights=D
  stricter bits-narrowed entry=3 who=EVERYONE@ rights=D
```

```case
name: nfs4-sticky-dir-deny-delete-to-posix
from: nfs4
to: posix
object: dir mode=1775
source:
  A::OWNER@:rwaxDtTcCy
  D:g:eng@example.com:D
  A:g:eng@example.com:rwaxtcy
  A::EVERYONE@:rxtcy
want:
  user::rwx
  group::r-x
  group:2001:r-x
  mask::r-x
  other::r-x
level: conservative
mode: 1755
report:
  stricter bits-narrowed entry=3 who=group:eng@example.com rights=wa
```

```case
name: nfs4-sticky-dir-to-smb
from: nfs4
to: smb
object: dir mode=1777
source:
  A::OWNER@:rwaxDtTcCy
  A:fd:EVERYONE@:rwaxDtcy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601e7;;;S-1-5-21-1-2-3-1000)(A;;0x1200a7;;;WD)(A;OICIIO;0x1200e7;;;WD)
level: conservative
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  exact open-rights-missing entry=2 who=EVERYONE@ rights=TnN
  stricter sticky-not-preserved entry=2 who=EVERYONE@ rights=D
  stricter sticky-not-preserved entry=- who=- rights=D
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: posix-to-linux-nfs-server-groups
from: posix
to: linux-nfs-server
source:
  user::rw-
  group::---
  group:2001:r--
  group:2002:-w-
  mask::rw-
  other::---
want:
  A::OWNER@:rwatTcCy
  A::GROUP@:tcy
  A:g:eng@example.com:rtcy
  A:g:qa@example.com:watcy
  A::EVERYONE@:tcy
level: equivalent
mode: 0660
```

```case
name: linux-nfs-server-to-posix
from: linux-nfs-server
to: posix
object: file mode=0660
source:
  A::OWNER@:rwatTcCy
  A::GROUP@:tcy
  A:g:eng@example.com:rtcy
  A:g:qa@example.com:watcy
  A::EVERYONE@:tcy
want:
  user::rw-
  group::---
  group:2001:r--
  group:2002:-w-
  mask::rw-
  other::---
level: equivalent
mode: 0660
```

```case
name: linux-nfs-server-to-nfs4
from: linux-nfs-server
to: nfs4
object: file mode=0660
source:
  A::OWNER@:rwatTcCy
  A::GROUP@:tcy
  A:g:eng@example.com:rtcy
  A:g:qa@example.com:watcy
  A::EVERYONE@:tcy
want:
  A::OWNER@:rwatTcCy
  A:g:eng@example.com:rtcy
  D:g:eng@example.com:wa
  A:g:qa@example.com:watcy
  A::GROUP@:tcy
  A::EVERYONE@:tcy
level: conservative
mode: 0660
report:
  stricter groups-not-additive entry=- who=- rights=wa
```

```case
name: nfs4-as-written-to-nfs4.1
from: nfs4
to: nfs4.1
source:
  A::OWNER@:rwatTcCy
  A::GROUP@:tcy
  A:g:eng@example.com:rtcy
  A:g:qa@example.com:watcy
  A::EVERYONE@:tcy
want:
  # acl-flags: 0x0
  A::OWNER@:rwatTcCy
  A::GROUP@:tcy
  A:g:eng@example.com:rtcy
  A:g:qa@example.com:watcy
  A::EVERYONE@:tcy
level: lossless
mode: 0660
```

```case
name: linux-nfs-server-mask-in-the-mode-to-posix
from: linux-nfs-server
to: posix
object: file mode=0660
source:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A::EVERYONE@:tcy
want:
  user::rw-
  group::r--
  mask::rw-
  other::---
level: equivalent
mode: 0660
trivial: false
```

```case
name: linux-nfs-server-mode-only-to-posix
from: linux-nfs-server
to: posix
object: file mode=0640
source:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A::EVERYONE@:tcy
want:
  user::rw-
  group::r--
  other::---
level: lossless
mode: 0640
trivial: true
```

```case
name: linux-nfs-server-mask-in-the-mode-to-nfs4
from: linux-nfs-server
to: nfs4
object: file mode=0660
source:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A::EVERYONE@:tcy
want:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A::EVERYONE@:tcy
level: equivalent
mode: 0640
trivial: true
```

```case
name: posix-to-nfs4-empty-mask
from: posix
to: nfs4
source:
  user::rw-
  user:1001:rw-
  group::r--
  mask::---
  other::r--
want:
  A::OWNER@:rwatTcCy
  D::bob@example.com:r
  A::bob@example.com:tcy
  A::GROUP@:tcy
  D::GROUP@:r
  A::EVERYONE@:rtcy
level: conservative
mode: 0604
report:
  lost mask-not-preserved entry=- who=- rights=rwa
  stricter mask-not-preserved entry=- who=- rights=r
```

```case
name: posix-to-linux-nfs-server-empty-mask
from: posix
to: linux-nfs-server
source:
  user::rw-
  user:1001:rw-
  group::r--
  mask::---
  other::r--
want:
  A::OWNER@:rwatTcCy
  D::bob@example.com:r
  A::bob@example.com:tcy
  A::GROUP@:tcy
  D::GROUP@:r
  A::EVERYONE@:rtcy
level: equivalent
mode: 0604
report:
  lost mask-not-preserved entry=- who=- rights=rwa
```

```case
name: nfs4-dir-other-beyond-entries-to-posix
from: nfs4
to: posix
object: dir mode=0750
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  D:fdig:eng@example.com:r
  A:fdig:eng@example.com:xtcy
  D:fdi:GROUP@:r
  A:fdi:GROUP@:tcy
  A:fdi:EVERYONE@:rtcy
want:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::---
  default:group:2001:--x
  default:mask::r-x
  default:other::r--
level: equivalent
mode: 0750
```

```case
name: nfs4-dir-other-beyond-entries-to-linux-nfs-server
from: nfs4
to: linux-nfs-server
object: dir mode=0750
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  D:fdig:eng@example.com:r
  A:fdig:eng@example.com:xtcy
  D:fdi:GROUP@:r
  A:fdi:GROUP@:tcy
  A:fdi:EVERYONE@:rtcy
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:eng@example.com:xtcy
  A:fdi:EVERYONE@:tcy
level: conservative
mode: 0750
report:
  stricter bits-narrowed entry=- who=EVERYONE@ rights=r
```

```case
name: posix-dir-default-server-mask-to-linux-nfs-server
from: posix
to: linux-nfs-server
object: dir mode=0750
source:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::---
  default:group:2001:--x
  default:mask::--x
  default:other::r--
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:eng@example.com:xtcy
  D:fdi:GROUP@:r
  D:fdig:eng@example.com:r
  A:fdi:EVERYONE@:rtcy
level: equivalent
mode: 0750
```

```case
name: posix-dir-default-other-beyond-entries-to-linux-nfs-server
from: posix
to: linux-nfs-server
object: dir mode=0750
source:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::---
  default:group:2001:--x
  default:mask::rwx
  default:other::r--
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:eng@example.com:xtcy
  A:fdi:EVERYONE@:tcy
level: conservative
mode: 0750
report:
  stricter bits-narrowed entry=- who=EVERYONE@ rights=r
```

```case
name: posix-dir-default-other-shares-with-entries-to-linux-nfs-server
from: posix
to: linux-nfs-server
object: dir mode=0750
source:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::---
  default:group:2001:--x
  default:mask::rwx
  default:other::r-x
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:eng@example.com:xtcy
  D:fdi:GROUP@:x
  A:fdi:EVERYONE@:xtcy
level: conservative
mode: 0750
report:
  stricter bits-narrowed entry=- who=EVERYONE@ rights=r
```

```case
name: posix-dir-default-names-nobody-to-linux-nfs-server
from: posix
to: linux-nfs-server
object: dir mode=0750
source:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::---
  default:other::r-x
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  D:fdi:GROUP@:rx
  A:fdi:EVERYONE@:rxtcy
level: equivalent
mode: 0750
```

```case
name: posix-dir-default-other-beyond-entries-to-nfs4
from: posix
to: nfs4
object: dir mode=0750
source:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::---
  default:group:2001:--x
  default:mask::rwx
  default:other::r--
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:eng@example.com:xtcy
  D:fdi:GROUP@:r
  D:fdig:eng@example.com:r
  A:fdi:EVERYONE@:rtcy
level: equivalent
mode: 0750
```

```case
name: linux-nfs-server-dir-default-other-beyond-entries-to-posix
from: linux-nfs-server
to: posix
object: dir mode=0750
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:eng@example.com:xtcy
  D:fdi:GROUP@:r
  D:fdig:eng@example.com:r
  A:fdi:EVERYONE@:rtcy
want:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::---
  default:group:2001:--x
  default:mask::r-x
  default:other::r--
level: conservative
mode: 0750
report:
  stricter mask-not-preserved entry=- who=- rights=r
```

```case
name: linux-nfs-server-dir-default-names-nobody-to-posix
from: linux-nfs-server
to: posix
object: dir mode=0770
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxDtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:rxtcy
  A:fdi:EVERYONE@:tcy
want:
  user::rwx
  group::rwx
  other::---
  default:user::rwx
  default:group::r-x
  default:other::---
level: equivalent
mode: 0770
```

```case
name: linux-nfs-server-dir-default-names-its-group-to-posix
from: linux-nfs-server
to: posix
object: dir mode=2750
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:xtcy
  A:fdig:staff@example.com:xtcy
  D:fdi:GROUP@:r
  D:fdig:staff@example.com:r
  A:fdi:EVERYONE@:rtcy
want:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::--x
  default:group:100:--x
  default:mask::r-x
  default:other::r--
level: equivalent
mode: 2750
```

```case
name: linux-nfs-server-dir-default-other-beyond-entries-to-linux-nfs-server
from: linux-nfs-server
to: linux-nfs-server
object: dir mode=0750
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:eng@example.com:xtcy
  D:fdi:GROUP@:r
  D:fdig:eng@example.com:r
  A:fdi:EVERYONE@:rtcy
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:eng@example.com:xtcy
  A:fdi:EVERYONE@:tcy
level: conservative
mode: 0750
report:
  stricter mask-not-preserved entry=- who=- rights=r
  stricter bits-narrowed entry=- who=EVERYONE@ rights=r
```

```case
name: posix-to-nfs4-unmapped-user-exact
from: posix
to: nfs4
source:
  user::rw-
  user:1777:r--
  group::r--
  mask::r--
  other::r--
want:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A::EVERYONE@:rtcy
level: equivalent
mode: 0644
trivial: true
report:
  exact principal-unmapped entry=- who=uid:1777 rights=-
```

```case
name: posix-to-nfs4-unmapped-user-stricter
from: posix
to: nfs4
source:
  user::rw-
  user:1777:rw-
  group::r--
  mask::rw-
  other::r--
want:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A::EVERYONE@:rtcy
level: conservative
mode: 0644
trivial: true
report:
  stricter principal-unmapped entry=- who=uid:1777 rights=wa
```

```case
name: posix-to-nfs4-unmapped-user-limits
from: posix
to: nfs4
source:
  user::rw-
  user:1777:---
  group::r--
  mask::r--
  other::r--
error: unmappable
```

```case
name: nfs4-to-smb-unmapped-allow-arrives
from: nfs4
to: smb
source:
  A::OWNER@:rwatTcCy
  A::carol@example.com:rtcy
  A::EVERYONE@:rtcy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x160187;;;S-1-5-21-1-2-3-1000)(A;;0x120081;;;WD)
level: equivalent
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  exact principal-unmapped entry=2 who=user:carol@example.com rights=-
  exact open-rights-missing entry=3 who=EVERYONE@ rights=n
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-to-smb-unmapped-allow-lost
from: nfs4
to: smb
source:
  A::OWNER@:rwatTcCy
  A::carol@example.com:rwatcy
  A::EVERYONE@:rtcy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x160187;;;S-1-5-21-1-2-3-1000)(A;;0x120081;;;WD)
level: conservative
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  stricter principal-unmapped entry=2 who=user:carol@example.com rights=wa
  exact open-rights-missing entry=3 who=EVERYONE@ rights=n
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: smb-to-posix-unmapped-sid
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FR;;;S-1-5-21-9-9-9-500)(D;;0x1;;;S-1-5-21-1-2-3-1000)(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;WD)
want:
  user::-wx
  group::r--
  other::r--
level: conservative
mode: 0344
trivial: true
owner: 1000:100
report:
  stricter principal-unmapped entry=1 who=sid:S-1-5-21-9-9-9-500 rights=r
  lost right-not-representable entry=3 who=sid:S-1-5-21-1-2-3-1000 rights=do
```

```case
name: smb-unmapped-owner-to-nfs4
from: smb
to: nfs4
source:
  O:S-1-5-21-9-9-9-500G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-2001)
want:
  A:g:eng@example.com:rwaxdDtTnNcCoy
level: conservative
owner: -
report:
  stricter principal-unmapped entry=- who=sid:S-1-5-21-9-9-9-500 rights=-
```

```case
name: smb-unmapped-owner-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-9-9-9-500G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-2001)
error: unmappable
```

```case
name: nfs4-to-posix-authenticated
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  A::AUTHENTICATED@:rtcy
  A::EVERYONE@:tcy
want:
  user::rw-
  group::---
  other::---
level: conservative
mode: 0600
trivial: true
report:
  stricter ace-dropped entry=2 who=AUTHENTICATED@ rights=r
```

```case
name: nfs4-to-posix-authenticated-covered
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  A::AUTHENTICATED@:rtcy
  A::EVERYONE@:rtcy
want:
  user::rw-
  group::r--
  other::r--
level: equivalent
mode: 0644
trivial: true
report:
  exact ace-dropped entry=2 who=AUTHENTICATED@ rights=-
```

```case
name: smb-sid-user-and-group-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;FR;;;BA)
want:
  user::rwx
  user:4000:r--
  group::---
  group:4000:r--
  mask::r--
  other::---
level: equivalent
owner: 1000:100
mode: 0740
report:
  lost right-not-representable entry=1 who=sid:S-1-5-21-1-2-3-1000 rights=do
```

```case
name: smb-group-owner-to-nfs4
from: smb
to: nfs4
source:
  O:BAG:S-1-5-21-1-2-3-513D:(A;;FR;;;BA)(A;;FR;;;S-1-5-21-1-2-3-2001)
want:
  A:g:admins@example.com:cC
  A::admins@example.com:rtncy
  A:g:admins@example.com:rtncy
  A:g:eng@example.com:rtncy
level: equivalent
owner: 4000:100
report:
  exact entries-manufactured entry=- who=sid:S-1-5-32-544 rights=-
```

```case
name: smb-group-owner-to-posix
from: smb
to: posix
source:
  O:BAG:S-1-5-21-1-2-3-513D:(A;;FR;;;BA)(A;;FR;;;S-1-5-21-1-2-3-2001)
want:
  user::r--
  group::---
  group:2001:r--
  group:4000:r--
  mask::r--
  other::---
level: equivalent
owner: 4000:100
mode: 0440
report:
  lost right-not-representable entry=- who=sid:S-1-5-32-544 rights=C
```

```case
name: posix-uid-and-gid-one-sid-to-smb
from: posix
to: smb
source:
  user::rw-
  user:4000:rw-
  group::r--
  group:4000:r--
  mask::rw-
  other::---
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-513)(A;;FR;;;BA)(A;;0x120080;;;WD)
level: conservative
report:
  stricter principal-ambiguous entry=- who=uid:4000 rights=rwa
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: posix-user-face-of-a-group-to-smb
from: posix
to: smb
source:
  user::rw-
  user:4000:rw-
  group::r--
  mask::rw-
  other::---
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-513)(A;;0x120080;;;WD)
level: conservative
report:
  stricter principal-ambiguous entry=- who=uid:4000 rights=rwa
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: posix-owner-shares-sid-to-smb
from: posix
to: smb
object: file owner=4000:100
source:
  user::rw-
  group::r--
  group:4000:r--
  mask::r--
  other::---
error: unmappable
```

```case
name: nfs4-owner-named-in-its-acl-shares-sid-to-smb
from: nfs4
to: smb
object: file owner=4000:100
source:
  A::OWNER@:rwatTcCy
  A::4000:r
  A::GROUP@:rtcy
  A::EVERYONE@:tcy
error: unmappable
```

```case
name: nfs4-number-and-name-one-uid-to-posix
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  A::1001:rtcy
  A::bob@example.com:watcy
  A::EVERYONE@:tcy
want:
  user::rw-
  group::---
  other::---
level: conservative
mode: 0600
trivial: true
report:
  stricter principal-ambiguous entry=2 who=user:1001 rights=r
  stricter principal-ambiguous entry=3 who=user:bob@example.com rights=wa
```

```case
name: nfs4-number-and-name-one-uid-deny-to-posix
from: nfs4
to: posix
source:
  A::OWNER@:rwatTcCy
  D::1001:r
  A::bob@example.com:rwatcy
  A::EVERYONE@:rtcy
error: unmappable
```

```case
name: nfs4-number-and-name-to-nfs4
from: nfs4
to: nfs4
source:
  A::OWNER@:rwatTcCy
  A::1001:rtcy
  A::bob@example.com:watcy
  A::EVERYONE@:tcy
want:
  A::OWNER@:rwatTcCy
  A::1001:rtcy
  A::bob@example.com:watcy
  A::EVERYONE@:tcy
level: lossless
```

```case
name: posix-private-group-to-smb
from: posix
to: smb
object: owner=5000:5000
source:
  user::rw-
  group::r--
  other::r--
want:
  O:S-1-5-21-1-2-3-5000G:S-1-5-21-1-2-3-5000D:P(A;;0x16019f;;;S-1-5-21-1-2-3-5000)(A;;FR;;;S-1-5-21-1-2-3-5000)(A;;FR;;;WD)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: smb-private-group-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-5000G:S-1-5-21-1-2-3-5000D:P(A;;0x16019f;;;S-1-5-21-1-2-3-5000)(A;;FR;;;S-1-5-21-1-2-3-5000)(A;;FR;;;WD)
want:
  user::rw-
  group::r--
  other::r--
level: equivalent
mode: 0644
owner: 5000:5000
report:
  lost flag-not-representable entry=- who=- rights=-
```

```case
name: posix-private-group-more-than-owner-to-smb
from: posix
to: smb
object: owner=5000:5000
source:
  user::r--
  group::rw-
  other::---
want:
  O:S-1-5-21-1-2-3-5000G:S-1-5-21-1-2-3-5000D:P(D;;0x16;;;S-1-5-21-1-2-3-5000)(A;;0x160189;;;S-1-5-21-1-2-3-5000)(A;;0x12019f;;;S-1-5-21-1-2-3-5000)(A;;0x120080;;;WD)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: posix-names-private-group-to-smb
from: posix
to: smb
source:
  user::rw-
  group::r--
  group:5000:rw-
  mask::rw-
  other::---
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-513)(A;;0x12019f;;;S-1-5-21-1-2-3-5000)(A;;0x120080;;;WD)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: smb-private-group-ace-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-513)(A;;0x12019f;;;S-1-5-21-1-2-3-5000)(A;;0x120080;;;WD)
want:
  user::rw-
  user:5000:rw-
  group::r--
  mask::rw-
  other::---
level: equivalent
mode: 0660
owner: 1000:100
report:
  lost right-not-representable entry=3 who=sid:S-1-5-21-1-2-3-5000 rights=T
  lost flag-not-representable entry=- who=- rights=-
```

```case
name: nfs4-private-group-to-smb
from: nfs4
to: smb
object: owner=5000:5000
source:
  A::OWNER@:rwatTcCy
  A::GROUP@:rtcy
  A::EVERYONE@:rtcy
want:
  O:S-1-5-21-1-2-3-5000G:S-1-5-21-1-2-3-5000D:P(A;;0x160187;;;S-1-5-21-1-2-3-5000)(A;;0x120081;;;S-1-5-21-1-2-3-5000)(A;;0x120081;;;WD)
level: equivalent
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  exact open-rights-missing entry=2 who=GROUP@ rights=n
  exact open-rights-missing entry=3 who=EVERYONE@ rights=n
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: nfs4-to-posix-deny-owner-acl
from: nfs4
to: posix
source:
  D::OWNER@:C
  A::OWNER@:rwatTcy
  A::EVERYONE@:rtcy
want:
  user::rw-
  group::r--
  other::r--
level: equivalent
mode: 0644
trivial: true
```

```case
name: nfs4-to-posix-deny-owner-attrs
from: nfs4
to: posix
source:
  D::OWNER@:T
  A::OWNER@:rwatcCy
  A::EVERYONE@:rtcy
error: not-representable
```

```case
name: smb-deny-change-permissions-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(D;;WDWO;;;S-1-5-21-1-2-3-2001)(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-2001)
want:
  user::rwx
  group::---
  group:2001:r-x
  mask::r-x
  other::---
level: equivalent
mode: 0750
owner: 1000:100
report:
  lost right-not-representable entry=2 who=sid:S-1-5-21-1-2-3-1000 rights=do
```

```case
name: smb-deny-read-permissions-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(D;;RC;;;S-1-5-21-1-2-3-2001)(A;;FA;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-2001)
error: not-representable
```

```case
name: smb-owner-rights-to-nfs4
from: smb
to: nfs4
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FR;;;OW)(A;;FA;;;S-1-5-21-1-2-3-2001)
error: not-representable
```

```case
name: smb-owner-rights-to-nfs4-widened
from: smb
to: nfs4
policy: widen-implicit
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FR;;;OW)(A;;FA;;;S-1-5-21-1-2-3-2001)
want:
  A::OWNER@:rtncy
  A:g:eng@example.com:rwaxdDtTnNcCoy
level: widened
owner: 1000:100
report:
  wider implicit-right entry=1 who=OWNER@ rights=C
```

```case
name: smb-owner-rights-full-to-nfs4
from: smb
to: nfs4
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;OW)(A;;FR;;;WD)
want:
  A::OWNER@:rwaxdDtTnNcCoy
  A::EVERYONE@:rtncy
level: equivalent
owner: 1000:100
```

```case
name: smb-owner-rights-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FR;;;OW)(A;;FA;;;S-1-5-21-1-2-3-2001)
error: not-representable
```

```case
name: smb-owner-rights-to-posix-widened
from: smb
to: posix
policy: widen-implicit
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FR;;;OW)(A;;FA;;;S-1-5-21-1-2-3-2001)
want:
  user::r--
  group::---
  group:2001:rwx
  mask::rwx
  other::---
level: widened
mode: 0470
owner: 1000:100
report:
  wider implicit-right entry=1 who=OWNER@ rights=C
  lost right-not-representable entry=2 who=sid:S-1-5-21-1-2-3-2001 rights=dTCo
  stricter bits-narrowed entry=2 who=sid:S-1-5-21-1-2-3-2001 rights=wax
```

```case
name: smb-owner-rights-full-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;OW)(A;;FR;;;WD)
want:
  user::rwx
  group::r--
  other::r--
level: equivalent
mode: 0744
trivial: true
owner: 1000:100
report:
  lost right-not-representable entry=1 who=OWNER@ rights=do
```

```case
name: smb-null-dacl-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:NO_ACCESS_CONTROL
want:
  user::rwx
  group::rwx
  other::rwx
level: equivalent
mode: 0777
trivial: true
owner: 1000:100
report:
  exact entries-manufactured entry=- who=- rights=-
  lost right-not-representable entry=- who=EVERYONE@ rights=dTCo
```

```case
name: smb-null-dacl-to-nfs4
from: smb
to: nfs4
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:NO_ACCESS_CONTROL
want:
  A::EVERYONE@:rwaxdDtTnNcCoy
level: equivalent
owner: 1000:100
report:
  exact entries-manufactured entry=- who=- rights=-
```

```case
name: smb-empty-dacl-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:
want:
  user::---
  group::---
  other::---
level: equivalent
mode: 0000
trivial: true
owner: 1000:100
```

```case
name: smb-no-dacl-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513
error: invalid
```

```case
name: nfs4-dir-to-smb-last-inherit
from: nfs4
to: smb
object: dir
source:
  A::OWNER@:rwaxDtTcCy
  A:fd:carol@example.com:rxtcy
  A::EVERYONE@:tcy
error: unmappable
```

```case
name: nfs4-dir-to-smb-last-inherit-widened
from: nfs4
to: smb
object: dir
policy: widen-children
source:
  A::OWNER@:rwaxDtTcCy
  A:fd:carol@example.com:rxtcy
  A::EVERYONE@:tcy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601e7;;;S-1-5-21-1-2-3-1000)(A;;0x120080;;;WD)
level: widened
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  stricter principal-unmapped entry=2 who=user:carol@example.com rights=rxtcy
  wider inheritance-narrowed entry=- who=- rights=-
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: posix-dir-to-smb
from: posix
to: smb
object: dir
source:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::r-x
  default:other::---
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601ff;;;S-1-5-21-1-2-3-1000)(A;;0x1200a9;;;S-1-5-21-1-2-3-513)(A;;0x120080;;;WD)(A;OICIIO;0x1601ff;;;CO)(A;OICIIO;0x1200a9;;;CG)(A;OICIIO;0x120080;;;WD)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: nfs4-dir-to-smb-last-inherit-below
from: nfs4
to: smb
object: dir mode=750
source:
  A::OWNER@:rwaxDtTcCy
  A:fdg:ghost@example.com:rxtcy
  A:fdng:qa@example.com:rxtcy
error: unmappable
```

```case
name: nfs4-dir-to-smb-last-inherit-below-widened
from: nfs4
to: smb
policy: widen-children
object: dir mode=750
source:
  A::OWNER@:rwaxDtTcCy
  A:fdg:ghost@example.com:rxtcy
  A:fdng:qa@example.com:rxtcy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601e7;;;S-1-5-21-1-2-3-1000)(A;OICINP;0x1200a1;;;S-1-5-21-1-2-3-2002)
level: widened
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  stricter principal-unmapped entry=2 who=group:ghost@example.com rights=rxtcy
  exact open-rights-missing entry=3 who=group:qa@example.com rights=n
  wider inheritance-narrowed entry=- who=- rights=-
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: smb-inherited-to-posix
from: smb
to: posix
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:AI(A;ID;FA;;;S-1-5-21-1-2-3-1000)(A;ID;0x1200a9;;;S-1-5-21-1-2-3-2001)
want:
  user::rwx
  group::---
  group:2001:r-x
  mask::r-x
  other::---
level: equivalent
mode: 0750
owner: 1000:100
report:
  lost flag-not-representable entry=1 who=sid:S-1-5-21-1-2-3-1000 rights=-
  lost right-not-representable entry=1 who=sid:S-1-5-21-1-2-3-1000 rights=do
  lost flag-not-representable entry=2 who=sid:S-1-5-21-1-2-3-2001 rights=-
  lost flag-not-representable entry=- who=- rights=-
```

```case
name: smb-inherited-to-smb
from: smb
to: smb
source:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:AI(A;ID;FA;;;S-1-5-21-1-2-3-1000)(A;ID;0x1200a9;;;S-1-5-21-1-2-3-2001)
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:ARAI(A;ID;FA;;;S-1-5-21-1-2-3-1000)(A;ID;0x1200a9;;;S-1-5-21-1-2-3-2001)
level: lossless
```

```case
name: nfs4.1-inherited-to-smb
from: nfs4.1
to: smb
source:
  # acl-flags: 0x1
  A:I:OWNER@:rwaxtTnNcCoy
  A:gI:eng@example.com:rxtncy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:ARAI(A;ID;0x1e01bf;;;S-1-5-21-1-2-3-1000)(A;ID;0x1200a9;;;S-1-5-21-1-2-3-2001)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-short-entries-to-smb
from: nfs4
to: smb
source:
  A::OWNER@:rwatTnNcCy
  A::bob@example.com:r
  A:g:eng@example.com:rwa
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;0x100001;;;S-1-5-21-1-2-3-1001)(A;;0x100007;;;S-1-5-21-1-2-3-2001)
level: equivalent
report:
  exact open-rights-missing entry=2 who=user:bob@example.com rights=tnc
  exact open-rights-missing entry=3 who=group:eng@example.com rights=tTnNc
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-short-entries-to-smb-widened
from: nfs4
to: smb
policy: widen-windows-open
source:
  A::OWNER@:rwatTnNcCy
  A::bob@example.com:r
  A:g:eng@example.com:rwa
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;FR;;;S-1-5-21-1-2-3-1001)(A;;0x12019f;;;S-1-5-21-1-2-3-2001)
level: widened
report:
  wider open-rights-added entry=2 who=user:bob@example.com rights=tnc
  wider open-rights-added entry=3 who=group:eng@example.com rights=tTnNc
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-short-entry-denied-right-to-smb-widened
from: nfs4
to: smb
policy: widen-windows-open
source:
  D:g:qa@example.com:c
  A::OWNER@:rwatTnNcCy
  A::bob@example.com:r
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(D;;0x20000;;;S-1-5-21-1-2-3-2002)(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;0x100089;;;S-1-5-21-1-2-3-1001)
level: widened
report:
  wider open-rights-added entry=3 who=user:bob@example.com rights=tn
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-short-entry-everyone-has-the-rest-to-smb
from: nfs4
to: smb
source:
  A::OWNER@:rwatTnNcCy
  A::bob@example.com:r
  A::EVERYONE@:tncy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;0x100001;;;S-1-5-21-1-2-3-1001)(A;;0x120088;;;WD)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-short-entry-same-principal-to-smb
from: nfs4
to: smb
source:
  A::OWNER@:rwatTnNcCy
  A::bob@example.com:r
  A::bob@example.com:tnc
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;0x100001;;;S-1-5-21-1-2-3-1001)(A;;0x120088;;;S-1-5-21-1-2-3-1001)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-write-without-append-to-smb-widened
from: nfs4
to: smb
policy: widen-windows-open
source:
  A::OWNER@:rwatTnNcCy
  A::bob@example.com:w
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;0x100002;;;S-1-5-21-1-2-3-1001)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-dir-short-inherited-entry-to-smb-widened
from: nfs4
to: smb
object: dir
policy: widen-windows-open
source:
  A::OWNER@:rwaxDtTnNcCy
  A:fdig:eng@example.com:rx
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601ff;;;S-1-5-21-1-2-3-1000)(A;OICIIO;0x1200a9;;;S-1-5-21-1-2-3-2001)
level: widened
report:
  wider open-rights-added entry=2 who=group:eng@example.com rights=tnc
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-short-entries-of-the-owner-to-smb
from: nfs4
to: smb
source:
  A::OWNER@:r
  A::alice@example.com:x
  A::bob@example.com:r
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x100001;;;S-1-5-21-1-2-3-1000)(A;;0x100020;;;S-1-5-21-1-2-3-1000)(A;;0x100001;;;S-1-5-21-1-2-3-1001)
level: equivalent
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=tn
  exact open-rights-missing entry=2 who=user:alice@example.com rights=t
  exact open-rights-missing entry=3 who=user:bob@example.com rights=tnc
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-dir-inherited-entries-of-the-owner-to-smb-widened
from: nfs4
to: smb
object: dir
policy: widen-windows-open
source:
  A::OWNER@:rwaxDtTnNcCy
  A:fdi:OWNER@:r
  A:fdi:alice@example.com:r
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601ff;;;S-1-5-21-1-2-3-1000)(A;OICIIO;0x100089;;;CO)(A;OICIIO;FR;;;S-1-5-21-1-2-3-1000)
level: widened
report:
  wider open-rights-added entry=2 who=OWNER@ rights=tn
  wider open-rights-added entry=3 who=user:alice@example.com rights=tnc
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4-short-entry-everyone-gets-the-rest-to-smb-widened
from: nfs4
to: smb
policy: widen-windows-open
source:
  A::OWNER@:rwatTnNcCy
  A::bob@example.com:r
  A::EVERYONE@:r
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x16019f;;;S-1-5-21-1-2-3-1000)(A;;0x100001;;;S-1-5-21-1-2-3-1001)(A;;FR;;;WD)
level: widened
report:
  wider open-rights-added entry=3 who=EVERYONE@ rights=tnc
  exact principal-substituted entry=- who=OWNER@ rights=-
```

```case
name: nfs4.1-to-nfs4-flags
from: nfs4.1
to: nfs4
object: dir
source:
  # acl-flags: 0x3
  A:fd:OWNER@:rwaxDtTcCy
  A:fdI:GROUP@:rxtcy
  A::EVERYONE@:tcy
want:
  A:fd:OWNER@:rwaxDtTcCy
  A:fd:GROUP@:rxtcy
  A::EVERYONE@:tcy
level: equivalent
mode: 0750
report:
  lost flag-not-representable entry=2 who=GROUP@ rights=-
  lost flag-not-representable entry=- who=- rights=-
```

```case
name: nfs4-mode-only-to-posix
from: nfs4
to: posix
object: file mode=0640
want:
  user::rw-
  group::r--
  other::---
level: lossless
mode: 0640
trivial: true
```

```case
name: posix-special-bits-with-policy
from: posix
to: nfs4
policy: special-bits
object: file mode=6755
want:
  A::OWNER@:rwaxtTcCy
  A::GROUP@:rxtcy
  A::EVERYONE@:rxtcy
level: lossless
mode: 6755
trivial: true
```

```case
name: posix-special-bits-left-behind
from: posix
to: posix
object: file mode=4755
want:
  user::rwx
  group::r-x
  other::r-x
level: equivalent
mode: 0755
trivial: true
report:
  lost special-bits-not-carried entry=- who=- rights=-
```

```case
name: posix-to-smb-require-lossless
from: posix
to: smb
policy: require-lossless
object: file mode=0640
error: not-representable
```

```case
name: posix-mode-of-a-link
from: posix
to: nfs4
object: file mode=0120777
error: invalid
```

```case
name: posix-setgid-dir-to-posix
from: posix
to: posix
object: dir mode=2770
source:
  user::rwx
  group::rwx
  other::---
  default:user::rwx
  default:group::rwx
  default:other::---
want:
  user::rwx
  group::rwx
  other::---
  default:user::rwx
  default:group::rwx
  default:other::---
level: lossless
mode: 2770
```

```case
name: posix-setgid-dir-to-nfs4
from: posix
to: nfs4
object: dir mode=2770
source:
  user::rwx
  group::rwx
  other::---
  default:user::rwx
  default:group::rwx
  default:other::---
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxDtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:rwaxDtcy
  A:fdi:EVERYONE@:tcy
level: equivalent
mode: 2770
```

```case
name: posix-setgid-dir-to-smb
from: posix
to: smb
object: dir mode=2770
source:
  user::rwx
  group::rwx
  other::---
  default:user::rwx
  default:group::rwx
  default:other::---
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601ff;;;S-1-5-21-1-2-3-1000)(A;;0x1201ff;;;S-1-5-21-1-2-3-513)(A;;0x120080;;;WD)(A;OICIIO;0x1601ff;;;CO)(A;OICIIO;0x1201ff;;;S-1-5-21-1-2-3-513)(A;OICIIO;0x120080;;;WD)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: posix-dir-default-to-smb
from: posix
to: smb
object: dir mode=0770
source:
  user::rwx
  group::rwx
  other::---
  default:user::rwx
  default:group::rwx
  default:other::---
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601ff;;;S-1-5-21-1-2-3-1000)(A;;0x1201ff;;;S-1-5-21-1-2-3-513)(A;;0x120080;;;WD)(A;OICIIO;0x1601ff;;;CO)(A;OICIIO;0x1201ff;;;CG)(A;OICIIO;0x120080;;;WD)
level: equivalent
report:
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: nfs4-setgid-dir-to-smb
from: nfs4
to: smb
object: dir mode=2770
source:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxDtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:rwaxDtcy
  A:fdi:EVERYONE@:tcy
want:
  O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;0x1601e7;;;S-1-5-21-1-2-3-1000)(A;;0x1200e7;;;S-1-5-21-1-2-3-513)(A;;0x120080;;;WD)(A;OICIIO;0x1601e7;;;CO)(A;OICIIO;0x1200e7;;;S-1-5-21-1-2-3-513)(A;OICIIO;0x120080;;;WD)
level: equivalent
report:
  exact open-rights-missing entry=1 who=OWNER@ rights=nN
  exact open-rights-missing entry=2 who=GROUP@ rights=TnN
  exact open-rights-missing entry=4 who=OWNER@ rights=nN
  exact open-rights-missing entry=5 who=GROUP@ rights=TnN
  exact principal-substituted entry=- who=OWNER@ rights=-
  exact principal-substituted entry=- who=GROUP@ rights=-
```

```case
name: posix-setgid-dir-twin-to-nfs4
from: posix
to: nfs4
object: dir mode=2770
source:
  user::rwx
  group::rwx
  other::---
  default:user::rwx
  default:group::---
  default:group:100:---
  default:mask::---
  default:other::r-x
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxDtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:staff@example.com:tcy
  D:fdi:GROUP@:rx
  D:fdig:staff@example.com:rx
  A:fdi:EVERYONE@:rxtcy
level: equivalent
mode: 2770
```

```case
name: posix-dir-twin-to-nfs4
from: posix
to: nfs4
object: dir mode=0770
source:
  user::rwx
  group::rwx
  other::---
  default:user::rwx
  default:group::---
  default:group:100:---
  default:mask::---
  default:other::r-x
want:
  A::OWNER@:rwaxDtTcCy
  A::GROUP@:rwaxDtcy
  A::EVERYONE@:tcy
  A:fdi:OWNER@:rwaxDtTcCy
  A:fdi:GROUP@:tcy
  A:fdig:staff@example.com:tcy
  D:fdi:GROUP@:rx
  D:fdig:staff@example.com:rx
  A:fdi:EVERYONE@:rxtcy
level: conservative
mode: 0770
report:
  stricter mask-not-preserved entry=- who=- rights=rx
```

```case
name: nfs4-setgid-dir-twin-to-posix
from: nfs4
to: posix
object: dir mode=2770
source:
  A:fd:OWNER@:rwaxDtTcCy
  D:fdg:GROUP@:wa
  A:fdg:staff@example.com:rwaxtcy
  A:fd:EVERYONE@:tcy
want:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::r-x
  default:other::---
level: equivalent
mode: 2750
```

```case
name: nfs4-dir-twin-to-posix
from: nfs4
to: posix
object: dir mode=0770
source:
  A:fd:OWNER@:rwaxDtTcCy
  D:fdg:GROUP@:wa
  A:fdg:staff@example.com:rwaxtcy
  A:fd:EVERYONE@:tcy
want:
  user::rwx
  group::r-x
  other::---
  default:user::rwx
  default:group::---
  default:group:100:r-x
  default:mask::r-x
  default:other::---
level: conservative
mode: 0750
report:
  stricter bits-narrowed entry=3 who=group:staff@example.com rights=wa
```
