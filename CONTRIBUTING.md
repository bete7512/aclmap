# Contributing

`aclmap` is at the design stage. There is no library code to patch yet, so the most useful help is review and real data.

## Review the design

- [docs/translation.md](docs/translation.md) says what each pair of permission models can carry and what is lost. If you know how one of these systems behaves and the document is wrong or incomplete, that is the most valuable thing to report.
- [docs/architecture.md](docs/architecture.md) ends with a list of open questions.

Open an issue, one topic per issue. Say which system and version you are describing, and how you know: documentation, source code, or something you observed.

## Send ACLs from real systems

The first milestone needs raw values from real systems as test vectors. For each capture, include:

- the system: operating system and kernel or server version, the file system, and for a network share the server product and the mount options;
- the commands and their output;
- the access you expect that ACL to give, in a sentence or two.

A file with no ACL answers "No such attribute". That is a valid capture too.

**POSIX ACL**, on a local Linux file system or an NFSv3 mount:

```sh
getfacl -n FILE
getfattr -n system.posix_acl_access -e hex FILE
getfattr -n system.posix_acl_default -e hex DIR     # directories only
```

**NFSv4 ACL**, on an NFSv4 mount on Linux:

```sh
nfs4_getfacl FILE
getfattr -n system.nfs4_acl -e hex FILE
getfattr -n system.nfs4_dacl -e hex FILE            # Linux 5.19 or later, if the server has it
```

**Windows security descriptor**, in PowerShell:

```powershell
(Get-Acl -LiteralPath 'C:\path\to\file').Sddl
```

**SMB share**, from Linux:

```sh
smbcacls //server/share path/to/file -U USER --sddl
getcifsacl -r FILE                                  # on a cifs mount
getfattr -n system.cifs_ntsd -e hex FILE            # on a cifs mount, Linux 5.6 or later
```

**Samba server**, on its own file system, as root:

```sh
getfattr -n security.NTACL -e hex FILE
getfacl -n FILE
```

### Before you post

ACLs name people and domains.

- Prefer captures made with test accounts on a test system.
- Replace user and group names with made-up ones.
- In SIDs, replace the three domain numbers after `S-1-5-21-` with made-up numbers, the same ones every time, and keep the last number.
- Hex dumps contain the same identifiers as bytes. If you cannot change them consistently, post the text form only and say that the hex was left out.

## Report what a migration lost

If a copy, sync or migration tool dropped or changed permissions between two systems, describe the source and destination systems, the tool and its options, and the ACL before and after. These become test cases for the loss report.

## Code

The first code will be the three codecs and the reference evaluators, milestone M0 in the [roadmap](README.md#roadmap). If you would like to work on one of them, open an issue first, so that the shapes described in the architecture document can be agreed before code is written.
