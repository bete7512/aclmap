# Contributing

`aclmap` is young. The translator and its tests exist, but nothing has met a live NFSv4 or SMB server yet, so the most useful help is still review and real data.

To see how the library is called, start with [examples/](examples): a tree copy, a round trip through a bucket, and ACLs a program read itself.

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

Go 1.26 or later. The module has one dependency, [sidmap](https://github.com/bete7512/sidmap), which `go` fetches by itself and which has none of its own.

```sh
go vet ./...
go test ./...            # a minute or two
go test -race ./...      # a few minutes
ACLMAP_FULL=1 go test -timeout 60m .   # the long version of the generated tests
```

The long version takes ten minutes or more on a 16-thread machine, which is past the default time limit of `go test`; hence the `-timeout`.

Some tests use what the machine has and skip when it is missing: `getfacl`, a file system with POSIX ACLs under the temporary directory, and Samba's Python bindings (`python3-samba`) for the comparison with Samba.

One test compares the POSIX access check with the decisions of the running Linux kernel. It has to act as several users, so it runs only as root, and a throwaway container is the place for that:

```sh
CGO_ENABLED=0 go test -c -o /tmp/aclmaptest.test ./aclmaptest
docker run --rm --network none -v /tmp/aclmaptest.test:/aclmaptest.test:ro --tmpfs /tmp:exec \
    debian:12 /aclmaptest.test -test.run Kernel -test.v
```

A change to a translation rule comes with a case in [testdata/cases.md](testdata/cases.md), which the tests run, and must keep the generated tests passing: they check that no result gives any requester more than its source did. A case names its two ends the way the library prints them: `posix`, `nfs4`, `nfs4.1`, `linux-nfs-server`, `smb`.

The documents are checked against the code. A name such as `aclmap.New` or `Result.Mode` in the README or under `docs/` has to exist, or `go test` fails, so a change to the API comes with a change to the text. Before a larger change, such as a new endpoint or one of the items the [README](README.md#not-there-yet) lists as missing, open an issue first so that its shape can be agreed.
