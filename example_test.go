package aclmap_test

import (
	"context"
	"fmt"
	"strings"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/posixacl"
)

// An NFSv4 ACL with a deny entry is carried to a POSIX file system, which has
// no deny entries. Nobody gains access, and the report says who lost what.
func Example() {
	// Who is who on both sides: uid or gid, NFSv4 name, SID.
	ids, err := idmap.ParseTable(strings.NewReader(`
		u1000  alice@example.com  S-1-5-21-1-2-3-1000
		g100   staff@example.com  S-1-5-21-1-2-3-513
		g2001  eng@example.com    S-1-5-21-1-2-3-2001
		g2002  qa@example.com     S-1-5-21-1-2-3-2002
	`))
	if err != nil {
		panic(err)
	}

	// One translator per copy job: where the ACLs come from, where they
	// go, and who is who. It is safe for concurrent use and remembers the
	// answer for every distinct ACL.
	tr, err := aclmap.New(aclmap.Config{
		From:     aclmap.NFSv4, // the source keeps NFSv4 ACLs
		To:       aclmap.POSIX, // the destination keeps POSIX ACLs
		Resolver: ids,
	})
	if err != nil {
		panic(err)
	}

	// Step 1, read: the ACL as bytes. On an NFSv4 mount that is the value
	// of the attribute system.nfs4_acl, which package linuxfs reads. Here
	// it is built from text.
	acl, err := nfs4acl.Parse(`
		A::OWNER@:rwatTcCy
		D:g:qa@example.com:wa
		A:g:eng@example.com:rwatcy
		A::EVERYONE@:rtcy
	`)
	if err != nil {
		panic(err)
	}
	raw, err := nfs4acl.Append(nil, &acl)
	if err != nil {
		panic(err)
	}

	// Step 2, translate.
	res, err := tr.Translate(context.Background(), aclmap.Source{
		ACL: raw,
		UID: 1000, // the owner of the file
		GID: 100,  // its group
	})
	if err != nil {
		panic(err) // the ACL cannot be carried over without widening access
	}

	// Step 3, write: res.ACL is the value for system.posix_acl_access,
	// after the mode in res.Mode has been set. Package linuxfs does both.
	var out posixacl.ACL
	if err := posixacl.Decode(&out, res.ACL); err != nil {
		panic(err)
	}
	fmt.Println(out.String())
	fmt.Printf("mode %04o, level %v\n", res.Mode, res.Level)
	fmt.Println(res.Report)
	// Output:
	// user::rw-
	// group::r--
	// group:2001:r--
	// group:2002:r--
	// mask::r--
	// other::r--
	// mode 0644, level conservative
	// stricter bits-narrowed entry=3 who=group:eng@example.com rights=wa
}
