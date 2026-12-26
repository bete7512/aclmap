package objmeta_test

import (
	"context"
	"fmt"
	"strings"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/objmeta"
	"github.com/bete7512/aclmap/posixacl"
)

// A file with a POSIX ACL goes into a bucket and comes out again onto an
// NFSv4 file system. The bucket is a map here; a real program sends md with
// its PutObject and gets it back from GetObject.
func Example() {
	acl, _, _ := posixacl.Parse("user::rw-\nuser:1001:r--\ngroup::r--\nmask::r--\nother::---")
	raw, _ := posixacl.Append(nil, &acl)
	// The source says which system its ACL is from. Read with package
	// linuxfs it does so by itself.
	src := aclmap.Source{System: aclmap.POSIX, ACL: raw, Mode: 0o640, UID: 1000, GID: 100}

	// On the way in nothing is translated: the ACL is recorded as it is,
	// with the name of its system.
	md := map[string]string{}
	side, err := objmeta.Encode(md, &src, nil)
	if err != nil {
		panic(err)
	}
	// The three keys of the store are for tools that know no ACLs. The
	// mode they show is safe to apply on its own: the bits of the owner,
	// because this file has an ACL. What the file had is in the record.
	fmt.Println("owner", md["file-owner"], "group", md["file-group"], "mode", md["file-permissions"])
	fmt.Println("sidecar needed:", side != nil)

	// On the way out the record says what it holds.
	rec, err := objmeta.Decode(md, nil)
	if err != nil {
		panic(err)
	}
	back, err := rec.Source(nil)
	if err != nil {
		panic(err)
	}
	fmt.Printf("recorded from: %v, mode %04o\n", back.System, back.Mode)

	// From: AnySystem, because the objects of a bucket can come from
	// anywhere and each record names its own system.
	ids, _ := idmap.ParseTable(strings.NewReader("u1000 alice@example.com -\nu1001 bob@example.com -\ng100 staff@example.com -"))
	tr, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: aclmap.NFSv4, Resolver: ids})
	res, err := tr.Translate(context.Background(), back)
	if err != nil {
		panic(err)
	}
	var out nfs4acl.ACL
	if err := nfs4acl.Decode(&out, res.ACL); err != nil {
		panic(err)
	}
	fmt.Println(out.String())
	fmt.Println("level", res.Level)
	// Output:
	// owner 1000 group 100 mode 0100600
	// sidecar needed: false
	// recorded from: posix, mode 0640
	// A::OWNER@:rwatTcCy
	// A::bob@example.com:rtcy
	// A::GROUP@:rtcy
	// A::EVERYONE@:tcy
	// level equivalent
}
