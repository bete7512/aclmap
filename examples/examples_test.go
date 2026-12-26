package examples_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/examples"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
	"github.com/bete7512/aclmap/sidmapresolver"
	"github.com/bete7512/sidmap"
	"github.com/bete7512/sidmap/sidmaptest"
)

// table says who is who: a uid or gid, the NFSv4 name and the SID of the
// same user or group. A real program would ask its directory instead.
const table = `
	u1000  alice@example.com  S-1-5-21-1-2-3-1000
	u1001  bob@example.com    S-1-5-21-1-2-3-1001
	g100   staff@example.com  S-1-5-21-1-2-3-513
	g2001  eng@example.com    S-1-5-21-1-2-3-2001
`

// A security descriptor that the program read over SMB is written to an NFS
// server that keeps NFSv4 ACLs. The two models are close, and everything
// arrives.
func ExampleFromSMB() {
	ids, err := idmap.ParseTable(strings.NewReader(table))
	if err != nil {
		panic(err)
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.NFSv4, Resolver: ids})
	if err != nil {
		panic(err)
	}

	// What the SMB client returned for the file. Here it is built from the
	// text form Windows tools print.
	sd, err := ntsd.ParseSDDL("O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:(A;;FA;;;S-1-5-21-1-2-3-1000)(D;;FW;;;S-1-5-21-1-2-3-1001)(A;;0x1200a9;;;S-1-5-21-1-2-3-2001)")
	if err != nil {
		panic(err)
	}
	descriptor, err := ntsd.Append(nil, &sd)
	if err != nil {
		panic(err)
	}

	res, err := examples.FromSMB(context.Background(), tr, descriptor, false)
	if err != nil {
		panic(err)
	}

	// res.ACL is the value of the acl attribute to send with SETATTR. The
	// owner and the group of the file are in the result too.
	var acl nfs4acl.ACL
	if err := nfs4acl.Decode(&acl, res.ACL); err != nil {
		panic(err)
	}
	fmt.Println(acl.String())
	fmt.Printf("for %v, owner %d, group %d, level %v\n", res.System, res.UID, res.GID, res.Level)
	// Output:
	// A::alice@example.com:rwaxdDtTnNcCoy
	// D::bob@example.com:waTNcy
	// A:g:eng@example.com:rxtncy
	// for nfs4, owner 1000, group 100, level equivalent
}

// An NFSv4 ACL that the program read with an NFS client is written to a file
// system with POSIX ACLs, which have no deny entries and three rights. What
// does not fit is reported.
func ExampleFromNFSv4() {
	ids, err := idmap.ParseTable(strings.NewReader(table))
	if err != nil {
		panic(err)
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.NFSv4, To: aclmap.POSIX, Resolver: ids})
	if err != nil {
		panic(err)
	}

	// bob may read the file and add to it, but not change what is there.
	acl, err := nfs4acl.Parse("A::OWNER@:rwatTcCy, A::bob@example.com:ratcy, A:g:eng@example.com:rtcy, A::EVERYONE@:tcy")
	if err != nil {
		panic(err)
	}
	raw, err := nfs4acl.Append(nil, &acl)
	if err != nil {
		panic(err)
	}

	// aclmap.NFSv4: the program knows that this server keeps NFSv4 ACLs.
	res, err := examples.FromNFSv4(context.Background(), tr, aclmap.NFSv4, raw, 1000, 100, 0o664, false)
	if err != nil {
		panic(err)
	}
	var out posixacl.ACL
	if err := posixacl.Decode(&out, res.ACL); err != nil {
		panic(err)
	}
	fmt.Println(out.String())
	fmt.Printf("mode %04o, level %v\n%v\n", res.Mode, res.Level, res.Report)
	// Output:
	// user::rw-
	// user:1001:r--
	// group::---
	// group:2001:r--
	// mask::r--
	// other::---
	// mode 0640, level conservative
	// stricter bits-narrowed entry=2 who=user:bob@example.com rights=a
}

// TestHostIdentities runs a translation with the identity service of a host
// behind it: sidmap's own client for SSSD, over a socket, against the
// stand-in for SSSD that sidmap ships for tests.
func TestHostIdentities(t *testing.T) {
	const alice, staff, eng = "S-1-5-21-1-2-3-1104", "S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-2001"
	sssd := sidmaptest.NewSSSD(t)
	sssd.AddUser(1104, alice)
	sssd.AddGroup(513, staff)
	sssd.AddGroup(2001, eng)
	host, err := sidmap.NewSSSD(sidmap.WithSSSDSocket(sssd.Socket))
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	// Root and its group are local to the machine. The table says which
	// SIDs they get.
	local, err := idmap.ParseTable(strings.NewReader(`
		u0  -  S-1-5-21-1-2-3-500
		g0  -  S-1-5-32-544
	`))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := aclmap.New(aclmap.Config{
		From:     aclmap.POSIX,
		To:       aclmap.SMB,
		Resolver: examples.HostIdentities(host, local),
	})
	if err != nil {
		t.Fatal(err)
	}

	translate := func(acl string, uid, gid uint32) string {
		t.Helper()
		access, _, err := posixacl.Parse(acl)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := posixacl.Append(nil, &access)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw, UID: uid, GID: gid})
		if err != nil {
			t.Fatal(err)
		}
		var sd ntsd.SD
		if err := ntsd.Decode(&sd, res.ACL); err != nil {
			t.Fatal(err)
		}
		text, err := sd.SDDL()
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%s %v", text, res.Level)
	}

	// A file of alice: everyone in its ACL is known to the directory.
	got := translate("user::rw-,group::r--,group:2001:rw-,mask::rw-,other::---", 1104, 513)
	want := "O:" + alice + "G:" + staff + "D:P(A;;0x16019f;;;" + alice + ")(A;;FR;;;" + staff + ")(A;;0x12019f;;;" + eng + ")(A;;0x120080;;;WD) equivalent"
	if got != want {
		t.Errorf("a file of alice:\n got %s\nwant %s", got, want)
	}
	asked := sssd.Requests()

	// A file of root, with an entry for alice: the directory knows her,
	// the table knows root.
	got = translate("user::rw-,user:1104:r--,group::r--,mask::r--,other::---", 0, 0)
	want = "O:S-1-5-21-1-2-3-500G:BAD:P(A;;0x16019f;;;S-1-5-21-1-2-3-500)(A;;FR;;;" + alice + ")(A;;FR;;;BA)(A;;0x120080;;;WD) equivalent"
	if got != want {
		t.Errorf("a file of root:\n got %s\nwant %s", got, want)
	}

	// The cache of sidmap is in front of the service: alice was asked
	// about for the first file, and the second asks only about root.
	again := sssd.Requests()
	translate("user::rw-,user:1104:rw-,group::r--,mask::rw-,other::---", 1104, 513)
	if n := sssd.Requests(); n != again {
		t.Errorf("a third ACL among the same people asked SSSD %d more times", n-again)
	}
	if asked == 0 || again == asked {
		t.Errorf("SSSD was asked %d times for the first file and %d more for the second", asked, again-asked)
	}

	// With the option for private groups the same function serves a
	// host that gives every user a group of their own.
	if examples.HostIdentities(host, nil, sidmapresolver.WithPrivateGroups()) == nil {
		t.Error("no resolver")
	}
}

// bothHost is a host as SSSD presents a domain with private groups: the SID
// of a user is a uid and a gid at once, and the gid of that number goes by
// the same SID.
type bothHost struct{ uid uint32 }

const bothSID, bothStaff = "S-1-5-21-1-2-3-1104", "S-1-5-21-1-2-3-513"

func (h bothHost) SIDToID(_ context.Context, sid string) (sidmap.ID, error) {
	switch sid {
	case bothSID:
		return sidmap.ID{Kind: sidmap.Both, ID: h.uid}, nil
	case bothStaff:
		return sidmap.GID(513), nil
	}
	return sidmap.ID{}, sidmap.ErrNotFound
}

func (h bothHost) IDToSID(_ context.Context, id sidmap.ID) (string, error) {
	switch {
	case id.ID == h.uid && (id.Kind == sidmap.User || id.Kind == sidmap.Group):
		return bothSID, nil
	case id == sidmap.GID(513):
		return bothStaff, nil
	}
	return "", sidmap.ErrNotFound
}

func (bothHost) Close() error { return nil }

// TestHostIdentitiesOptions: what is passed for the adapter reaches it, and
// a host that is not there is a service that cannot be asked.
func TestHostIdentitiesOptions(t *testing.T) {
	access, _, err := posixacl.Parse("user::rw-,group::r--,other::---")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := posixacl.Append(nil, &access)
	if err != nil {
		t.Fatal(err)
	}
	translate := func(ids aclmap.Resolver) (string, error) {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: ids})
		if err != nil {
			t.Fatal(err)
		}
		// A file of alice and of the group alice.
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw, UID: 1104, GID: 1104})
		if err != nil {
			return "", err
		}
		var sd ntsd.SD
		if err := ntsd.Decode(&sd, res.ACL); err != nil {
			t.Fatal(err)
		}
		return sd.SDDL()
	}

	host := bothHost{uid: 1104}
	// Without the option a SID that is both is used for neither.
	if _, err := translate(examples.HostIdentities(host, nil)); !errors.Is(err, aclmap.ErrUnmappable) {
		t.Errorf("without the option: %v, want ErrUnmappable", err)
	}
	// With it the file is hers twice over.
	got, err := translate(examples.HostIdentities(host, nil, sidmapresolver.WithPrivateGroups()))
	if want := "O:" + bothSID + "G:" + bothSID; err != nil || !strings.HasPrefix(got, want) {
		t.Errorf("with the option: %s, %v, want %s...", got, err, want)
	}

	// No host at all, as after a sidmap.Detect that found no service
	// and whose error was not looked at.
	for _, local := range []*idmap.Table{nil, {}} {
		if _, err := translate(examples.HostIdentities(nil, local)); !errors.Is(err, aclmap.ErrUnavailable) {
			t.Errorf("no host: %v, want ErrUnavailable", err)
		}
	}
}
