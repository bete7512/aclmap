package aclmaptest

import (
	"fmt"
	"math/rand/v2"
	"os/exec"
	"strings"
	"testing"

	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
)

// NTGranted gives the answer Samba's access check gives.
//
// Samba's check for MAXIMUM_ALLOWED is the reference: it shares no code with
// this package. The descriptors are limited to what the two agree to model:
// allow and deny entries with file rights. Generic rights on an entry that
// applies to the object are left out, because Samba checks the bits as they
// are stored and Windows maps them when it stores the descriptor, which is
// what NTGranted does.
func TestNTGrantedMatchesSamba(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found")
	}
	if err := exec.Command(python, "-c", "import samba.security, samba.dcerpc.security, samba.ndr").Run(); err != nil {
		t.Skip("Samba's Python bindings are not installed")
	}

	domain := func(rid uint32) ntsd.SID { return ntsd.NewSID(5, 21, 1, 2, 3, rid) }
	owner, named, stranger := domain(1000), domain(1001), domain(1002)
	primary, groupA, groupB := domain(513), domain(2001), domain(2002)
	principals := []ntsd.SID{
		owner, named, primary, groupA, groupB, ntsd.Everyone, ntsd.AuthenticatedUsers,
		ntsd.OwnerRights, ntsd.CreatorOwner, ntsd.CreatorGroup,
	}

	var requesters []Requester
	for _, user := range []ntsd.SID{owner, named, stranger} {
		for set := range 16 {
			r := Requester{SID: user}
			for i, g := range []ntsd.SID{primary, groupA, groupB} {
				if set&(1<<i) != 0 {
					r.GroupSIDs = append(r.GroupSIDs, g)
				}
			}
			if set&8 != 0 {
				r.Special = []string{nfs4acl.Authenticated}
			}
			requesters = append(requesters, r)
		}
	}
	token := func(r *Requester) string {
		sids := []string{r.SID.String()}
		for _, g := range r.GroupSIDs {
			sids = append(sids, g.String())
		}
		sids = append(sids, ntsd.Everyone.String())
		if len(r.Special) > 0 {
			sids = append(sids, ntsd.AuthenticatedUsers.String())
		}
		return strings.Join(sids, ",")
	}

	r := rand.New(rand.NewPCG(41, 42))
	var sds []ntsd.SD
	var requests []string
	for range 600 {
		sd := ntsd.SD{Control: ntsd.SelfRelative | ntsd.DACLPresent, Owner: owner, Group: primary}
		if r.IntN(6) == 0 {
			// Now and then a group owns the object.
			sd.Owner = groupA
		}
		for range r.IntN(7) {
			e := ntsd.ACE{Type: ntsd.AccessAllowed, SID: principals[r.IntN(len(principals))], Mask: r.Uint32() & ntsd.FileAllAccess}
			if r.IntN(3) == 0 {
				e.Type = ntsd.AccessDenied
			}
			if r.IntN(5) == 0 {
				e.Flags = ntsd.InheritOnly | ntsd.ObjectInherit | ntsd.ContainerInherit
				e.Mask |= ntsd.GenericAll
			} else if r.IntN(4) == 0 {
				e.Flags = ntsd.ObjectInherit | ntsd.ContainerInherit
			}
			sd.DACL.ACEs = append(sd.DACL.ACEs, e)
		}
		raw, err := ntsd.Append(nil, &sd)
		if err != nil {
			t.Fatal(err)
		}
		sds = append(sds, sd)
		for i := range requesters {
			requests = append(requests, fmt.Sprintf("%x %x %s", raw, ntsd.MaximumAllowed, token(&requesters[i])))
		}
	}
	// A null DACL grants whatever is asked for. Samba answers a request for
	// MAXIMUM_ALLOWED on one with the owner's rights only, so ask for
	// everything by name.
	null := ntsd.SD{Control: ntsd.SelfRelative | ntsd.DACLPresent, Owner: owner, Group: primary, DACL: ntsd.ACL{Null: true}}
	rawNull, _ := ntsd.Append(nil, &null)
	requests = append(requests, fmt.Sprintf("%x %x %s", rawNull, ntsd.FileAllAccess, token(&requesters[len(requesters)-1])))
	// And an empty one grants nothing but the owner's two rights.
	empty := ntsd.SD{Control: ntsd.SelfRelative | ntsd.DACLPresent, Owner: owner, Group: primary}
	rawEmpty, _ := ntsd.Append(nil, &empty)
	requests = append(requests, fmt.Sprintf("%x %x %s", rawEmpty, ntsd.MaximumAllowed, token(&requesters[0])))
	requests = append(requests, fmt.Sprintf("%x %x %s", rawEmpty, ntsd.MaximumAllowed, token(&requesters[len(requesters)-1])))

	cmd := exec.Command(python, "testdata/samba_access.py")
	cmd.Stdin = strings.NewReader(strings.Join(requests, "\n") + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("samba_access.py: %v", err)
	}
	answers := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(answers) != len(requests) {
		t.Fatalf("%d answers to %d requests", len(answers), len(requests))
	}
	parse := func(a string) uint32 {
		var granted uint32
		if _, err := fmt.Sscanf(a, "ok %x", &granted); err != nil {
			t.Fatalf("unexpected answer %q", a)
		}
		return granted
	}

	next, nonEmpty := 0, 0
	for i := range sds {
		for j := range requesters {
			want := parse(answers[next])
			next++
			got := NTGranted(&sds[i], &requesters[j])
			if got != want {
				text, _ := sds[i].SDDL()
				t.Fatalf("%s\ntoken %s\nSamba grants %#x, NTGranted %#x", text, token(&requesters[j]), want, got)
			}
			if got != 0 {
				nonEmpty++
			}
		}
	}
	if nonEmpty < next/4 {
		t.Fatalf("the sample is lopsided: %d of %d answers grant something", nonEmpty, next)
	}
	if got := parse(answers[next]); got != ntsd.FileAllAccess || NTGranted(&null, &requesters[len(requesters)-1]) != ntsd.FileAllAccess {
		t.Errorf("null DACL: Samba grants %#x, NTGranted %#x", got, NTGranted(&null, &requesters[len(requesters)-1]))
	}
	if got := parse(answers[next+1]); got != ntsd.ReadControl|ntsd.WriteDAC || NTGranted(&empty, &requesters[0]) != got {
		t.Errorf("empty DACL, owner: Samba grants %#x, NTGranted %#x", got, NTGranted(&empty, &requesters[0]))
	}
	if got := parse(answers[next+2]); got != 0 || NTGranted(&empty, &requesters[len(requesters)-1]) != 0 {
		t.Errorf("empty DACL, stranger: Samba grants %#x", got)
	}
	t.Logf("%d access checks compared with Samba, %d of them grant something", next, nonEmpty)
}
