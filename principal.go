package aclmap

import (
	"strconv"

	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
)

// Namespace says how a principal is named.
type Namespace uint8

const (
	// NSSpecial: a role such as the owner or everyone. It needs no mapping.
	NSSpecial Namespace = iota + 1
	// NSUnix: a numeric uid or gid.
	NSUnix
	// NSSID: a Windows security identifier, in its string form.
	NSSID
	// NSNFS4: an NFSv4 name of the form name@domain.
	NSNFS4
)

func (n Namespace) String() string {
	switch n {
	case NSSpecial:
		return "special"
	case NSUnix:
		return "unix"
	case NSSID:
		return "sid"
	case NSNFS4:
		return "nfs4"
	}
	return "namespace(" + strconv.Itoa(int(n)) + ")"
}

// Kind says whether a principal is a user or a group.
type Kind uint8

const (
	// KindUnknown: not known. A SID does not say what it names.
	KindUnknown Kind = iota
	KindUser
	KindGroup
)

// Principal is someone an ACL entry applies to: a plain value that can be
// compared with == and used as a map key. NS says which field is used: ID for
// NSUnix and NSSpecial, Name for NSSID and NSNFS4. Use the constructors.
type Principal struct {
	NS   Namespace
	Kind Kind
	ID   uint32
	Name string
}

// UID returns the principal of a numeric user id.
func UID(id uint32) Principal { return Principal{NS: NSUnix, Kind: KindUser, ID: id} }

// GID returns the principal of a numeric group id.
func GID(id uint32) Principal { return Principal{NS: NSUnix, Kind: KindGroup, ID: id} }

// SID returns the principal of a Windows SID in its string form (S-1-5-...).
func SID(s string) Principal { return Principal{NS: NSSID, Name: s} }

// NFS4User returns the principal of an NFSv4 user name (alice@example.com).
func NFS4User(name string) Principal { return Principal{NS: NSNFS4, Kind: KindUser, Name: name} }

// NFS4Group returns the principal of an NFSv4 group name.
func NFS4Group(name string) Principal { return Principal{NS: NSNFS4, Kind: KindGroup, Name: name} }

const (
	specialOwner = 1 + iota
	specialGroup
	specialEveryone
	specialInteractive
	specialNetwork
	specialDialup
	specialBatch
	specialAnonymous
	specialAuthenticated
	specialService
)

// The special principals. They are values, not variables to assign to.
var (
	// Owner is the object's owner: OWNER@, the owner entry of a POSIX ACL.
	Owner = Principal{NS: NSSpecial, Kind: KindUser, ID: specialOwner}
	// OwningGroup is GROUP@ and the owning-group entry of a POSIX ACL.
	OwningGroup = Principal{NS: NSSpecial, Kind: KindGroup, ID: specialGroup}
	// Everyone is EVERYONE@ in NFSv4 and S-1-1-0 in Windows.
	Everyone      = Principal{NS: NSSpecial, ID: specialEveryone}
	Interactive   = Principal{NS: NSSpecial, ID: specialInteractive}
	Network       = Principal{NS: NSSpecial, ID: specialNetwork}
	Dialup        = Principal{NS: NSSpecial, ID: specialDialup}
	Batch         = Principal{NS: NSSpecial, ID: specialBatch}
	Anonymous     = Principal{NS: NSSpecial, ID: specialAnonymous}
	Authenticated = Principal{NS: NSSpecial, ID: specialAuthenticated}
	Service       = Principal{NS: NSSpecial, ID: specialService}
)

// The special principals as each model names them. A zero SID means that
// Windows has no principal of that role that an entry can name directly.
var specials = [...]struct {
	p    Principal
	nfs4 string
	sid  ntsd.SID
}{
	{Owner, nfs4acl.Owner, ntsd.SID{}},
	{OwningGroup, nfs4acl.Group, ntsd.SID{}},
	{Everyone, nfs4acl.Everyone, ntsd.Everyone},
	{Interactive, nfs4acl.Interactive, ntsd.Interactive},
	{Network, nfs4acl.Network, ntsd.Network},
	{Dialup, nfs4acl.Dialup, ntsd.Dialup},
	{Batch, nfs4acl.Batch, ntsd.Batch},
	{Anonymous, nfs4acl.Anonymous, ntsd.Anonymous},
	{Authenticated, nfs4acl.Authenticated, ntsd.AuthenticatedUsers},
	{Service, nfs4acl.Service, ntsd.Service},
}

// IsZero reports whether p is the zero value, "no principal".
func (p Principal) IsZero() bool { return p == Principal{} }

// String returns the principal as reports print it: OWNER@, uid:1001, gid:2001,
// sid:S-1-5-..., user:alice@example.com, group:eng@example.com, "-" for none.
func (p Principal) String() string {
	switch p.NS {
	case NSSpecial:
		for _, s := range specials {
			if s.p.ID == p.ID {
				return s.nfs4
			}
		}
	case NSUnix:
		if p.Kind == KindGroup {
			return "gid:" + strconv.FormatUint(uint64(p.ID), 10)
		}
		return "uid:" + strconv.FormatUint(uint64(p.ID), 10)
	case NSSID:
		return "sid:" + p.Name
	case NSNFS4:
		if p.Kind == KindGroup {
			return "group:" + p.Name
		}
		return "user:" + p.Name
	}
	if p.IsZero() {
		return "-"
	}
	return "principal(?)"
}

func fromNFS4Who(who string, group bool) Principal {
	for _, s := range specials {
		if s.nfs4 == who {
			return s.p
		}
	}
	if group {
		return NFS4Group(who)
	}
	return NFS4User(who)
}

func nfs4Who(p Principal) string {
	for _, s := range specials {
		if s.p.ID == p.ID {
			return s.nfs4
		}
	}
	return ""
}

// fromSID turns the SID of a Windows entry into a Principal. OWNER RIGHTS is
// the owner. CREATOR OWNER and CREATOR GROUP are OWNER@ and GROUP@ on an
// inherit-only entry, for objects that do not exist yet: creator says so.
func fromSID(sid ntsd.SID) (p Principal, creator bool) {
	switch sid {
	case ntsd.OwnerRights:
		return Owner, false
	case ntsd.CreatorOwner:
		return Owner, true
	case ntsd.CreatorGroup:
		return OwningGroup, true
	}
	for _, s := range specials {
		if !s.sid.IsZero() && s.sid == sid {
			return s.p, false
		}
	}
	return SID(sid.String()), false
}

func specialSID(p Principal) (ntsd.SID, bool) {
	for _, s := range specials {
		if s.p.ID == p.ID && !s.sid.IsZero() {
			return s.sid, true
		}
	}
	return ntsd.SID{}, false
}

// asUnix recognises a numeric id in another namespace: the SIDs Samba and the
// Windows NFS services use for unmapped ids, and an NFSv4 principal of digits.
func asUnix(p Principal) (Principal, bool) {
	u, ok := unixForm(p)
	// The id that stands for nobody (noID) names no user and no group.
	if !ok || u.ID == noID {
		return Principal{}, false
	}
	return u, true
}

func unixForm(p Principal) (Principal, bool) {
	switch p.NS {
	case NSNFS4:
		if id, ok := decimalID(p.Name); ok && p.Kind != KindUnknown {
			return Principal{NS: NSUnix, Kind: p.Kind, ID: id}, true
		}
	case NSSID:
		sid, err := ntsd.ParseSID(p.Name)
		if err != nil {
			return Principal{}, false
		}
		switch {
		case sid.Authority == 22 && sid.Count == 2 && sid.Sub[0] == 1:
			return UID(sid.Sub[1]), true // S-1-22-1-uid
		case sid.Authority == 22 && sid.Count == 2 && sid.Sub[0] == 2:
			return GID(sid.Sub[1]), true // S-1-22-2-gid
		case sid.Authority == 5 && sid.Count == 3 && sid.Sub[0] == 88 && sid.Sub[1] == 1:
			return UID(sid.Sub[2]), true // S-1-5-88-1-uid
		case sid.Authority == 5 && sid.Count == 3 && sid.Sub[0] == 88 && sid.Sub[1] == 2:
			return GID(sid.Sub[2]), true // S-1-5-88-2-gid
		}
	}
	return Principal{}, false
}

func decimalID(s string) (uint32, bool) {
	if s == "" || len(s) > 10 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil
}

// unixSID returns Samba's SID for an unmapped id: S-1-22-1-uid or S-1-22-2-gid.
func unixSID(p Principal) ntsd.SID {
	if p.Kind == KindGroup {
		return ntsd.NewSID(22, 2, p.ID)
	}
	return ntsd.NewSID(22, 1, p.ID)
}
