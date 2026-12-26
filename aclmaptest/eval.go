package aclmaptest

import (
	"slices"
	"strconv"

	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
)

// Package aclmaptest holds reference evaluators for the three ACL models:
// given an ACL and a requester, they say what the requester may do. The
// translator in the parent package is tested against them, so each is
// written from the definition of its model, and the package imports only the
// three codecs of the module. They are exported so that a program that
// embeds aclmap can test its own identity mapping the same way.

// Requester is one identity and the groups it is in, named in every
// namespace a test compares.
type Requester struct {
	// POSIX: the user id and every group id, the primary one included.
	UID  uint32
	GIDs []uint32

	// NFSv4: the principal of the user and of each group. An entry whose
	// principal is a decimal number is compared with UID and GIDs instead.
	User   string
	Groups []string

	// Windows: the user SID and the group SIDs of the token. Everyone is
	// always part of a token and need not be listed.
	SID       ntsd.SID
	GroupSIDs []ntsd.SID

	// Special principals the requester counts as, by their NFSv4 name, for
	// example AUTHENTICATED@. The matching Windows SID joins the token.
	// OWNER@, GROUP@ and EVERYONE@ are worked out, not listed.
	Special []string
}

// Object is what a POSIX or NFSv4 ACL belongs to. A Windows security
// descriptor names its own owner.
type Object struct {
	OwnerUID uint32
	OwnerGID uint32
	IsDir    bool
}

// PosixAllows reports whether r may use all of want on an object with the
// access ACL a, by the algorithm of acl(5). The owner is judged by the owner
// entry alone, and a user with an entry by name by that entry and the mask. A
// member of the owning group or of a group with an entry is allowed if one
// such entry, limited by the mask, holds all of want, and refused otherwise,
// without falling through to other. Everyone else is judged by the other
// entry. a must be valid. For an object with no ACL pass [posixacl.FromMode].
func PosixAllows(a *posixacl.ACL, obj Object, r *Requester, want posixacl.Perm) bool {
	mask := posixacl.All
	var owner, other posixacl.Perm
	for _, e := range a.Entries {
		switch e.Tag {
		case posixacl.UserObj:
			owner = e.Perm
		case posixacl.Mask:
			mask = e.Perm
		case posixacl.Other:
			other = e.Perm
		}
	}
	if r.UID == obj.OwnerUID {
		return owner&want == want
	}
	for _, e := range a.Entries {
		if e.Tag == posixacl.User && e.ID == r.UID {
			return e.Perm&mask&want == want
		}
	}
	matched := false
	for _, e := range a.Entries {
		switch {
		case e.Tag == posixacl.GroupObj && slices.Contains(r.GIDs, obj.OwnerGID):
		case e.Tag == posixacl.Group && slices.Contains(r.GIDs, e.ID):
		default:
			continue
		}
		matched = true
		if e.Perm&mask&want == want {
			return true
		}
	}
	if matched {
		return false
	}
	return other&want == want
}

// LinuxAllows is PosixAllows as the Linux kernel implements it, which differs
// in one corner. Linux looks at the ACL only when the group bits of the file
// mode are not all zero, and with an ACL those bits are the mask. So when the
// mask is empty, a user or a group member with an entry by name is judged
// like everyone else, by the owning-group bits if a member of the owning
// group and by the other entry if not. acl(5) would refuse it outright.
func LinuxAllows(a *posixacl.ACL, obj Object, r *Requester, want posixacl.Perm) bool {
	var owner, group, other posixacl.Perm
	mask, hasMask := posixacl.All, false
	for _, e := range a.Entries {
		switch e.Tag {
		case posixacl.UserObj:
			owner = e.Perm
		case posixacl.GroupObj:
			group = e.Perm
		case posixacl.Mask:
			mask, hasMask = e.Perm, true
		case posixacl.Other:
			other = e.Perm
		}
	}
	if r.UID == obj.OwnerUID {
		return owner&want == want
	}
	// The group bits of the mode: the mask when there is one.
	groupBits := group
	if hasMask {
		groupBits = mask
	}
	if len(a.Entries) > 3 && groupBits != 0 {
		return PosixAllows(a, obj, r, want)
	}
	if slices.Contains(r.GIDs, obj.OwnerGID) {
		return groupBits&want == want
	}
	return other&want == want
}

// NFS4Granted returns the access mask bits the ACL a gives r, by RFC 8881
// section 6.2.1: the entries are read in order, an entry counts only if its
// principal matches the requester and it is not inherit-only, and each bit
// is decided by the first such entry that mentions it. A bit no entry
// mentions is not granted. Audit and alarm entries decide nothing.
func NFS4Granted(a *nfs4acl.ACL, obj Object, r *Requester) uint32 {
	var granted, denied uint32
	for i := range a.ACEs {
		e := &a.ACEs[i]
		if e.Type != nfs4acl.Allow && e.Type != nfs4acl.Deny {
			continue
		}
		if e.Flags&nfs4acl.InheritOnly != 0 {
			continue
		}
		if !nfs4Matches(e, obj, r) {
			continue
		}
		if e.Type == nfs4acl.Allow {
			granted |= e.Mask &^ denied
		} else {
			denied |= e.Mask &^ granted
		}
	}
	return granted
}

func nfs4Matches(e *nfs4acl.ACE, obj Object, r *Requester) bool {
	switch e.Who {
	case nfs4acl.Owner:
		return r.UID == obj.OwnerUID
	case nfs4acl.Group:
		return slices.Contains(r.GIDs, obj.OwnerGID)
	case nfs4acl.Everyone:
		return true
	}
	if nfs4acl.IsSpecial(e.Who) {
		return slices.Contains(r.Special, e.Who)
	}
	id, numeric := decimal(e.Who)
	if e.Flags&nfs4acl.IdentifierGroup != 0 {
		if numeric {
			return slices.Contains(r.GIDs, id)
		}
		return slices.Contains(r.Groups, e.Who)
	}
	if numeric {
		return r.UID == id
	}
	return r.User != "" && r.User == e.Who
}

func decimal(s string) (uint32, bool) {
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

// The Windows SIDs of the NFSv4 special principals a requester can count as.
var specialSIDs = map[string]ntsd.SID{
	nfs4acl.Interactive:   ntsd.Interactive,
	nfs4acl.Network:       ntsd.Network,
	nfs4acl.Dialup:        ntsd.Dialup,
	nfs4acl.Batch:         ntsd.Batch,
	nfs4acl.Anonymous:     ntsd.Anonymous,
	nfs4acl.Authenticated: ntsd.AuthenticatedUsers,
	nfs4acl.Service:       ntsd.Service,
}

func inToken(sid ntsd.SID, r *Requester) bool {
	if sid == ntsd.Everyone || (!sid.IsZero() && sid == r.SID) || slices.Contains(r.GroupSIDs, sid) {
		return true
	}
	for _, name := range r.Special {
		if specialSIDs[name] == sid {
			return true
		}
	}
	return false
}

// NTGranted returns the file access rights the descriptor gives r: what an
// access check for MAXIMUM_ALLOWED returns in MS-DTYP section 2.5.3.2. No DACL
// or a null DACL grants everything. A requester whose token holds the owner SID
// gets READ_CONTROL and WRITE_DAC before any entry is read, unless the DACL has
// an entry for OWNER RIGHTS, which applies to the owner. Inherit-only entries
// are skipped, and those for CREATOR OWNER and CREATOR GROUP apply to nobody.
//
// Generic rights are mapped to file rights first, as Windows does when it
// stores a descriptor. A stored entry that still has them gives nothing by
// them on a server that checks the bits as they are (MS-DTYP 2.4.3), and
// package aclmap reads such an allow that way. This function takes the
// reading by which the most is given: what a translation leaves out then
// shows as a loss, and never as a gain. Privileges, integrity labels,
// conditional entries and object entries are outside this model.
func NTGranted(sd *ntsd.SD, r *Requester) uint32 {
	if !sd.HasDACL() || sd.DACL.Null {
		return ntsd.FileAllAccess
	}
	isOwner := !sd.Owner.IsZero() && inToken(sd.Owner, r)
	ownerRights := false
	for i := range sd.DACL.ACEs {
		e := &sd.DACL.ACEs[i]
		if e.SID == ntsd.OwnerRights && e.Flags&ntsd.InheritOnly == 0 && (e.Type == ntsd.AccessAllowed || e.Type == ntsd.AccessDenied) {
			ownerRights = true
		}
	}
	var granted, denied uint32
	if isOwner && !ownerRights {
		granted = ntsd.ReadControl | ntsd.WriteDAC
	}
	for i := range sd.DACL.ACEs {
		e := &sd.DACL.ACEs[i]
		if e.Type != ntsd.AccessAllowed && e.Type != ntsd.AccessDenied {
			continue
		}
		if e.Flags&ntsd.InheritOnly != 0 {
			continue
		}
		applies := false
		switch e.SID {
		case ntsd.OwnerRights:
			applies = isOwner
		case ntsd.CreatorOwner, ntsd.CreatorGroup:
		default:
			applies = inToken(e.SID, r)
		}
		if !applies {
			continue
		}
		mask := ntsd.MapGeneric(e.Mask) & ntsd.FileAllAccess
		if e.Type == ntsd.AccessAllowed {
			granted |= mask &^ denied
		} else {
			denied |= mask &^ granted
		}
	}
	return granted
}

// The rights a POSIX ACL has entries for, as access mask bits. The values
// are the same in NFSv4 and in Windows.
const (
	readBits    = nfs4acl.ReadData
	writeBits   = nfs4acl.WriteData | nfs4acl.AppendData
	executeBits = nfs4acl.Execute
)

// DataBits returns the access mask bits the POSIX permissions p stand for in
// the other models: r is READ_DATA, w is WRITE_DATA and APPEND_DATA, and on a
// directory also DELETE_CHILD, x is EXECUTE.
func DataBits(p posixacl.Perm, isDir bool) uint32 {
	var bits uint32
	if p&posixacl.Read != 0 {
		bits |= readBits
	}
	if p&posixacl.Write != 0 {
		bits |= writeBits
		if isDir {
			bits |= nfs4acl.DeleteChild
		}
	}
	if p&posixacl.Execute != 0 {
		bits |= executeBits
	}
	return bits
}

// PermOf returns the POSIX permissions whose [DataBits] are all in mask.
func PermOf(mask uint32, isDir bool) posixacl.Perm {
	var p posixacl.Perm
	for _, one := range []posixacl.Perm{posixacl.Read, posixacl.Write, posixacl.Execute} {
		if bits := DataBits(one, isDir); mask&bits == bits {
			p |= one
		}
	}
	return p
}

// Created returns the access ACL of an object created with the permission bits
// mode in a directory whose default ACL is def, by the rule of acl(5): it gets
// def as its access ACL, and the entries that go with the permission bits keep
// only what mode has as well. Those are the owner, other and, for the group
// bits, the mask, or the owning group where def has no mask. The umask plays
// no part: Linux does not apply it in a directory that has a default ACL. A
// new directory also gets def as its own default ACL, unchanged.
//
// A mode with no group bit that the mask holds leaves an empty mask, and
// Linux then does not read the named entries (see [LinuxAllows]): what the
// mode takes from the group class can hand a named user what others have.
func Created(def *posixacl.ACL, mode uint32) posixacl.ACL {
	a := posixacl.ACL{Entries: make([]posixacl.Entry, len(def.Entries))}
	copy(a.Entries, def.Entries)
	group, hasMask := -1, false
	for i := range a.Entries {
		e := &a.Entries[i]
		switch e.Tag {
		case posixacl.UserObj:
			e.Perm &= posixacl.Perm(mode >> 6 & 7)
		case posixacl.GroupObj:
			group = i
		case posixacl.Mask:
			e.Perm &= posixacl.Perm(mode >> 3 & 7)
			hasMask = true
		case posixacl.Other:
			e.Perm &= posixacl.Perm(mode & 7)
		}
	}
	if !hasMask && group >= 0 {
		a.Entries[group].Perm &= posixacl.Perm(mode >> 3 & 7)
	}
	return a
}
