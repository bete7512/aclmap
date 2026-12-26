package aclmaptest

import (
	"errors"
	"fmt"

	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/posixacl"
)

// POSIXServer returns the POSIX ACLs that a server which keeps POSIX ACLs
// stores for an NFSv4 ACL it is sent, as the Linux NFS server does. Such a
// server then decides by the POSIX ACL alone (see [LinuxAllows]).
//
// The method is the pessimistic one of draft-ietf-nfsv4-acl-mapping-05,
// section 7. A right belongs to whichever of allow and deny mentions it first
// for a principal, who gets r, w or x only when all the rights that stand for
// it are allowed. A deny for a user counts for the owner too, who may be that
// user. A deny for a group counts for the owner, every user and every other
// group, any of whom may be a member, but not for everyone else. The mask is
// made of all the rights allowed to the owning group and to the users and
// groups named, so it can hold a permission no single entry has in full.
//
// Entries with any inheritance flag make the default ACL in the same way, and
// apply to the directory itself too unless they are inherit-only. A default
// ACL is inherited by files and directories alike, so an entry meant for only
// one of them reaches both. def is empty when nothing is inherited. id gives
// the uid or gid of a named principal. POSIXServer fails for a principal id
// does not know, for an entry type other than allow and deny and for an
// inheritable entry on what is not a directory, as such a server would.
func POSIXServer(a *nfs4acl.ACL, id func(who string, group bool) (uint32, bool), isDir bool) (access, def posixacl.ACL, err error) {
	for _, e := range a.ACEs {
		if e.Type != nfs4acl.Allow && e.Type != nfs4acl.Deny {
			return access, def, errors.New("aclmaptest: an entry that is neither allow nor deny")
		}
		if !isDir && e.Flags&inheritance != 0 {
			return access, def, errors.New("aclmaptest: an inheritance flag on something that is not a directory")
		}
	}
	var own, inherited []nfs4acl.ACE
	for _, e := range a.ACEs {
		if e.Flags&inheritance != 0 {
			inherited = append(inherited, e)
		}
		if e.Flags&nfs4acl.InheritOnly == 0 {
			own = append(own, e)
		}
	}
	if access, err = serverACL(own, id, isDir); err != nil {
		return access, def, err
	}
	if len(inherited) > 0 {
		def, err = serverACL(inherited, id, isDir)
	}
	return access, def, err
}

const inheritance = nfs4acl.FileInherit | nfs4acl.DirectoryInherit | nfs4acl.NoPropagate | nfs4acl.InheritOnly

// rights is what the entries read so far say about one principal.
type rights struct{ allowed, denied uint32 }

func (r *rights) allow(mask uint32) { r.allowed |= mask &^ r.denied }
func (r *rights) deny(mask uint32)  { r.denied |= mask &^ r.allowed }

type serverKey struct {
	group bool
	id    uint32
}

func serverACL(aces []nfs4acl.ACE, id func(who string, group bool) (uint32, bool), isDir bool) (posixacl.ACL, error) {
	var owner, owningGroup, other rights
	// fresh is where a user or group starts when an entry first names it:
	// with everything that was said about everybody before.
	var fresh rights
	named := map[serverKey]*rights{}
	var order []serverKey

	everybodyBut := func(skip *rights, f func(r *rights)) {
		for _, r := range []*rights{&owner, &owningGroup, &fresh} {
			if r != skip {
				f(r)
			}
		}
		for _, k := range order {
			if r := named[k]; r != skip {
				f(r)
			}
		}
	}

	for _, e := range aces {
		switch e.Who {
		case nfs4acl.Everyone:
			apply := func(r *rights) {
				if e.Type == nfs4acl.Allow {
					r.allow(e.Mask)
				} else {
					r.deny(e.Mask)
				}
			}
			everybodyBut(nil, apply)
			apply(&other)
		case nfs4acl.Owner:
			if e.Type == nfs4acl.Allow {
				owner.allow(e.Mask)
			} else {
				owner.deny(e.Mask)
			}
		default:
			var r *rights
			isGroup := e.Who == nfs4acl.Group || e.Flags&nfs4acl.IdentifierGroup != 0
			if e.Who == nfs4acl.Group {
				r = &owningGroup
			} else {
				n, ok := id(e.Who, isGroup)
				if !ok {
					return posixacl.ACL{}, fmt.Errorf("aclmaptest: no id for %q", e.Who)
				}
				k := serverKey{isGroup, n}
				if r = named[k]; r == nil {
					start := fresh
					r = &start
					named[k] = r
					order = append(order, k)
				}
			}
			if e.Type == nfs4acl.Allow {
				r.allow(e.Mask)
				break
			}
			r.deny(e.Mask)
			// Whoever may be this user, or in this group, is denied what
			// it is denied by now.
			all := r.denied
			if isGroup {
				everybodyBut(r, func(o *rights) { o.deny(all) })
			} else {
				owner.deny(all)
			}
		}
	}

	out := posixacl.ACL{Entries: []posixacl.Entry{
		{Tag: posixacl.UserObj, Perm: PermOf(owner.allowed, isDir), ID: posixacl.UndefinedID},
		{Tag: posixacl.GroupObj, Perm: PermOf(owningGroup.allowed, isDir), ID: posixacl.UndefinedID},
		{Tag: posixacl.Other, Perm: PermOf(other.allowed, isDir), ID: posixacl.UndefinedID},
	}}
	union := owningGroup.allowed
	for _, k := range order {
		tag := posixacl.User
		if k.group {
			tag = posixacl.Group
		}
		union |= named[k].allowed
		out.Entries = append(out.Entries, posixacl.Entry{Tag: tag, Perm: PermOf(named[k].allowed, isDir), ID: k.id})
	}
	if len(order) > 0 {
		out.Entries = append(out.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: PermOf(union, isDir), ID: posixacl.UndefinedID})
	}
	out.Sort()
	return out, out.Valid()
}
