package aclmap

import (
	"fmt"
	"slices"

	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
)

// aceList is the common form of NFSv4 ACLs and Windows DACLs, which share
// entry types, inheritance flags and fourteen right bits. The rules use it.

type aceKind uint8

const (
	aceAllow aceKind = iota + 1
	aceDeny
	aceAudit     // audit and alarm entries: they decide nothing
	aceAllowLike // an entry type with no counterpart that can only grant
	aceDenyLike  // an entry type with no counterpart that can refuse
)

// Entry flags. The first four have the values NFSv4 and Windows share.
const (
	flagFile        uint8 = 0x01 // inherited by files
	flagDir         uint8 = 0x02 // inherited by directories
	flagNoPropagate uint8 = 0x04 // inherited one level only
	flagInheritOnly uint8 = 0x08 // does not apply to the object itself
	flagInherited   uint8 = 0x10 // came from the parent
	flagSuccess     uint8 = 0x20 // audit: on success
	flagFailed      uint8 = 0x40 // audit: on failure

	flagsInherit = flagFile | flagDir | flagNoPropagate | flagInheritOnly
)

// Right bits, in the layout NFSv4 and Windows share.
const (
	bitReadData    = nfs4acl.ReadData
	bitWriteData   = nfs4acl.WriteData
	bitAppendData  = nfs4acl.AppendData
	bitExecute     = nfs4acl.Execute
	bitDeleteChild = nfs4acl.DeleteChild
	bitReadAttrs   = nfs4acl.ReadAttributes
	bitWriteAttrs  = nfs4acl.WriteAttributes
	bitDelete      = nfs4acl.Delete
	bitReadACL     = nfs4acl.ReadACL
	bitWriteACL    = nfs4acl.WriteACL
	bitWriteOwner  = nfs4acl.WriteOwner
	bitSynchronize = nfs4acl.Synchronize

	commonBits uint32 = 0x001f01ff // the fourteen rights both models have
)

type ace struct {
	kind  aceKind
	flags uint8
	mask  uint32
	// extra holds right bits the other model has no place for.
	extra uint32
	who   Principal
	// creator marks CREATOR OWNER and CREATOR GROUP: for new objects only.
	creator bool
	// ownerRights marks an entry for OWNER RIGHTS (see ownerACLRights).
	ownerRights bool
	// index is the position in the source ACL, counted from 1.
	index int
}

type aceList struct {
	aces []ace
	// hasFlags: the source carries ACL flags. flags are in the NFSv4 layout.
	hasFlags bool
	flags    uint32
	// null marks the Windows null DACL, which grants everything.
	null bool
	// audit is set when a Windows SACL with entries was left behind.
	audit bool
	// owner and group as a Windows source names them, by SID; zero for NFSv4.
	owner, group Principal
	// ownerGroup: the owner SID as a group, if it is one at the destination.
	ownerGroup Principal
}

func aceListFromNFS4(a *nfs4acl.ACL) aceList {
	l := aceList{hasFlags: a.HasFlags, flags: a.Flags, aces: make([]ace, 0, len(a.ACEs))}
	for i := range a.ACEs {
		src := &a.ACEs[i]
		e := ace{index: i + 1, mask: src.Mask & commonBits, extra: src.Mask &^ commonBits}
		switch src.Type {
		case nfs4acl.Allow:
			e.kind = aceAllow
		case nfs4acl.Deny:
			e.kind = aceDeny
		default:
			e.kind = aceAudit
		}
		e.flags = uint8(src.Flags) & flagsInherit
		if src.Flags&nfs4acl.Inherited != 0 {
			e.flags |= flagInherited
		}
		if src.Flags&nfs4acl.SuccessfulAccess != 0 {
			e.flags |= flagSuccess
		}
		if src.Flags&nfs4acl.FailedAccess != 0 {
			e.flags |= flagFailed
		}
		e.who = fromNFS4Who(src.Who, src.Flags&nfs4acl.IdentifierGroup != 0)
		l.aces = append(l.aces, e)
	}
	return l
}

const genericBits = ntsd.GenericRead | ntsd.GenericWrite | ntsd.GenericExecute | ntsd.GenericAll

// aceListFromSD reads the DACL of a descriptor. Generic rights are read as
// file rights in what new objects inherit (MS-DTYP 2.5.3.4.7). On the object
// itself the access check does not map them (MS-DTYP 2.4.3): an allow counts
// for its other bits only, a deny for all they stand for.
func aceListFromSD(sd *ntsd.SD, ls *losses) (aceList, error) {
	if !sd.HasDACL() {
		return aceList{}, fmt.Errorf("%w: the security descriptor carries no DACL, so there is nothing to translate", ErrInvalid)
	}
	l := aceList{hasFlags: true, null: sd.DACL.Null, aces: make([]ace, 0, len(sd.DACL.ACEs))}
	if sd.Control&ntsd.DACLAutoInherited != 0 {
		l.flags |= nfs4acl.AutoInherit
	}
	if sd.Control&ntsd.DACLProtected != 0 {
		l.flags |= nfs4acl.Protected
	}
	if sd.Control&ntsd.DACLDefaulted != 0 {
		l.flags |= nfs4acl.Defaulted
	}
	if !sd.Owner.IsZero() {
		l.owner = SID(sd.Owner.String())
	}
	if !sd.Group.IsZero() {
		l.group = SID(sd.Group.String())
	}
	l.audit = sd.HasSACL() && len(sd.SACL.ACEs) > 0
	for i := range sd.DACL.ACEs {
		src := &sd.DACL.ACEs[i]
		e := ace{index: i + 1, kind: kindOfType(src.Type)}
		mask := ntsd.MapGeneric(src.Mask)
		e.mask, e.extra = mask&commonBits, mask&^commonBits
		e.flags = src.Flags & flagsInherit
		if src.Flags&ntsd.Inherited != 0 {
			e.flags |= flagInherited
		}
		if ntsd.HasSID(src.Type) {
			e.who, e.creator = fromSID(src.SID)
			e.ownerRights = src.SID == ntsd.OwnerRights
			if e.creator {
				if e.flags&(flagFile|flagDir) == 0 {
					// It applies to nothing that exists and is not inherited.
					continue
				}
				e.flags |= flagInheritOnly
			}
		}
		stored := src.Mask &^ genericBits
		if mask == stored || e.flags&flagInheritOnly != 0 || (e.kind != aceAllow && e.kind != aceDeny) {
			l.aces = append(l.aces, e)
			continue
		}
		ls.add(Stricter, GenericRightsUnmapped, e.index, e.who, (mask&^stored)&commonBits)
		if e.kind == aceDeny {
			l.aces = append(l.aces, e)
			continue
		}
		heirs := e
		e.mask, e.extra = stored&commonBits, stored&^commonBits
		e.flags &^= flagsInherit
		// The entry stays even with no right left: its principal still counts
		// where two arrive under one name, and OWNER RIGHTS by being there.
		l.aces = append(l.aces, e)
		if heirs.flags&(flagFile|flagDir) != 0 {
			heirs.flags |= flagInheritOnly
			l.aces = append(l.aces, heirs)
		}
	}
	return l, nil
}

// kindOfType sorts DACL entry types by what they can do to a request.
func kindOfType(t uint8) aceKind {
	switch t {
	case ntsd.AccessAllowed:
		return aceAllow
	case ntsd.AccessDenied:
		return aceDeny
	case ntsd.AccessAllowedCompound, ntsd.AccessAllowedObject, ntsd.AccessAllowedCallback, ntsd.AccessAllowedCallbackObject:
		return aceAllowLike
	case ntsd.SystemAudit, ntsd.SystemAlarm, ntsd.SystemAuditObject, ntsd.SystemAlarmObject,
		ntsd.SystemAuditCallback, ntsd.SystemAlarmCallback, ntsd.SystemAuditCallbackObject, ntsd.SystemAlarmCallbackObject,
		ntsd.SystemMandatoryLabel, ntsd.SystemResourceAttribute, ntsd.SystemScopedPolicyID:
		// These belong in a SACL and decide nothing in a DACL.
		return aceAudit
	}
	// A denying or unknown type may refuse something: it cannot be left out.
	return aceDenyLike
}

// storedGeneric rewrites the allowing entries, of any type, that name generic
// rights for the object itself, and reports whether there were any. A server
// that is sent them would store them as file rights and give what the source
// did not. What new objects inherit gets an entry of its own.
func storedGeneric(dacl *ntsd.ACL, ls *losses) bool {
	changed := false
	// index is the entry's position in the source; i moves with the edits.
	for i, index := 0, 0; i < len(dacl.ACEs); i++ {
		index++
		e := &dacl.ACEs[i]
		kind := kindOfType(e.Type)
		if e.Mask&genericBits == 0 || e.Flags&ntsd.InheritOnly != 0 || kind == aceAudit {
			continue
		}
		if e.SID == ntsd.CreatorOwner || e.SID == ntsd.CreatorGroup {
			// A creator entry is for no existing object, whatever its flags.
			continue
		}
		// An entry for a kind of object has its SID in a body that is not
		// read here, and the line then names nobody.
		var who Principal
		if !e.SID.IsZero() {
			who, _ = fromSID(e.SID)
		}
		stored := e.Mask &^ genericBits
		ls.add(Stricter, GenericRightsUnmapped, index, who, (ntsd.MapGeneric(e.Mask)&^stored)&commonBits)
		if kind == aceDeny || kind == aceDenyLike {
			// Turned into file rights, these refuse more, and never less.
			continue
		}
		changed = true
		heirs := *e
		inherits := heirs.Flags&(ntsd.ObjectInherit|ntsd.ContainerInherit) != 0
		heirs.Flags |= ntsd.InheritOnly
		e.Mask = stored
		e.Flags &^= ntsd.ObjectInherit | ntsd.ContainerInherit | ntsd.NoPropagateInherit
		// An entry for OWNER RIGHTS counts by being there, so it stays. So
		// does one of the less common types: who it names may not be known.
		stays := stored != 0 || e.SID == ntsd.OwnerRights || kind != aceAllow
		switch {
		case stays && inherits:
			dacl.ACEs = slices.Insert(dacl.ACEs, i+1, heirs)
			i++
		case stays:
		case inherits:
			dacl.ACEs[i] = heirs
		default:
			dacl.ACEs = slices.Delete(dacl.ACEs, i, i+1)
			i--
		}
	}
	return changed
}

// ownerACLRights are the rights Windows gives an owner without any entry,
// unless the DACL has one for OWNER RIGHTS. NFSv4 and POSIX always give both.
const ownerACLRights = bitReadACL | bitWriteACL

// ownerRightsWithheld looks for an OWNER RIGHTS entry on the object, or with
// children set in what new objects inherit. If there is one, it returns it
// with those of the owner's two rights the entries do not certainly grant. An
// allow counts if it is for the owner, everyone or (on the object) the owning
// SID, and for new objects only if all inherit it. A deny for anybody counts:
// the owner may be a member of anything.
func (l *aceList) ownerRightsWithheld(children bool) (uint32, *ace) {
	var first *ace
	var granted, decided, blocked uint32
	for i := range l.aces {
		e := &l.aces[i]
		if e.kind != aceAllow && e.kind != aceDeny {
			continue
		}
		inherit := e.flags & (flagFile | flagDir)
		if children {
			if inherit == 0 {
				continue
			}
		} else if e.flags&flagInheritOnly != 0 {
			continue
		}
		if e.ownerRights && first == nil {
			first = e
		}
		// An entry for the owner SID as a group is for its members, and the
		// user who owns the object at the destination need not be one.
		sure := e.who == Owner || e.who == Everyone ||
			(!children && !l.owner.IsZero() && e.who.Kind != KindGroup && identity(e.who) == l.owner)
		switch {
		case e.kind == aceDeny && sure:
			decided |= e.mask
		case e.kind == aceDeny:
			blocked |= e.mask &^ decided
		case sure && (!children || (inherit == flagFile|flagDir && e.flags&flagNoPropagate == 0)):
			granted |= e.mask &^ decided &^ blocked
			decided |= e.mask
		}
	}
	if first == nil {
		return 0, nil
	}
	return ownerACLRights &^ granted, first
}

// toNFS4 writes the list as an NFSv4 ACL. Names must be NFSv4 names already.
func (l *aceList) toNFS4(flagged bool) nfs4acl.ACL {
	a := nfs4acl.ACL{HasFlags: flagged, ACEs: make([]nfs4acl.ACE, 0, len(l.aces))}
	if flagged {
		a.Flags = l.flags
	}
	for i := range l.aces {
		e := &l.aces[i]
		out := nfs4acl.ACE{Type: nfs4acl.Allow, Mask: e.mask, Flags: uint32(e.flags & flagsInherit)}
		if e.kind == aceDeny {
			out.Type = nfs4acl.Deny
		}
		if e.flags&flagInherited != 0 && flagged {
			out.Flags |= nfs4acl.Inherited
		}
		if e.who.NS == NSSpecial {
			out.Who = nfs4Who(e.who)
		} else {
			out.Who = e.who.Name
			if e.who.Kind == KindGroup {
				out.Flags |= nfs4acl.IdentifierGroup
			}
		}
		a.ACEs = append(a.ACEs, out)
	}
	return a
}

// askToKeepInherited sets, for each ACL marked as inherited from the parent,
// the flag that asks the server to keep that mark (N14). No descriptor that
// was read has it, and without it a Windows server drops the mark.
func askToKeepInherited(sd *ntsd.SD) {
	if sd.Control&ntsd.DACLAutoInherited != 0 {
		sd.Control |= ntsd.DACLAutoInheritReq
	}
	if sd.Control&ntsd.SACLAutoInherited != 0 {
		sd.Control |= ntsd.SACLAutoInheritReq
	}
}

// toSD writes the list as a descriptor's DACL with the given owner and group.
func (l *aceList) toSD(owner, group ntsd.SID) (ntsd.SD, error) {
	sd := ntsd.SD{Control: ntsd.SelfRelative | ntsd.DACLPresent, Owner: owner, Group: group}
	if l.flags&nfs4acl.AutoInherit != 0 {
		sd.Control |= ntsd.DACLAutoInherited
	}
	if l.flags&nfs4acl.Protected != 0 {
		sd.Control |= ntsd.DACLProtected
	}
	if l.flags&nfs4acl.Defaulted != 0 {
		sd.Control |= ntsd.DACLDefaulted
	}
	sd.DACL.Revision = ntsd.ACLRevision
	sd.DACL.ACEs = make([]ntsd.ACE, 0, len(l.aces))
	for i := range l.aces {
		e := &l.aces[i]
		out := ntsd.ACE{Type: ntsd.AccessAllowed, Mask: e.mask, Flags: e.flags & flagsInherit}
		if e.kind == aceDeny {
			out.Type = ntsd.AccessDenied
		}
		if e.flags&flagInherited != 0 {
			out.Flags |= ntsd.Inherited
		}
		switch {
		case e.creator && e.who == Owner:
			out.SID = ntsd.CreatorOwner
		case e.creator && e.who == OwningGroup:
			out.SID = ntsd.CreatorGroup
		case e.who.NS == NSSpecial:
			sid, ok := specialSID(e.who)
			if !ok {
				return ntsd.SD{}, fmt.Errorf("%w: %v cannot be named in a security descriptor", ErrNotRepresentable, e.who)
			}
			out.SID = sid
		default:
			sid, err := ntsd.ParseSID(e.who.Name)
			if err != nil {
				return ntsd.SD{}, fmt.Errorf("%w: %v is not a SID", ErrUnmappable, e.who)
			}
			out.SID = sid
		}
		sd.DACL.ACEs = append(sd.DACL.ACEs, out)
	}
	return sd, nil
}

// canonicalOrder reports whether the entries are in the order Windows tools
// expect: the object's own first, denies before allows, then inherited ones.
func (l *aceList) canonicalOrder() bool {
	sawAllow, sawInherited := false, false
	for i := range l.aces {
		e := &l.aces[i]
		if e.flags&flagInherited != 0 {
			sawInherited = true
			continue
		}
		if sawInherited {
			return false
		}
		switch e.kind {
		case aceAllow:
			sawAllow = true
		case aceDeny:
			if sawAllow {
				return false
			}
		}
	}
	return true
}

// modeOf returns the mode that describes the list: the owner, the owning
// group together with every user and group that has an entry, and everyone
// else, each read by first mention over its own and everyone's entries.
func (l *aceList) modeOf(isDir, sticky bool) uint32 {
	if l.null {
		return 0o777
	}
	class := func(who Principal) posixacl.Perm {
		// In a sticky directory w is the right to add, for all but the owner.
		removes := isDir && !(sticky && who != Owner)
		var granted, denied uint32
		for i := range l.aces {
			e := &l.aces[i]
			if e.flags&flagInheritOnly != 0 || (e.who != who && e.who != Everyone) {
				continue
			}
			switch e.kind {
			case aceAllow:
				granted |= e.mask &^ denied
			case aceDeny:
				denied |= e.mask &^ granted
			}
		}
		return permOf(granted, removes)
	}
	between := class(OwningGroup)
	seen := make(map[Principal]struct{})
	for i := range l.aces {
		e := &l.aces[i]
		if e.who == Owner || e.who == OwningGroup || e.who == Everyone || e.who.IsZero() || e.flags&flagInheritOnly != 0 {
			continue
		}
		if _, done := seen[e.who]; !done {
			seen[e.who] = struct{}{}
			between |= class(e.who)
		}
	}
	return uint32(class(Owner))<<6 | uint32(between)<<3 | uint32(class(Everyone))
}
