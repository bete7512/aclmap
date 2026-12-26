package aclmap

import (
	"fmt"
	"math/bits"
	"slices"

	"github.com/bete7512/aclmap/posixacl"
)

// This file turns a POSIX ACL into the entry list of NFSv4 and Windows, where
// rights add up over every matching entry: each allow is fenced by a deny of
// what a later entry would add (see docs/translation.md, POSIX to NFSv4).

// posixNamed is a named user or group with its permissions, mask applied.
type posixNamed struct {
	who  Principal // UID(id) or GID(id); Owner or OwningGroup for the two roles
	perm posixacl.Perm
}

// posixClasses is one POSIX ACL sorted into the classes of its access check.
type posixClasses struct {
	owner  posixacl.Perm
	users  []posixNamed
	groups []posixNamed // the owning group first, then named groups by id
	other  posixacl.Perm
	hidden posixacl.Perm // what the mask took away from some entry
	// maskEmpty: the mask is empty, and Linux skips the ACL (see safeMask).
	maskEmpty bool
	// mask is the mask of the ACL, and everything when it has none.
	mask posixacl.Perm
	// twin is the index in groups of a named entry for the gid of the owning
	// group, or 0: the two entries are two answers for the same requesters.
	twin int
	// reachable counts the named entries with requesters of their own.
	reachable int
}

// ownerIDs is the owner and the owning group of the object an ACL belongs to.
type ownerIDs struct{ uid, gid uint32 }

// classesOf sorts an ACL into classes. own is nil for a default ACL, or holds
// the group its heirs get from the directory, with noID as the owner.
func classesOf(a *posixacl.ACL, own *ownerIDs) posixClasses {
	var c posixClasses
	mask := posixacl.All
	for _, e := range a.Entries {
		if e.Tag == posixacl.Mask {
			mask = e.Perm
			c.maskEmpty = e.Perm == 0
		}
	}
	c.mask = mask
	for _, e := range a.Entries {
		switch e.Tag {
		case posixacl.UserObj:
			c.owner = e.Perm
		case posixacl.User:
			c.users = append(c.users, posixNamed{who: UID(e.ID), perm: e.Perm & mask})
			c.hidden |= e.Perm &^ mask
			if own == nil || e.ID != own.uid {
				c.reachable++
			}
		case posixacl.GroupObj:
			c.groups = append(c.groups, posixNamed{who: OwningGroup, perm: e.Perm & mask})
			c.hidden |= e.Perm &^ mask
		case posixacl.Group:
			c.groups = append(c.groups, posixNamed{who: GID(e.ID), perm: e.Perm & mask})
			c.hidden |= e.Perm &^ mask
			if own == nil || e.ID != own.gid {
				c.reachable++
			}
		case posixacl.Other:
			c.other = e.Perm
		}
	}
	if own != nil && len(c.groups) > 0 && c.groups[0].who == OwningGroup {
		c.twin = max(0, slices.IndexFunc(c.groups, func(g posixNamed) bool { return g.who == GID(own.gid) }))
	}
	return c
}

func unionOf(list []posixNamed) posixacl.Perm {
	var u posixacl.Perm
	for _, n := range list {
		u |= n.perm
	}
	return u
}

// emitter writes POSIX ACLs as entries for one destination.
type emitter struct {
	windows     bool // the companion rights of a Windows destination
	posixBacked bool // the destination decides by the POSIX rule itself
	compatible  bool // Policy.Compatible
	isDir       bool
	// sticky: for a sticky directory where the entries alone decide. Anyone
	// but the owner then gets w without the right to remove any child.
	sticky bool
	// ownChildren: the entries of such a directory itself are being written.
	ownChildren bool
	names       resolution // uid and gid principals in the destination's namespace
	ls          *losses
	out         []ace
	// mode is what a file system shows for the access ACL as written.
	mode uint32
}

// allowMask returns the rights of an allow entry for the permissions p.
func (em *emitter) allowMask(p posixacl.Perm, owner bool) uint32 {
	mask := uint32(bitReadAttrs | bitReadACL | bitSynchronize)
	if owner {
		mask |= bitWriteAttrs | bitWriteACL
	}
	removes := em.isDir && (owner || !em.ownChildren)
	if !em.windows {
		return mask | dataBits(p, removes)
	}
	// Windows tools show and expect the generic file rights.
	const readEA, writeEA = 0x08, 0x10
	if p&posixacl.Read != 0 {
		mask |= bitReadData | readEA
	}
	if p&posixacl.Write != 0 {
		mask |= bitWriteData | bitAppendData | writeEA | bitWriteAttrs
		if removes {
			mask |= bitDeleteChild
		}
	}
	if p&posixacl.Execute != 0 {
		mask |= bitExecute
	}
	return mask
}

// denyMask returns the rights of a deny entry that takes p away again.
func (em *emitter) denyMask(p posixacl.Perm, owner bool) uint32 {
	// In a sticky directory no later entry lets anyone but the owner remove
	// any child: nothing to fence off. And on an NFSv4 server a deny of that
	// right stops a member of two groups from removing what it owns.
	mask := dataBits(p, em.isDir && (owner || !em.ownChildren))
	if !em.windows {
		return mask
	}
	const readEA, writeEA = 0x08, 0x10
	if p&posixacl.Read != 0 {
		mask |= readEA
	}
	if p&posixacl.Write != 0 {
		mask |= writeEA
		if !owner {
			// A later allow of w brings this right; the owner has it anyway.
			mask |= bitWriteAttrs
		}
	}
	return mask
}

func (em *emitter) allow(who Principal, p posixacl.Perm, flags uint8) {
	em.out = append(em.out, ace{kind: aceAllow, flags: flags, mask: em.allowMask(p, who == Owner), who: who})
}

func (em *emitter) deny(who Principal, p posixacl.Perm, flags uint8) {
	if p == 0 {
		return
	}
	em.out = append(em.out, ace{kind: aceDeny, flags: flags, mask: em.denyMask(p, who == Owner), who: who})
}

// emit appends the entries for a POSIX ACL, or with inherit set for a default
// ACL: inherit-only, for files and directories. own: see classesOf.
func (em *emitter) emit(a *posixacl.ACL, own *ownerIDs, inherit bool) error {
	var flags uint8
	if inherit {
		flags = flagFile | flagDir | flagInheritOnly
	}
	em.ownChildren = em.sticky && !inherit
	c := classesOf(a, own)
	if c.hidden != 0 {
		em.ls.add(Lost, MaskNotPreserved, 0, Principal{}, dataBits(c.hidden, em.isDir))
	}
	// With an empty mask Linux judges the named users and groups by the other
	// entry. An entry list judges them by their own entries, which give
	// nothing; a server that keeps a POSIX ACL behaves as the source did.
	if c.maskEmpty && c.reachable > 0 && c.other != 0 && !em.posixBacked {
		em.ls.add(Stricter, MaskNotPreserved, 0, Principal{}, dataBits(c.other, em.isDir))
	}

	// A named entry without a name at the destination is left out only if the
	// later entries its requester falls through to give no more than it did.
	// Groups first: they are what a requester without an entry is judged by.
	groupsAndOther := unionOf(c.groups) | c.other
	keptGroups := c.groups[:0:0]
	var goneGroups []posixNamed
	var goneTwin *posixNamed
	twin := 0 // where the twin is among the entries that stay
	for i := range c.groups {
		g := c.groups[i]
		_, named := em.names[g.who]
		switch {
		case named || g.who == OwningGroup:
			if c.twin != 0 && i == c.twin {
				twin = len(keptGroups)
			}
			keptGroups = append(keptGroups, g)
		case c.twin != 0 && i == c.twin:
			goneTwin = &c.groups[i]
		case c.other&^g.perm != 0:
			return fmt.Errorf("%w: the entry for %v limits that group, and the group has no name at the destination", ErrUnmappable, g.who)
		default:
			goneGroups = append(goneGroups, g)
			c.reachable--
		}
	}
	if goneTwin != nil {
		// Its members are those of the owning group, whose entry stays.
		em.dropped(*goneTwin, goneTwin.perm&^keptGroups[0].perm)
	}
	for _, g := range goneGroups {
		em.dropped(g, without(g.perm, c.other, keptGroups, twin))
	}
	c.groups, c.twin = keptGroups, twin

	kept := c.users[:0:0]
	for _, u := range c.users {
		if _, ok := em.names[u.who]; ok {
			kept = append(kept, u)
			continue
		}
		if own != nil && u.who == UID(own.uid) {
			// Never read: the owner entry answers for this user.
			em.ls.add(Exact, PrincipalUnmapped, 0, u.who, 0)
			continue
		}
		if groupsAndOther&^u.perm != 0 {
			return fmt.Errorf("%w: the entry for %v limits that user, and the user has no name at the destination", ErrUnmappable, u.who)
		}
		em.dropped(u, without(u.perm, c.other, keptGroups, twin))
		c.reachable--
	}
	c.users = kept

	// A server that keeps POSIX ACLs makes the mask from the named and group
	// entries. All empty, they make an empty mask (see safeMask), so other
	// gives up what it has, unless the source's mask was empty too.
	union := unionOf(c.users) | unionOf(c.groups)
	if em.posixBacked && !inherit && !c.maskEmpty && c.reachable > 0 && union == 0 && c.other != 0 {
		em.ls.add(Stricter, BitsNarrowed, 0, Everyone, dataBits(c.other, em.isDir))
		c.other = 0
	}
	// The same for a default ACL: a new object gets its mask cut down to the
	// group bits of its mode. Other gives up what it has beyond the entries,
	// unless the source was a POSIX ACL with the mask the server makes. A
	// mask made here (heirMask) holds what other has, and is that only where
	// other has nothing to give up (see docs/translation.md, Inheritance).
	if em.posixBacked && inherit && c.reachable > 0 {
		if beyond := c.other &^ union; beyond != 0 && c.mask != union {
			em.ls.add(Stricter, BitsNarrowed, 0, Everyone, dataBits(beyond, em.isDir))
			c.other &^= beyond
		}
	}

	if !inherit {
		em.mode = uint32(c.owner)<<6 | uint32(union)<<3 | uint32(c.other)
	}

	later := unionOf(c.users) | unionOf(c.groups) | c.other
	em.deny(Owner, later&^c.owner, flags)
	em.allow(Owner, c.owner, flags)

	groupsAndOther = unionOf(c.groups) | c.other
	for _, u := range c.users {
		em.deny(u.who, groupsAndOther&^u.perm, flags)
		em.allow(u.who, u.perm, flags)
	}

	// A member of several groups gets what one of its entries holds, not the
	// sum. The owning group and its twin count as one, the larger, if nested.
	twinNests := c.twin != 0 && (c.groups[0].perm&^c.groups[c.twin].perm == 0 || c.groups[c.twin].perm&^c.groups[0].perm == 0)
	sets := make([]posixacl.Perm, 0, len(c.groups))
	for i, g := range c.groups {
		switch {
		case twinNests && i == 0:
			sets = append(sets, g.perm|c.groups[c.twin].perm)
		case twinNests && i == c.twin:
		default:
			sets = append(sets, g.perm)
		}
	}
	apart := notNested(sets)
	if apart == 0 || em.posixBacked || em.compatible {
		// All allows, then all denies: on an NFSv4 server rights add up across
		// groups. That changes nothing where the sets nest, or where the server
		// keeps a POSIX ACL and decides by it.
		for _, g := range c.groups {
			em.allow(g.who, g.perm, flags)
		}
		for _, g := range c.groups {
			em.deny(g.who, c.other&^g.perm, flags)
		}
		if apart != 0 && !em.posixBacked {
			em.ls.add(Wider, GroupsNotAdditive, 0, Principal{}, dataBits(apart, em.isDir))
		}
	} else {
		// Largest set first, each fenced against the later ones: a member of
		// several is judged by the first. The twin stays by the owning group.
		type item struct {
			posixNamed
			unit, lead int
		}
		order := make([]item, len(c.groups))
		for i, g := range c.groups {
			order[i] = item{posixNamed: g, unit: i, lead: bits.OnesCount16(uint16(g.perm))}
		}
		if c.twin != 0 {
			lead := max(order[0].lead, order[c.twin].lead)
			order[0].lead, order[c.twin].lead = lead, lead
			order[c.twin].unit = 0
		}
		slices.SortStableFunc(order, func(x, y item) int {
			if x.lead != y.lead {
				return y.lead - x.lead
			}
			if x.unit != y.unit {
				return x.unit - y.unit
			}
			return bits.OnesCount16(uint16(y.perm)) - bits.OnesCount16(uint16(x.perm))
		})
		var gone posixacl.Perm
		for i, g := range order {
			var rest posixacl.Perm
			for _, h := range order[i+1:] {
				rest |= h.perm
			}
			em.allow(g.who, g.perm, flags)
			em.deny(g.who, (rest|c.other)&^g.perm, flags)
			if i == 0 || order[i-1].unit != g.unit {
				// The entry its members are judged by: what the later
				// ones hold beyond it is gone for a member of both.
				gone |= rest &^ g.perm
			}
		}
		em.ls.add(Stricter, GroupsNotAdditive, 0, Principal{}, dataBits(gone, em.isDir))
	}

	em.allow(Everyone, c.other, flags)

	if em.ownChildren && em.windows && (unionOf(c.users)|unionOf(c.groups)|c.other)&posixacl.Write != 0 {
		// Windows has no sticky bit: only the owner still removes anything.
		em.ls.add(Stricter, StickyNotPreserved, 0, Principal{}, bitDeleteChild)
	}
	return nil
}

// without returns what the requesters of a named entry holding perm lose when
// it is left out and they are judged by other, or as members of a group by
// its entry. The owning group's members get what either it or the twin holds.
func without(perm, other posixacl.Perm, groups []posixNamed, twin int) posixacl.Perm {
	lost := perm &^ other
	for i, g := range groups {
		switch {
		case twin != 0 && i == twin:
		case twin != 0 && i == 0:
			if t := groups[twin].perm; perm&^g.perm != 0 && perm&^t != 0 {
				// Neither of the two holds all of it. Those are the
				// rights that neither holds, or if each right is with
				// one of them, the rights they no longer hold together.
				if lost |= perm &^ (g.perm | t); perm&^(g.perm|t) == 0 {
					lost |= perm &^ g.perm
				}
			}
		default:
			lost |= perm &^ g.perm
		}
	}
	return lost
}

// dropped records that the entry n is left out, and what its requesters lose.
func (em *emitter) dropped(n posixNamed, lost posixacl.Perm) {
	if lost == 0 {
		em.ls.add(Exact, PrincipalUnmapped, 0, n.who, 0)
		return
	}
	em.ls.add(Stricter, PrincipalUnmapped, 0, n.who, dataBits(lost, em.isDir))
}

// posixToACEs writes the access and the default ACL of one object as an entry
// list under the destination's names, and returns the mode that goes with it.
func (t *Translator) posixToACEs(p *posixPair, own ownerIDs, isDir, sticky, groupOfDir bool, names resolution, ls *losses) ([]ace, uint32, error) {
	em := emitter{
		windows:     t.to.Model == SecurityDescriptor,
		posixBacked: t.to.POSIXBacked,
		compatible:  t.policy.Compatible,
		isDir:       isDir,
		sticky:      sticky && isDir,
		names:       names,
		ls:          ls,
	}
	if err := em.emit(&p.access, &own, false); err != nil {
		return nil, 0, err
	}
	if len(p.def.Entries) > 0 {
		// Heirs have their own owner, and their own group unless groupOfDir.
		var heirs *ownerIDs
		if groupOfDir {
			heirs = &ownerIDs{uid: noID, gid: own.gid}
		}
		if err := em.emit(&p.def, heirs, true); err != nil {
			return nil, 0, err
		}
	}
	for i := range em.out {
		e := &em.out[i]
		if e.who.NS == NSUnix {
			e.who = names[e.who]
		}
	}
	return em.out, em.mode, nil
}

// isImageOfMode reports whether the entries are exactly what a mode with no
// ACL is written as. sticky picks which of a directory's two forms that is.
func isImageOfMode(aces []ace, mode uint32, isDir, sticky bool) bool {
	var ls losses
	em := emitter{isDir: isDir, sticky: sticky && isDir, ls: &ls}
	a := posixacl.FromMode(mode & 0o777)
	if err := em.emit(&a, &ownerIDs{}, false); err != nil || len(em.out) != len(aces) {
		return false
	}
	for i := range aces {
		x, y := &aces[i], &em.out[i]
		if x.kind != y.kind || x.flags != y.flags || x.mask != y.mask || x.extra != 0 || x.who != y.who {
			return false
		}
	}
	return true
}

// posixPrincipals lists the named users and groups of a POSIX ACL pair.
func posixPrincipals(p *posixPair) []Principal {
	var list []Principal
	for _, a := range [...]*posixacl.ACL{&p.access, &p.def} {
		for _, e := range a.Entries {
			switch e.Tag {
			case posixacl.User:
				list = append(list, UID(e.ID))
			case posixacl.Group:
				list = append(list, GID(e.ID))
			}
		}
	}
	return list
}
