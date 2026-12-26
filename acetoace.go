package aclmap

import (
	"context"
	"fmt"

	"github.com/bete7512/aclmap/nfs4acl"
)

// This file carries an entry list between NFSv4 and Windows. What differs is
// who an entry can name, a handful of rights, and the flags of the ACL.

// acesToACEs translates l for the destination of t. names maps its users and
// groups; the owner and the owning group stay (see substituteOwner).
func (t *Translator) acesToACEs(l *aceList, isDir, sticky bool, names resolution, owner Principal, ls *losses) (aceList, error) {
	toWindows := t.to.Model == SecurityDescriptor
	// Windows has no sticky bit: the right to remove any child is left to the
	// owner, and those who could remove what they own lose that.
	sticky = sticky && isDir && toWindows
	adds := false // somebody else may add to the directory
	flagged := toWindows || t.to.ACLFlags
	out := aceList{hasFlags: flagged, aces: make([]ace, 0, len(l.aces)+1)}

	switch {
	case l.hasFlags && flagged:
		out.flags = l.flags
	case l.hasFlags && l.flags != 0:
		ls.add(Lost, FlagNotRepresentable, 0, Principal{}, 0)
	case !l.hasFlags && toWindows:
		// The source's ACL is complete as it stands. On Windows only a
		// protected DACL stays so when the ACL of a parent changes.
		out.flags = nfs4acl.Protected
	}
	if l.audit {
		ls.add(Lost, TypeNotRepresentable, 0, Principal{}, 0)
	}
	if l.null {
		// A null DACL grants everything to everyone.
		ls.add(Exact, EntriesManufactured, 0, Principal{}, 0)
		out.aces = append(out.aces, ace{kind: aceAllow, mask: commonBits, who: Everyone})
		return out, nil
	}

	if owners, ok := names[l.ownerGroup]; ok && !toWindows {
		if _, limited := l.ownerRightsWithheld(false); limited == nil {
			// Windows lets all members of an owning group read and change the
			// ACL, an NFSv4 server only the one owning user. An entry gives
			// it to them: first, as the right itself comes before any entry.
			out.aces = append(out.aces, ace{kind: aceAllow, mask: ownerACLRights, who: owners})
			ls.add(Exact, EntriesManufactured, 0, l.owner, 0)
		}
	}

	// Where the source has entries to inherit and none arrives, a new object
	// gets the destination's defaults, which may be more. had and has say
	// which kinds of new object (see heirFile) had one, and which have one.
	var had, has uint8
	var lost []lostHeirs // the inheritable entries that were left out

	var opens openRights
	if toWindows {
		opens = l.openRights(isDir, t.policy.Widen&WidenWindowsOpen != 0)
	}
	// Whoever holds the owner's SID owns this object on Windows. New objects
	// are their maker's: there only an entry for the owner as such counts.
	owns := func(who, to Principal) uint8 {
		switch {
		case who == Owner:
			return ownerEverywhere
		case owner.Name != "" && to.NS == NSSID && to.Name == owner.Name:
			return ownerHere
		}
		return ownerNowhere
	}

	for i := range l.aces {
		e := l.aces[i]
		who := e.who
		if !isDir {
			// Inheritance means something on a directory only.
			if e.flags&flagInheritOnly != 0 {
				continue
			}
			e.flags &^= flagsInherit
		}
		inherit := e.flags & (flagFile | flagDir)
		reach := heirs(e.flags)
		drop := func(why error) {
			lost = append(lost, lostHeirs{&l.aces[i], reach, why})
		}
		switch e.kind {
		case aceAudit:
			ls.add(Lost, TypeNotRepresentable, e.index, who, 0)
			continue
		case aceAllowLike:
			ls.add(Stricter, TypeNotRepresentable, e.index, who, e.mask)
			had |= reach
			drop(ErrNotRepresentable)
			continue
		case aceDenyLike:
			return aceList{}, fmt.Errorf("%w: entry %d is of a type that may refuse access and has no counterpart", ErrNotRepresentable, e.index)
		}
		had |= reach
		if e.extra != 0 {
			ls.add(Lost, RightNotRepresentable, e.index, who, e.extra)
			e.extra = 0
		}
		if inherit == 0 {
			if e.flags&flagInheritOnly != 0 {
				continue // applies to nothing and is inherited by nothing
			}
			if e.mask == 0 {
				continue // decides nothing
			}
		}
		if toWindows {
			// SYNCHRONIZE means nothing to NFSv4; most Windows opens need it.
			if e.kind == aceAllow {
				if e.mask != 0 {
					e.mask |= bitSynchronize
				}
			} else if e.mask &^= bitSynchronize; e.mask == 0 && inherit == 0 {
				continue
			}
		}
		if e.flags&flagInherited != 0 && !flagged {
			ls.add(Lost, FlagNotRepresentable, e.index, who, 0)
			e.flags &^= flagInherited
		}
		e.flags &^= flagSuccess | flagFailed

		if who.NS != NSSpecial {
			to, ok := names[who]
			if !ok {
				if e.kind == aceDeny && e.mask != 0 {
					return aceList{}, fmt.Errorf("%w: entry %d denies rights to %v", ErrUnmappable, e.index, who)
				}
				// A left-out allow takes away what it alone gave, taken to be
				// all of it for an entry that new objects inherit.
				lost := e.mask
				if inherit == 0 {
					lost = goneWith(l.aces, i)
				}
				if lost == 0 {
					ls.add(Exact, PrincipalUnmapped, e.index, who, 0)
				} else {
					ls.add(Stricter, PrincipalUnmapped, e.index, who, lost)
				}
				drop(ErrUnmappable)
				continue
			}
			e.who = to
		}
		if !toWindows {
			// A creator entry is an inherit-only one for OWNER@ or GROUP@.
			e.creator = false
		}
		has |= reach
		if toWindows && e.kind == aceAllow {
			if short := opens.short(l, &l.aces[i], isDir, owns(who, e.who)); short != 0 {
				if opens.add {
					e.mask |= short
					ls.add(Wider, OpenRightsAdded, e.index, who, short)
				} else {
					ls.add(Exact, OpenRightsMissing, e.index, who, short)
				}
			}
		}
		onDir := sticky && e.kind == aceAllow && who != Owner && e.flags&flagInheritOnly == 0
		if onDir && e.mask&bitWriteData != 0 {
			adds = true
		}
		if onDir && e.mask&bitDeleteChild != 0 {
			ls.add(Stricter, StickyNotPreserved, e.index, who, bitDeleteChild)
			here := e
			here.mask &^= bitDeleteChild
			here.flags &^= flagsInherit
			if here.mask&^bitSynchronize != 0 {
				out.aces = append(out.aces, here)
			}
			if inherit == 0 {
				continue
			}
			// What is created in the directory is not sticky.
			e.flags |= flagInheritOnly
		}
		out.aces = append(out.aces, e)
	}
	if adds {
		ls.add(Stricter, StickyNotPreserved, 0, Principal{}, bitDeleteChild)
	}

	if !toWindows {
		// An NFSv4 server lets the owner read and change the ACL regardless.
		for _, children := range [...]bool{false, true} {
			if children && !isDir {
				break
			}
			withheld, e := l.ownerRightsWithheld(children)
			if withheld == 0 {
				continue
			}
			if t.policy.Widen&WidenImplicit == 0 {
				return aceList{}, fmt.Errorf("%w: entry %d is for OWNER RIGHTS, so the owner may %s only where an entry says so; an NFSv4 server allows it regardless",
					ErrNotRepresentable, e.index, withheldText(withheld))
			}
			ls.add(Wider, ImplicitRight, e.index, e.who, withheld)
		}
	}

	if gone := had &^ has; gone != 0 {
		if t.policy.Widen&WidenChildren == 0 {
			for _, x := range lost {
				if x.reach&gone == 0 {
					continue
				}
				return aceList{}, fmt.Errorf("%w: entry %d for %v cannot be carried over, and nothing else is left for %s to inherit; they would get the destination's defaults instead",
					x.why, x.e.index, x.e.who, heirsText(x.reach&gone))
			}
			return aceList{}, fmt.Errorf("%w: no entry is left for %s to inherit; they would get the destination's defaults instead", ErrNotRepresentable, heirsText(gone))
		}
		ls.add(Wider, InheritanceNarrowed, 0, Principal{}, 0)
	}
	return out, nil
}

// The new objects an entry is inherited by.
const (
	heirFile     uint8 = 1 << iota // files made in the directory
	heirDir                        // directories made in it
	heirDeepFile                   // files made further down
	heirDeepDir                    // directories made further down
	// The object the entry is on: not an heir, but the fifth it can apply to.
	reachSelf
	reaches = 5
)

// reachOf says what an entry applies to: its object, new objects, or both.
func reachOf(flags uint8, isDir bool) uint8 {
	if !isDir {
		if flags&flagInheritOnly != 0 {
			return 0
		}
		return reachSelf
	}
	r := heirs(flags)
	if flags&flagInheritOnly == 0 {
		r |= reachSelf
	}
	return r
}

// openWith returns the rights that go along with the data rights in mask, as
// far as mask lacks them: a Windows program asks for generic read, write or
// execute, and is refused if any part is missing. Never a data right: generic
// write needs write and append both, so a mask with one of them gets nothing
// (see docs/translation.md, NFSv4 and Windows).
func openWith(mask uint32) uint32 {
	var with uint32
	if mask&bitReadData != 0 {
		with |= bitReadAttrs | nfs4acl.ReadNamedAttrs | bitReadACL
	}
	if mask&bitWriteData != 0 && mask&bitAppendData != 0 {
		with |= bitWriteAttrs | nfs4acl.WriteNamedAttrs | bitReadACL
	}
	if mask&bitExecute != 0 {
		with |= bitReadAttrs | bitReadACL
	}
	return with &^ mask
}

// Where an entry is for the owner of the object it is on.
const (
	ownerNowhere    uint8 = iota
	ownerHere             // a principal with the SID of this object's owner
	ownerEverywhere       // OWNER@, which is the owner of every object it reaches
)

// openRights is what a list says, as a whole, about the rights of openWith.
type openRights struct {
	add bool // the rights are to be added (WidenWindowsOpen)
	// denied are the rights some entry denies to somebody. They are added
	// nowhere: an allow that got one could overrule a later deny.
	denied uint32
	// source holds, for each thing an entry can apply to, what the entries
	// for everyone give there in the source; result the same for the result,
	// where they may have got more. Nobody is short of a right everyone has.
	source, result reached
	// own: the same per other principal, as in the source; filled on demand.
	own map[Principal]*reached
}

// reached is a set of rights for each thing an entry can apply to.
type reached [reaches]uint32

func (r *reached) add(reach uint8, mask uint32) {
	for s := range reaches {
		if reach&(1<<s) != 0 {
			r[s] |= mask
		}
	}
}

func (l *aceList) openRights(isDir, add bool) openRights {
	o := openRights{add: add}
	for i := range l.aces {
		if e := &l.aces[i]; e.kind == aceDeny || e.kind == aceDenyLike {
			o.denied |= e.mask
		}
	}
	for i := range l.aces {
		if e := &l.aces[i]; e.kind == aceAllow && e.who == Everyone {
			o.source.add(reachOf(e.flags, isDir), e.mask)
		}
	}
	o.result = o.source
	if add {
		for i := range l.aces {
			if e := &l.aces[i]; e.kind == aceAllow && e.who == Everyone {
				o.result.add(reachOf(e.flags, isDir), o.short(l, e, isDir, ownerNowhere))
			}
		}
	}
	return o
}

// short returns the rights of openWith that the allow entry e lacks for a
// Windows program: those no entry denies and that its principal does not have
// wherever e applies, from everyone's entries or its own. owner says where e
// is for the owner, who may read the ACL without an entry. Rights that come
// by a group are not seen: the list does not say who is in which.
func (o *openRights) short(l *aceList, e *ace, isDir bool, owner uint8) uint32 {
	short := openWith(e.mask) &^ o.denied
	if owner == ownerEverywhere {
		short &^= bitReadACL
	}
	reach := reachOf(e.flags, isDir)
	if short == 0 || reach == 0 {
		return 0
	}
	// An entry for everyone is measured against source, which decides whether
	// it gets more; any other against result and what its principal has.
	have := &o.result
	var mine *reached
	if e.who == Everyone {
		have = &o.source
	} else {
		if o.own == nil {
			o.own = make(map[Principal]*reached)
			for i := range l.aces {
				x := &l.aces[i]
				if x.kind != aceAllow || x.who == Everyone {
					continue
				}
				r := o.own[x.who]
				if r == nil {
					r = new(reached)
					o.own[x.who] = r
				}
				r.add(reachOf(x.flags, isDir), x.mask)
			}
		}
		mine = o.own[e.who]
	}
	everywhere := ^uint32(0)
	for s := range reaches {
		if reach&(1<<s) == 0 {
			continue
		}
		there := have[s]
		if mine != nil {
			there |= mine[s]
		}
		if owner == ownerHere && 1<<s == reachSelf {
			there |= bitReadACL
		}
		everywhere &= there
	}
	return short &^ everywhere
}

// heirs says which new objects an entry with these flags applies to once it
// is inherited. A directory that keeps an entry marked for files alone, to
// pass it on, does not count: with nothing else it is closed to everyone on
// some systems and gets their defaults on others. The files below it count.
func heirs(flags uint8) uint8 {
	file, dir, on := flags&flagFile != 0, flags&flagDir != 0, flags&flagNoPropagate == 0
	var h uint8
	if file {
		h |= heirFile
	}
	if dir {
		h |= heirDir
	}
	if file && on {
		h |= heirDeepFile
	}
	if dir && on {
		h |= heirDeepDir
	}
	return h
}

// lostHeirs is an inheritable entry that was left out, and why.
type lostHeirs struct {
	e     *ace
	reach uint8
	why   error
}

func heirsText(h uint8) string {
	switch {
	case h&(heirFile|heirDir) != 0:
		return "new objects"
	default:
		return "new objects below the first level"
	}
}

// withheldText names the owner's rights in mask for an error message.
func withheldText(mask uint32) string {
	switch mask & ownerACLRights {
	case bitReadACL:
		return "read the ACL"
	case bitWriteACL:
		return "change the ACL"
	}
	return "read and change the ACL"
}

// measuredBits are the rights two entry lists are compared on: the ones both
// models have, without SYNCHRONIZE, which follows the destination.
const measuredBits = commonBits &^ bitSynchronize

// goneWith returns the rights somebody may lose when the allow entry at i,
// which applies to its object and is not inherited, is left out. A right is
// not lost if an earlier entry for everyone or the same principal mentions
// it, or if a later allow for everyone mentions it before any deny.
func goneWith(aces []ace, i int) uint32 {
	e := &aces[i]
	applies := func(x *ace) bool {
		return x.flags&flagInheritOnly == 0 && (x.kind == aceAllow || x.kind == aceDeny)
	}
	open := e.mask & measuredBits
	for j := 0; j < i && open != 0; j++ {
		if x := &aces[j]; applies(x) && (x.who == Everyone || x.who == e.who) {
			open &^= x.mask
		}
	}
	var lost uint32
	for rest := open; rest != 0; rest &= rest - 1 {
		bit := rest & -rest
		arrives := false
		for j := i + 1; j < len(aces); j++ {
			x := &aces[j]
			if !applies(x) || x.mask&bit == 0 {
				continue
			}
			if x.kind == aceDeny {
				break
			}
			if x.who == Everyone {
				arrives = true
				break
			}
		}
		if !arrives {
			lost |= bit
		}
	}
	return lost
}

// substituteOwner replaces the owner and the owning group by what Windows has
// for them: the SID that holds the role on the object, CREATOR OWNER or
// CREATOR GROUP in what is inherited. With groupOfDir new objects get the
// directory's group, not their creator's, so their group entry names it.
func substituteOwner(aces []ace, owner, group Principal, groupOfDir bool, ls *losses) []ace {
	out := make([]ace, 0, len(aces)+2)
	for _, e := range aces {
		if (e.who != Owner && e.who != OwningGroup) || e.creator {
			out = append(out, e)
			continue
		}
		if e.flags&flagInheritOnly == 0 {
			now := e
			now.flags &^= flagsInherit
			now.who = owner
			if e.who == OwningGroup {
				now.who = group
			}
			out = append(out, now)
			ls.add(Exact, PrincipalSubstituted, 0, e.who, 0)
		}
		if e.flags&(flagFile|flagDir) != 0 {
			later := e
			later.flags |= flagInheritOnly
			if e.who == OwningGroup && groupOfDir {
				later.who = group
				ls.add(Exact, PrincipalSubstituted, 0, e.who, 0)
			} else {
				later.creator = true
			}
			out = append(out, later)
		}
	}
	return out
}

// listPrincipals returns the users and groups the entries of l name.
func listPrincipals(l *aceList) []Principal {
	var list []Principal
	for i := range l.aces {
		if who := l.aces[i].who; who.NS != NSSpecial && !who.IsZero() {
			list = append(list, who)
		}
	}
	return list
}

// sidKinds resolves the SIDs of l, along with more, for a destination that
// tells users from groups, and rewrites the entries to say which each is for.
// A SID can be a user, a group or both: asked both ways, its entry becomes
// one for the user, one for the group or both, or stays if it is neither.
// Where the owner SID is also a group, each OWNER RIGHTS entry gets a twin
// for it: its members were owners too (see docs/translation.md, Principals).
func (t *Translator) sidKinds(ctx context.Context, l *aceList, to Namespace, ls *losses, more ...Principal) (resolution, error) {
	asUser := func(p Principal) Principal { p.Kind = KindUser; return p }
	asGroup := func(p Principal) Principal { p.Kind = KindGroup; return p }
	ask := make([]Principal, 0, 2*len(l.aces)+len(more)+1)
	for i := range l.aces {
		if who := l.aces[i].who; who.NS == NSSID {
			ask = append(ask, asUser(who), asGroup(who))
		}
	}
	var owners Principal // the owner SID as a group
	if !l.owner.IsZero() {
		owners = asGroup(l.owner)
		ask = append(ask, owners)
	}
	res, err := t.resolve(ctx, to, t.to, append(ask, more...), ls)
	if err != nil {
		return nil, err
	}
	if _, ok := res[owners]; !ok || ls.private[owners] {
		// No group goes by the owner SID, or only the owner's private group.
		owners = Principal{}
	}

	out := make([]ace, 0, len(l.aces))
	for _, e := range l.aces {
		switch {
		case e.who.NS == NSSID:
			u, g := asUser(e.who), asGroup(e.who)
			_, isUser := res[u]
			_, isGroup := res[g]
			if isUser && ls.private[g] {
				// The group is the private group of that user, whose entry
				// already reaches its one member (Mapping.PrivateGroup).
				isGroup = false
			}
			if isUser {
				e.who = u
				out = append(out, e)
			}
			if isGroup {
				e.who = g
				out = append(out, e)
			}
			if !isUser && !isGroup {
				out = append(out, e)
			}
		case e.ownerRights && !owners.IsZero():
			out = append(out, e)
			if e.flags&flagInheritOnly == 0 {
				// What is created later has an owner of its own.
				twin := e
				twin.who, twin.ownerRights = owners, false
				twin.flags &^= flagsInherit
				out = append(out, twin)
			}
		default:
			out = append(out, e)
		}
	}
	l.aces = out
	l.ownerGroup = owners
	return res, nil
}
