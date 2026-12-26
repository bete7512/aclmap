package aclmap

import (
	"context"
	"fmt"
	"slices"

	"github.com/bete7512/aclmap/posixacl"
)

// This file reads an NFSv4 ACL from a server which keeps POSIX ACLs and only
// shows them as NFSv4 ACLs, as the Linux NFS server does. It decides by the
// POSIX ACL behind the entries, which read as written can say more than it
// allows. So the ACL is taken back to that POSIX ACL by the method such a
// server uses on the ACLs it is sent, the pessimistic one of
// draft-ietf-nfsv4-acl-mapping-05, section 7: for each principal the first
// mention of a right decides, and a deny counts for whoever may be that user
// or in that group (see docs/translation.md, Servers that keep POSIX ACLs).

// serverSlot is what the entries say about one principal.
type serverSlot struct {
	tag         posixacl.Tag
	who         Principal // as the source names it; unset for the three roles
	first       int       // the first entry that names it
	allow, deny uint32
}

func (s *serverSlot) add(kind aceKind, mask uint32) {
	if kind == aceAllow {
		s.allow |= mask &^ s.deny
	} else {
		s.deny |= mask &^ s.allow
	}
}

// serverPOSIX returns the POSIX ACLs that the entries of l stand for.
func (t *Translator) serverPOSIX(ctx context.Context, src *Source, l *aceList, ls *losses) (posixPair, error) {
	var named []Principal
	for i := range l.aces {
		e := &l.aces[i]
		if e.kind != aceAllow && e.kind != aceDeny {
			return posixPair{}, fmt.Errorf("%w: entry %d is of a type that a server which keeps POSIX ACLs does not show", ErrInvalid, e.index)
		}
		if !src.IsDir && e.flags&flagsInherit != 0 {
			return posixPair{}, fmt.Errorf("%w: entry %d has an inheritance flag, and the object is not a directory", ErrInvalid, e.index)
		}
		switch {
		case e.who == Owner, e.who == OwningGroup, e.who == Everyone:
		case e.who.NS == NSSpecial:
			return posixPair{}, fmt.Errorf("%w: entry %d is for %v, which a server that keeps POSIX ACLs does not show", ErrInvalid, e.index, e.who)
		default:
			named = append(named, e.who)
		}
	}
	if l.hasFlags && l.flags != 0 {
		ls.add(Lost, FlagNotRepresentable, 0, Principal{}, 0)
	}
	ids, err := t.resolve(ctx, NSUnix, t.to, named, ls)
	if err != nil {
		return posixPair{}, err
	}
	// byMode: the destination keeps POSIX ACLs too, so the mode a new
	// object is created with counts there as it did at the source.
	byMode := t.to.Model == POSIXACL || t.to.POSIXBacked
	var p posixPair
	if p.access, err = serverACL(l, ids, src, false, byMode, ls); err != nil {
		return posixPair{}, err
	}
	if src.IsDir {
		if p.def, err = serverACL(l, ids, src, true, byMode, ls); err != nil {
			return posixPair{}, err
		}
	}
	return p, nil
}

// serverACL builds the access ACL from the entries for the object, or with
// inherited set the default ACL, without entries when there is none.
func serverACL(l *aceList, ids resolution, src *Source, inherited, byMode bool, ls *losses) (posixacl.ACL, error) {
	// slots[0] is the owner, slots[1] the owning group. every: what EVERYONE@
	// entries alone say, for everyone else. fresh: where a new slot starts.
	slots := []serverSlot{{tag: posixacl.UserObj}, {tag: posixacl.GroupObj}}
	var every, fresh serverSlot
	seen := false
	for i := range l.aces {
		e := &l.aces[i]
		// Any inheritance flag puts an entry into the server's default ACL.
		inherit := e.flags&flagsInherit != 0
		if inherited != inherit && (inherited || e.flags&flagInheritOnly != 0) {
			continue
		}
		seen = true
		if e.who == Everyone {
			for j := range slots {
				slots[j].add(e.kind, e.mask)
			}
			every.add(e.kind, e.mask)
			fresh.add(e.kind, e.mask)
			continue
		}
		j := 0
		switch e.who {
		case Owner:
		case OwningGroup:
			j = 1
		default:
			if j = slices.IndexFunc(slots, func(s serverSlot) bool { return s.who == e.who }); j < 0 {
				tag := posixacl.User
				if e.who.Kind == KindGroup {
					tag = posixacl.Group
				}
				slots = append(slots, serverSlot{tag: tag, who: e.who, first: e.index, allow: fresh.allow, deny: fresh.deny})
				j = len(slots) - 1
			}
		}
		slots[j].add(e.kind, e.mask)
		if e.kind != aceDeny || j == 0 {
			continue
		}
		// Whoever may be this user or in this group shares its denies so far.
		denied := slots[j].deny
		if slots[j].tag == posixacl.User {
			slots[0].add(aceDeny, denied)
			continue
		}
		for k := range slots {
			if k != j {
				slots[k].add(aceDeny, denied)
			}
		}
		fresh.add(aceDeny, denied)
	}
	if inherited && !seen {
		return posixacl.ACL{}, nil
	}

	isDir := src.IsDir
	// groupKnown: the ACL is for the object, or for new objects that get the
	// group of the directory. Others have groups of their own.
	groupKnown := !inherited || inGroupOfDir(src)
	owner, other := permOf(slots[0].allow, isDir), permOf(every.allow, isDir)
	groups := permOf(slots[1].allow, isDir)
	for _, s := range slots[2:] {
		if s.tag == posixacl.Group {
			groups |= permOf(s.allow, isDir)
		}
	}
	a := posixacl.ACL{Entries: []posixacl.Entry{
		{Tag: posixacl.UserObj, Perm: owner, ID: posixacl.UndefinedID},
		{Tag: posixacl.GroupObj, Perm: permOf(slots[1].allow, isDir), ID: posixacl.UndefinedID},
		{Tag: posixacl.Other, Perm: other, ID: posixacl.UndefinedID},
	}}
	// The server makes the mask from the named and group slots together:
	// union for the entries that stay, shown for all the source has.
	union := slots[1].allow
	shown := slots[1].allow
	reachable := 0
	var gone []serverSlot
	for _, s := range slots[2:] {
		perm := permOf(s.allow, isDir)
		shown |= s.allow
		to, ok := ids[s.who]
		if !ok {
			// Without an id the entry cannot be kept. Its requesters fall
			// through to later entries, which must not give more than it did.
			falls := other
			if s.tag == posixacl.User {
				falls |= groups
			}
			if falls&^perm != 0 {
				return posixacl.ACL{}, fmt.Errorf("%w: entry %d limits %v, which has no id here", ErrUnmappable, s.first, s.who)
			}
			gone = append(gone, s)
			continue
		}
		// Two principals with one id never get this far: resolve takes it
		// from both (see apart). The check stays in case that changes.
		if slices.ContainsFunc(a.Entries, func(e posixacl.Entry) bool { return e.Tag == s.tag && e.ID == to.ID }) {
			return posixacl.ACL{}, fmt.Errorf("%w: entry %d names %v, and an earlier entry names the same id in another way", ErrInvalid, s.first, s.who)
		}
		a.Entries = append(a.Entries, posixacl.Entry{Tag: s.tag, Perm: perm, ID: to.ID})
		union |= s.allow
		if (s.tag == posixacl.User && (inherited || to.ID != src.UID)) || (s.tag == posixacl.Group && (!groupKnown || to.ID != src.GID)) {
			reachable++
		}
	}
	if len(gone) > 0 {
		// What the entries left out gave beyond the ones that stay.
		stay := []posixNamed{{perm: a.Entries[1].Perm}}
		twin := 0
		for _, e := range a.Entries[3:] {
			if e.Tag == posixacl.Group {
				if groupKnown && e.ID == src.GID {
					twin = len(stay)
				}
				stay = append(stay, posixNamed{perm: e.Perm})
			}
		}
		for _, s := range gone {
			if lost := without(permOf(s.allow, isDir), other, stay, twin); lost != 0 {
				ls.add(Stricter, PrincipalUnmapped, s.first, s.who, dataBits(lost, isDir))
			} else {
				ls.add(Exact, PrincipalUnmapped, s.first, s.who, 0)
			}
		}
	}

	// The mask the server keeps may differ from the union of these entries,
	// and only the group bits of the mode show it. The mode is believed when
	// it can be that of this ACL: its owner and other bits are those of the
	// entries, and its group bits hold all the named and group entries show.
	named := len(a.Entries) > 3
	mask := permOf(union, isDir)
	kept := posixacl.Perm(src.Mode >> 3 & 7)
	switch all := permOf(shown, isDir); {
	case inherited && named:
		// The mask of a default ACL is not shown; the result gets one that
		// holds what other has as well (see heirMask). If the source's was
		// what the server makes of these entries, a new object whose mode
		// left nothing of it was judged by other. Here its entries judge it,
		// which is stricter, and the report says that it may be. Without
		// byMode that is said only of entries that are all empty.
		beyond := other &^ mask
		if !byMode && mask != 0 {
			beyond = 0
		}
		if beyond != 0 && reachable > 0 {
			ls.add(Stricter, MaskNotPreserved, 0, Principal{}, dataBits(beyond, isDir))
		}
		mask = heirMask(mask, other)
	case inherited:
	case src.Mode&0o707 == uint32(owner)<<6|uint32(other) && kept&all == all:
		// A mask that holds more than the entries limits nobody, and puts the
		// mode of the source on a POSIX destination. An empty one over empty
		// entries matters: Linux then judges the named users and groups by
		// other (see safeMask).
		mask = kept
	case named && mask == 0 && other != 0 && reachable > 0:
		// That case, and no mode to tell whether the mask is empty: the
		// entries look the same either way. The ACL is taken to be read, the
		// stricter of the two, and the report says that it may be.
		mask = safeMask(mask, other)
		ls.add(Stricter, MaskNotPreserved, 0, Principal{}, dataBits(other, isDir))
	}
	// Without named entries, a mask equal to the owning group's says nothing.
	if named || mask != a.Entries[1].Perm {
		a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: mask, ID: posixacl.UndefinedID})
	}
	a.Sort()
	return a, nil
}
