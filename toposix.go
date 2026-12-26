package aclmap

import (
	"context"
	"fmt"
	"math/bits"
	"slices"

	"github.com/bete7512/aclmap/posixacl"
)

// This file turns an NFSv4 ACL or a Windows DACL into a POSIX ACL by first
// mention, read pessimistically. A class of requesters gets a right only if
// the first entry that certainly applies and mentions it is an allow, and no
// entry that may apply denies it before: never wider than the source. What a
// requester had beyond is reported (see docs/translation.md, NFSv4 to POSIX).

// dataBits returns the right bits that POSIX permissions stand for.
func dataBits(p posixacl.Perm, isDir bool) uint32 {
	var bits uint32
	if p&posixacl.Read != 0 {
		bits |= bitReadData
	}
	if p&posixacl.Write != 0 {
		bits |= bitWriteData | bitAppendData
		if isDir {
			bits |= bitDeleteChild
		}
	}
	if p&posixacl.Execute != 0 {
		bits |= bitExecute
	}
	return bits
}

// permOf returns the POSIX permissions whose right bits are all in mask.
func permOf(mask uint32, isDir bool) posixacl.Perm {
	var p posixacl.Perm
	for _, one := range [...]posixacl.Perm{posixacl.Read, posixacl.Write, posixacl.Execute} {
		if bits := dataBits(one, isDir); mask&bits == bits {
			p |= one
		}
	}
	return p
}

// Rights a POSIX file system gives without being asked.
const (
	implicitAll   = bitReadAttrs | bitReadACL | bitSynchronize
	implicitOwner = bitWriteAttrs | bitWriteACL
	// Rights a POSIX ACL has no place for, for anybody.
	noPlace = bitDelete | bitWriteOwner
)

type classKind uint8

const (
	classOwner classKind = iota + 1
	classUser
	classGroupObj
	classGroup
	classOther
	classEveryone // source side only: EVERYONE@
	classSpread   // source side only: a role such as AUTHENTICATED@
	// Source side only: a user or a group without an id at the destination.
	classLostUser
	classLostGroup
)

// class is a POSIX entry, or what the principal of a source entry amounts to.
type class struct {
	kind classKind
	id   uint32
}

type certainty uint8

const (
	never certainty = iota
	maybe
	sure
)

// applies says whether a source entry for p applies to the requesters of
// target. In a default ACL any named user may turn out to be the owner.
func applies(p, target class, inDefault bool) certainty {
	switch p.kind {
	case classEveryone:
		return sure
	case classSpread:
		// Certain for the holders of the role, when the list is read for
		// them; possible for everybody else, the other entry included.
		if target == p {
			return sure
		}
		return maybe
	case classOwner:
		if target.kind == classOwner {
			return sure
		}
	case classUser:
		if target == p {
			return sure
		}
		if inDefault && target.kind == classOwner {
			return maybe
		}
	case classLostUser:
		// Without an id it owns nothing at the destination.
		if target == p {
			return sure
		}
	case classGroupObj, classGroup, classLostGroup:
		if target == p {
			return sure
		}
		if target.kind != classOther {
			return maybe
		}
	}
	return never
}

// posixACE is a source entry reduced to what the evaluation needs.
type posixACE struct {
	allow bool
	mask  uint32
	cls   class
	index int
	who   Principal
	flags uint8 // of an inheritable entry: who inherits it
}

const maxBit = 21 // SYNCHRONIZE is bit 20

// classEval is the outcome of reading a list for one class.
type classEval struct {
	// sureAllow and sureDeny: rights whose first certain mention is an allow
	// or a deny. blocked and possible: rights a "maybe" entry denies or
	// allows before any certain mention.
	sureAllow, sureDeny, blocked, possible uint32
	// The position in the list of the entry responsible, per bit.
	allowBy, denyBy, blockBy, possibleBy [maxBit]int32
}

func (ev *classEval) granted() uint32 { return ev.sureAllow &^ ev.blocked }

func mark(by *[maxBit]int32, set uint32, pos int) {
	for set &= 1<<maxBit - 1; set != 0; set &= set - 1 {
		by[bits.TrailingZeros32(set)] = int32(pos)
	}
}

// reader reads one list for one class of requesters after another. Principals
// are numbered once, so each reading is one pass however many there are.
type reader struct {
	list      []posixACE
	inDefault bool
	num       []int32         // per entry: the number of its principal
	classes   []class         // per number: the principal
	numbers   map[class]int32 // the same the other way round, for a long list
	seen      []uint32        // per number: what one reading has met so far
}

func newReader(list []posixACE, inDefault bool) *reader {
	r := &reader{list: list, inDefault: inDefault, num: make([]int32, len(list))}
	if len(list) > 32 {
		r.numbers = make(map[class]int32, len(list))
	}
	for i := range list {
		n := r.numberOf(list[i].cls)
		if n < 0 {
			n = int32(len(r.classes))
			r.classes = append(r.classes, list[i].cls)
			if r.numbers != nil {
				r.numbers[list[i].cls] = n
			}
		}
		r.num[i] = n
	}
	r.seen = make([]uint32, len(r.classes))
	return r
}

// numberOf returns the number of a principal, or -1 if it has no entry.
func (r *reader) numberOf(c class) int32 {
	if r.numbers != nil {
		if n, ok := r.numbers[c]; ok {
			return n
		}
		return -1
	}
	return int32(slices.Index(r.classes, c))
}

// read reads the list for the requesters of the class target.
func (r *reader) read(target class) classEval {
	var ev classEval
	var decided uint32
	// Only the first mention of a right by each "maybe" principal counts.
	clear(r.seen)
	for pos := range r.list {
		e := &r.list[pos]
		switch applies(e.cls, target, r.inDefault) {
		case sure:
			fresh := e.mask &^ decided
			decided |= e.mask
			if e.allow {
				ev.sureAllow |= fresh
				mark(&ev.allowBy, fresh, pos)
			} else {
				ev.sureDeny |= fresh
				mark(&ev.denyBy, fresh, pos)
			}
		case maybe:
			mentioned := &r.seen[r.num[pos]]
			early := e.mask &^ *mentioned &^ decided
			*mentioned |= e.mask
			if e.allow {
				mark(&ev.possibleBy, early&^ev.possible, pos)
				ev.possible |= early
			} else {
				mark(&ev.blockBy, early&^ev.blocked, pos)
				ev.blocked |= early
			}
		}
	}
	return ev
}

// posixPair is the POSIX form of one object's permissions.
type posixPair struct {
	access posixacl.ACL
	def    posixacl.ACL // no entries: no default ACL
}

func (p *posixPair) trivial() bool {
	_, equiv := p.access.EquivMode()
	return equiv && len(p.def.Entries) == 0
}

// acesToPOSIX builds the POSIX ACLs for a list. ids maps its principals to
// uids and gids. groupOfDir: what is created in the directory gets its group.
func (t *Translator) acesToPOSIX(ctx context.Context, l *aceList, ids resolution, ownerUID, ownerGID uint32, isDir, sticky, groupOfDir bool, ls *losses) (posixPair, error) {
	if l.audit {
		ls.add(Lost, TypeNotRepresentable, 0, Principal{}, 0)
	}
	if l.null {
		// A null DACL grants everything to everyone.
		ls.add(Exact, EntriesManufactured, 0, Principal{}, 0)
		ls.add(Lost, RightNotRepresentable, 0, Everyone, noPlace|implicitOwner)
		return posixPair{access: posixacl.FromMode(0o777)}, nil
	}
	if !l.ownerGroup.IsZero() {
		if _, limited := l.ownerRightsWithheld(false); limited == nil {
			// Windows lets all members of an owning group change the ACL; a
			// POSIX file system only the owning user, whatever the entries.
			ls.add(Lost, RightNotRepresentable, 0, l.owner, bitWriteACL)
		}
	}

	// access holds the entries for the object itself, handed the entries new
	// objects inherit, and def those of them that go into the default ACL.
	var access, handed, def []posixACE
	// inherits: the source has entries for new objects to inherit. A default
	// ACL is then needed even if it keeps none of them: without one a new
	// object gets what its creator's mode says, which may be more.
	inherits := false
	partial := false // an entry goes to fewer objects than a default ACL
	// Principals that get no POSIX entry, and their allow entries: those stay
	// in the lists so that what their principals lose can be reported.
	var strangers []Principal
	var leftOut []*ace
	for i := range l.aces {
		e := &l.aces[i]
		inherited := isDir && e.flags&(flagFile|flagDir) != 0
		switch e.kind {
		case aceAudit:
			ls.add(Lost, TypeNotRepresentable, e.index, e.who, 0)
			continue
		case aceAllowLike:
			ls.add(Stricter, TypeNotRepresentable, e.index, e.who, e.mask)
			inherits = inherits || inherited
			continue
		case aceDenyLike:
			return posixPair{}, fmt.Errorf("%w: entry %d is of a type that may refuse access and has no counterpart", ErrNotRepresentable, e.index)
		}
		inherits = inherits || inherited
		if e.mask == 0 {
			continue // decides nothing
		}
		onObject := e.flags&flagInheritOnly == 0
		if !onObject && !inherited {
			continue
		}

		// The present owner or owning group need not own what comes later.
		var onObj, onNew class
		switch {
		case e.who == Owner:
			onObj = class{kind: classOwner}
			onNew = onObj
		case e.who == OwningGroup:
			onObj = class{kind: classGroupObj}
			onNew = onObj
		case e.who == Everyone:
			onObj = class{kind: classEveryone}
			onNew = onObj
		case e.who.NS == NSSpecial:
			// Nobody can say who holds a role such as AUTHENTICATED@ here:
			// its denies may hit anyone, and its allows get no entry.
			onObj = class{kind: classSpread, id: uint32(strangerIndex(&strangers, e.who))}
			onNew = onObj
			if e.kind == aceAllow {
				leftOut = append(leftOut, e)
			}
		default:
			id, ok := ids[e.who]
			switch {
			case !ok && e.kind == aceDeny:
				return posixPair{}, fmt.Errorf("%w: entry %d denies rights to %v", ErrUnmappable, e.index, e.who)
			case !ok:
				// An allow for somebody who has no id here gets no entry.
				onNew = class{kind: classLostGroup, id: uint32(strangerIndex(&strangers, e.who))}
				if e.who.Kind == KindUser {
					onNew.kind = classLostUser
				}
				onObj = onNew
				leftOut = append(leftOut, e)
			case id.Kind == KindGroup:
				onNew = class{kind: classGroup, id: id.ID}
				onObj = onNew
				if id.ID == ownerGID {
					onObj = class{kind: classGroupObj}
					if groupOfDir {
						// What is created here has this group too.
						onNew = onObj
					}
				}
			default:
				onNew = class{kind: classUser, id: id.ID}
				onObj = onNew
				if id.ID == ownerUID {
					onObj = class{kind: classOwner}
				}
			}
		}
		if e.kind == aceAllow {
			lost := e.mask & noPlace
			forOwner := onObj.kind == classOwner
			if !onObject {
				forOwner = onNew.kind == classOwner
			}
			if !forOwner {
				lost |= e.mask & implicitOwner
			}
			if lost != 0 {
				ls.add(Lost, RightNotRepresentable, e.index, e.who, lost)
			}
		}

		pe := posixACE{allow: e.kind == aceAllow, mask: e.mask, index: e.index, who: e.who, flags: e.flags}
		if onObject {
			pe.cls = onObj
			access = append(access, pe)
		}
		if inherited {
			// A default ACL goes to files and directories at every depth: an
			// allow for fewer cannot be kept; a deny can, and denies more.
			pe.cls = onNew
			handed = append(handed, pe)
			whole := e.flags&flagFile != 0 && e.flags&flagDir != 0 && e.flags&flagNoPropagate == 0
			if whole || e.kind == aceDeny {
				def = append(def, pe)
			}
			partial = partial || !whole
		}
	}

	// byEntries says, for the object and for new objects, whether an OWNER
	// RIGHTS entry makes the owner's right to the ACL depend on the entries.
	var byEntries [2]bool
	for n, children := range [...]bool{false, true} {
		if children && !isDir {
			break
		}
		withheld, e := l.ownerRightsWithheld(children)
		byEntries[n] = e != nil
		if withheld == 0 {
			continue
		}
		if t.policy.Widen&WidenImplicit == 0 {
			return posixPair{}, fmt.Errorf("%w: entry %d is for OWNER RIGHTS, so the owner may %s only where an entry says so; a POSIX file system allows it regardless",
				ErrNotRepresentable, e.index, withheldText(withheld))
		}
		ls.add(Wider, ImplicitRight, e.index, e.who, withheld)
	}

	var out posixPair
	built, err := t.buildPOSIX(ctx, access, false, isDir, sticky && isDir, byEntries[0], ls)
	if err != nil {
		return posixPair{}, err
	}
	out.access = built.acl
	if inherits {
		// What is created in a sticky directory is not sticky itself.
		if built, err = t.buildPOSIX(ctx, def, true, true, false, byEntries[1], ls); err != nil {
			return posixPair{}, err
		}
		out.def = built.acl
		if partial {
			// The default ACL gives the least any new object got at the
			// source. Each kind of new object is held against it.
			var list []posixACE
			for _, kind := range [...]struct{ dir, deep bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
				list = list[:0]
				for i := range handed {
					e := &handed[i]
					reaches := e.flags&flagFile != 0
					if kind.dir {
						reaches = e.flags&flagDir != 0
					}
					if reaches && !(kind.deep && e.flags&flagNoPropagate != 0) {
						list = append(list, *e)
					}
				}
				if err := shortfall(ctx, newReader(list, true), built.targets, built.perms, kind.dir, false, InheritanceNarrowed, ls); err != nil {
					return posixPair{}, err
				}
			}
		}
	}
	for _, e := range leftOut {
		why := leftOutReason(e.who)
		if ls.find(Stricter, why, e.index, e.who) == nil {
			// Left out, and nobody is worse off for it.
			ls.add(Exact, why, e.index, e.who, 0)
		}
	}
	return out, nil
}

// strangerIndex numbers the principals that get no POSIX entry.
func strangerIndex(strangers *[]Principal, who Principal) int {
	n := slices.Index(*strangers, who)
	if n < 0 {
		n = len(*strangers)
		*strangers = append(*strangers, who)
	}
	return n
}

// leftOutReason is what the report says about an allow without a POSIX entry.
func leftOutReason(who Principal) Reason {
	if who.NS == NSSpecial {
		return ACEDropped
	}
	return PrincipalUnmapped
}

// posixBuild is a POSIX ACL with the classes its entries stand for.
type posixBuild struct {
	acl     posixacl.ACL
	targets []class         // owner, users, owning group, groups, other
	perms   []posixacl.Perm // what each of them holds
}

// removesChildren reports whether w includes the right to remove any child
// for target: in a directory, but in a sticky one only for the owner.
func removesChildren(target class, isDir, sticky bool) bool {
	return isDir && !(sticky && target.kind != classOwner)
}

// buildPOSIX evaluates a list for every class it names and writes one POSIX
// ACL. ownerByEntries: at the source entries decide the owner's ACL rights.
func (t *Translator) buildPOSIX(ctx context.Context, list []posixACE, inDefault, isDir, sticky, ownerByEntries bool, ls *losses) (posixBuild, error) {
	rd := newReader(list, inDefault)
	var users, groups []uint32
	for _, c := range rd.classes {
		switch c.kind {
		case classUser:
			users = append(users, c.id)
		case classGroup:
			groups = append(groups, c.id)
		}
	}
	slices.Sort(users)
	slices.Sort(groups)

	targets := make([]class, 0, 3+len(users)+len(groups))
	targets = append(targets, class{kind: classOwner})
	for _, id := range users {
		targets = append(targets, class{kind: classUser, id: id})
	}
	targets = append(targets, class{kind: classGroupObj})
	for _, id := range groups {
		targets = append(targets, class{kind: classGroup, id: id})
	}
	targets = append(targets, class{kind: classOther})

	perms := make([]posixacl.Perm, len(targets))
	// Per list position: rights denied that the file system gives anyway.
	var implicitDenied map[int]uint32

	for ti, target := range targets {
		if err := ctx.Err(); err != nil {
			return posixBuild{}, err
		}
		ev := rd.read(target)
		perms[ti] = permOf(ev.granted(), removesChildren(target, isDir, sticky))
		if sticky && target.kind != classOwner && (ev.sureDeny|ev.blocked)&bitDeleteChild != 0 {
			// Refused the removal of any child, they could not remove their
			// own either. With w in a sticky directory they could.
			perms[ti] &^= posixacl.Write
		}

		implicit := uint32(implicitAll)
		if target.kind == classOwner {
			implicit |= implicitOwner
			if !ownerByEntries {
				// The source too gives the owner these, whatever entries say.
				implicit &^= ownerACLRights
			}
		}
		for b := 0; b < maxBit; b++ {
			bit := uint32(1) << b
			if bit&implicit == 0 {
				continue
			}
			pos := -1
			switch {
			case ev.sureDeny&bit != 0:
				pos = int(ev.denyBy[b])
			case ev.blocked&bit != 0:
				pos = int(ev.blockBy[b])
			}
			if pos >= 0 {
				if implicitDenied == nil {
					implicitDenied = make(map[int]uint32)
				}
				implicitDenied[pos] |= bit
			}
		}
	}

	if len(implicitDenied) > 0 {
		positions := make([]int, 0, len(implicitDenied))
		for pos := range implicitDenied {
			positions = append(positions, pos)
		}
		slices.Sort(positions)
		if t.policy.Widen&WidenImplicit == 0 {
			e := &list[positions[0]]
			return posixBuild{}, fmt.Errorf("%w: entry %d denies %s to %v, which a POSIX file system gives regardless",
				ErrNotRepresentable, e.index, RightsString(implicitDenied[positions[0]]), e.who)
		}
		for _, pos := range positions {
			e := &list[pos]
			ls.add(Wider, ImplicitRight, e.index, e.who, implicitDenied[pos])
		}
	}

	if err := shortfall(ctx, rd, targets, perms, isDir, sticky, BitsNarrowed, ls); err != nil {
		return posixBuild{}, err
	}

	// Group entries do not add up in a POSIX ACL: a member of two needs one
	// entry holding all it asks for and cannot combine sets that do not nest.
	firstGroup := 1 + len(users)
	groupPerms := perms[firstGroup : firstGroup+1+len(groups)]
	if apart := notNested(groupPerms); apart != 0 {
		ls.add(Stricter, GroupsNotAdditive, 0, Principal{}, dataBits(apart, isDir && !sticky))
	}

	var a posixacl.ACL
	a.Entries = make([]posixacl.Entry, 0, len(targets)+1)
	var union posixacl.Perm
	for ti, target := range targets {
		e := posixacl.Entry{Perm: perms[ti], ID: posixacl.UndefinedID}
		switch target.kind {
		case classOwner:
			e.Tag = posixacl.UserObj
		case classUser:
			e.Tag, e.ID = posixacl.User, target.id
			union |= e.Perm
		case classGroupObj:
			e.Tag = posixacl.GroupObj
			union |= e.Perm
		case classGroup:
			e.Tag, e.ID = posixacl.Group, target.id
			union |= e.Perm
		case classOther:
			if len(users)+len(groups) > 0 {
				mask := safeMask(union, e.Perm)
				if inDefault {
					mask = heirMask(union, e.Perm)
				}
				a.Entries = append(a.Entries, posixacl.Entry{Tag: posixacl.Mask, Perm: mask, ID: posixacl.UndefinedID})
			}
			e.Tag = posixacl.Other
		}
		a.Entries = append(a.Entries, e)
	}
	return posixBuild{acl: a, targets: targets, perms: perms}, nil
}

// shortfall reports what requesters lose when they are judged by the POSIX
// entries targets, which hold perms and end with other, instead of by list:
// the rights of allow entries that do not arrive. reason is reported for an
// entry whose principal has a POSIX entry; with InheritanceNarrowed, list is
// what one kind of new object inherits and targets the default ACL.
func shortfall(ctx context.Context, rd *reader, targets []class, perms []posixacl.Perm, isDir, sticky bool, reason Reason, ls *losses) error {
	list := rd.list
	universe := dataBits(posixacl.All, isDir)
	blame := func(e *posixACE, bit uint32) {
		why := reason
		switch {
		case e.cls.kind == classLostUser || e.cls.kind == classLostGroup || e.cls.kind == classSpread:
			why = leftOutReason(e.who)
		case reason == InheritanceNarrowed:
			// Said already, about the default ACL as a whole.
			if said := ls.find(Stricter, BitsNarrowed, e.index, e.who); said != nil && said.Rights&bit != 0 {
				return
			}
		}
		ls.add(Stricter, why, e.index, e.who, bit)
	}
	have := func(ti int) uint32 {
		return dataBits(perms[ti], removesChildren(targets[ti], isDir, sticky))
	}

	for ti, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		ev := rd.read(target)
		missing := universe &^ have(ti)
		for b := 0; b < maxBit; b++ {
			bit := uint32(1) << b
			if bit&missing == 0 {
				continue
			}
			switch {
			case ev.sureAllow&bit != 0:
				blame(&list[ev.allowBy[b]], bit)
			case ev.possible&bit != 0 && (target.kind == classOwner || target.kind == classUser):
				// The owner and a named user are judged by their own entry
				// alone: what a group added is gone for those in that group.
				blame(&list[ev.possibleBy[b]], bit)
			}
		}
	}

	// Principals without an entry of their own (no id, or for one kind of new
	// object not in the default ACL) are judged by other, or as members of a
	// group by its entry: what their own allows gave beyond that is gone.
	// Where a group mentions a right before the requester's own entry does,
	// the group's entry decided it. first holds, per group and right, that
	// first mention, so one reading per requester serves every group.
	const (
		hasEntry = 1 + iota // a target, or of a kind that is covered above
		done
	)
	state := make([]uint8, len(rd.classes))
	for _, target := range targets {
		if n := rd.numberOf(target); n >= 0 {
			state[n] = hasEntry
		}
	}
	var first [][maxBit]int32
	for i := range list {
		g := list[i].cls
		switch g.kind {
		case classUser, classGroup, classLostUser, classLostGroup, classSpread:
		default:
			continue
		}
		if state[rd.num[i]] != 0 {
			continue
		}
		state[rd.num[i]] = done
		if err := ctx.Err(); err != nil {
			return err
		}
		ev := rd.read(g)
		var own uint32 // the rights the requester has by an allow of its own
		for b := 0; b < maxBit; b++ {
			if bit := uint32(1) << b; ev.sureAllow&universe&bit != 0 && list[ev.allowBy[b]].cls == g {
				own |= bit
			}
		}
		if own == 0 {
			continue
		}
		if first == nil {
			first = make([][maxBit]int32, len(rd.classes))
			for n := range first {
				for b := range first[n] {
					first[n][b] = -1
				}
			}
			for pos := range list {
				if k := list[pos].cls.kind; k != classGroupObj && k != classGroup {
					continue
				}
				at := &first[rd.num[pos]]
				for b := 0; b < maxBit; b++ {
					if list[pos].mask&(1<<b) != 0 && at[b] < 0 {
						at[b] = int32(pos)
					}
				}
			}
		}
		var gone uint32
		for ti, target := range targets {
			var missing uint32
			switch target.kind {
			case classOther:
				missing = own &^ have(ti)
			case classGroupObj, classGroup:
				missing = own &^ have(ti) &^ gone
				if n := rd.numberOf(target); n >= 0 && missing != 0 {
					for b := 0; b < maxBit; b++ {
						if at := first[n][b]; missing&(1<<b) != 0 && at >= 0 && at < ev.allowBy[b] {
							missing &^= 1 << b
						}
					}
				}
			default:
				// Covered above, where its entries count as a group's would.
				continue
			}
			gone |= missing
		}
		for b := 0; b < maxBit; b++ {
			if bit := uint32(1) << b; gone&bit != 0 {
				blame(&list[ev.allowBy[b]], bit)
			}
		}
	}
	return nil
}

// safeMask returns the mask for an ACL whose named and group entries hold
// union in total: union itself, with one exception. Linux reads an ACL only
// when its mask is not empty, and otherwise judges the named users and groups
// by other. So when union is empty and other is not, the mask is what other
// has: any mask that is not empty keeps them out, and a mask only limits.
func safeMask(union, other posixacl.Perm) posixacl.Perm {
	if union == 0 && other != 0 {
		return other
	}
	return union
}

// heirMask returns the mask for a default ACL whose named and group entries
// hold union in total: union, and what other has. A new object gets it cut
// down to the group bits of its mode; with nothing left Linux judges by other
// (see safeMask). Then other comes out empty too, if the mode gives the group
// class what it gives others. A mode such as 0604 does not, and no default
// ACL can change that (see docs/translation.md, Inheritance).
func heirMask(union, other posixacl.Perm) posixacl.Perm {
	return union | other
}

// notNested returns the bits in which two of the sets differ without nesting.
func notNested(sets []posixacl.Perm) posixacl.Perm {
	var apart posixacl.Perm
	for i := range sets {
		for j := i + 1; j < len(sets); j++ {
			a, b := sets[i], sets[j]
			if a&^b != 0 && b&^a != 0 {
				apart |= a ^ b
			}
		}
	}
	return apart
}
