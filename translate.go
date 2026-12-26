package aclmap

import (
	"context"
	"errors"
	"fmt"

	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
)

// translate does the work of Translate for a source the cache has not seen.
func (t *Translator) translate(ctx context.Context, src *Source) (Result, error) {
	var ls losses
	if src.System.Model != SecurityDescriptor {
		ls.owners = [2]Principal{UID(src.UID), GID(src.GID)}
	}
	res, best, err := t.run(ctx, src, &ls)
	if err != nil {
		if note := ls.sharedNote(); note != "" && errors.Is(err, ErrUnmappable) {
			err = fmt.Errorf("%w (%s)", err, note)
		}
		return Result{}, err
	}
	for i, o := range ls.owners {
		if _, shared := ls.shared[o]; shared {
			// Whoever shares the owner's name would have what the owner has.
			what := "has the same name at the destination as another principal of its ACL"
			if _, faced := ls.faced[o]; faced {
				what = "has a SID at the destination that is not the SID of one principal"
			}
			return Result{}, fmt.Errorf("%w: the %s of the object %s (%s)",
				ErrUnmappable, [...]string{"owner", "owning group"}[i], what, ls.sharedNote())
		}
	}
	carried := t.carriedBits(src, &ls)
	rep := ls.report(best)
	if rep.Level < t.policy.Require {
		why := ""
		for _, l := range rep.Losses {
			if l.Effect == Stricter || l.Effect == Wider || (l.Effect == Lost && t.policy.Require == Lossless) {
				why = " (" + l.String() + ")"
				break
			}
		}
		return Result{}, fmt.Errorf("%w: the result would be %v and the policy requires %v%s", ErrNotRepresentable, rep.Level, t.policy.Require, why)
	}
	res.System, res.IsDir = t.to, src.IsDir
	res.Level, res.Report = rep.Level, rep
	res.Mode |= carried
	return res, nil
}

const (
	stickyBit = 0o1000
	setGIDBit = 0o2000
)

// carriedBits returns the special bits of the source that go into the mode of
// the result, and reports those that go nowhere. The sticky and set-group-id
// bits of a directory are part of what its ACL means and always go along; the
// others when the policy asks. A security descriptor has no mode: its entries
// deal with those two bits, and the others are gone.
func (t *Translator) carriedBits(src *Source, ls *losses) uint32 {
	if src.System.Model == SecurityDescriptor {
		return 0
	}
	special := src.Mode & 0o7000
	var carried, settled uint32
	if src.IsDir {
		settled = special & (stickyBit | setGIDBit)
	}
	if t.to.Model != SecurityDescriptor {
		carried = settled
		if t.policy.SpecialBits {
			carried = special
		}
	}
	if special&^carried&^settled != 0 {
		ls.add(Lost, SpecialBitsNotCarried, 0, Principal{}, 0)
	}
	return carried
}

// inGroupOfDir reports whether the source is a directory with the
// set-group-id bit: what is created in it gets the group of the directory.
func inGroupOfDir(src *Source) bool {
	return src.IsDir && src.System.Model != SecurityDescriptor && src.Mode&setGIDBit != 0
}

// isSticky reports whether the source is a sticky directory: whatever the ACL
// gives them, anyone but its owner may remove or rename only what they own.
func isSticky(src *Source) bool {
	return src.IsDir && src.System.Model != SecurityDescriptor && src.Mode&stickyBit != 0
}

// run decodes the source and picks the path. It returns the result and the
// level the path reaches when it loses nothing.
func (t *Translator) run(ctx context.Context, src *Source, ls *losses) (Result, Level, error) {
	switch src.System.Model {
	case POSIXACL:
		pair, err := decodePOSIX(src)
		if err != nil {
			return Result{}, 0, err
		}
		return t.fromPOSIX(ctx, src, &pair, ls)

	case NFS4ACL:
		if len(src.DefaultACL) != 0 {
			return Result{}, 0, fmt.Errorf("%w: only a POSIX source has a default ACL", ErrInvalid)
		}
		if len(src.ACL) == 0 {
			pair := posixPair{access: posixacl.FromMode(src.Mode & 0o777)}
			return t.fromPOSIX(ctx, src, &pair, ls)
		}
		var acl nfs4acl.ACL
		var err error
		if src.System.ACLFlags {
			err = nfs4acl.DecodeFlagged(&acl, src.ACL)
		} else {
			err = nfs4acl.Decode(&acl, src.ACL)
		}
		if err != nil {
			return Result{}, 0, fmt.Errorf("%w: read as an ACL from %v: %w", ErrInvalid, src.System, err)
		}
		if src.System.POSIXBacked {
			// The entries stand for a POSIX ACL, and that is what counts.
			l := aceListFromNFS4(&acl)
			pair, err := t.serverPOSIX(ctx, src, &l, ls)
			if err != nil {
				return Result{}, 0, err
			}
			res, best, err := t.fromPOSIX(ctx, src, &pair, ls)
			if !pair.trivial() {
				best = min(best, Equivalent)
			}
			return res, best, err
		}
		l := aceListFromNFS4(&acl)
		if err := l.heirsOfAFile(src); err != nil {
			return Result{}, 0, err
		}
		if t.to.Model == NFS4ACL && !t.to.POSIXBacked {
			return t.passNFS4(&acl, src, ls)
		}
		return t.fromACEs(ctx, src, &l, ls)

	case SecurityDescriptor:
		if len(src.DefaultACL) != 0 {
			return Result{}, 0, fmt.Errorf("%w: only a POSIX source has a default ACL", ErrInvalid)
		}
		var sd ntsd.SD
		if err := ntsd.Decode(&sd, src.ACL); err != nil {
			return Result{}, 0, fmt.Errorf("%w: read as a security descriptor from %v: %w", ErrInvalid, src.System, err)
		}
		if t.to.Model == SecurityDescriptor {
			// The descriptor goes across as it is, but for generic rights
			// in an entry for the object itself (N2).
			storedGeneric(&sd.DACL, ls)
			askToKeepInherited(&sd)
			blob, err := ntsd.Append(nil, &sd)
			if err != nil {
				return Result{}, 0, fmt.Errorf("%w: %w", ErrInvalid, err)
			}
			return Result{ACL: blob}, Lossless, nil
		}
		l, err := aceListFromSD(&sd, ls)
		if err != nil {
			return Result{}, 0, err
		}
		if err := l.heirsOfAFile(src); err != nil {
			return Result{}, 0, err
		}
		return t.fromACEs(ctx, src, &l, ls)
	}
	return Result{}, 0, fmt.Errorf("%w: unknown source model %d", ErrUnsupported, src.System.Model)
}

// heirsOfAFile refuses an entry for new objects to inherit when the object is
// not a directory. It is likely a directory whose source does not say so,
// which as a file would lose what its children inherit without a word.
func (l *aceList) heirsOfAFile(src *Source) error {
	if src.IsDir {
		return nil
	}
	for i := range l.aces {
		if e := &l.aces[i]; e.flags&flagsInherit != 0 {
			return fmt.Errorf("%w: entry %d has an inheritance flag, and the object is not a directory. If it is one, Source.IsDir has to say so", ErrInvalid, e.index)
		}
	}
	return nil
}

// decodePOSIX reads the access ACL and the default ACL of a POSIX source.
func decodePOSIX(src *Source) (posixPair, error) {
	var p posixPair
	if len(src.ACL) > 0 {
		if err := posixacl.Decode(&p.access, src.ACL); err != nil {
			return posixPair{}, fmt.Errorf("%w: read as an ACL from %v: access ACL: %w", ErrInvalid, src.System, err)
		}
	}
	if len(p.access.Entries) == 0 {
		p.access = posixacl.FromMode(src.Mode & 0o777)
	} else {
		p.access.Sort()
		if err := p.access.Valid(); err != nil {
			return posixPair{}, fmt.Errorf("%w: access ACL: %w", ErrInvalid, err)
		}
	}
	if len(src.DefaultACL) > 0 {
		if err := posixacl.Decode(&p.def, src.DefaultACL); err != nil {
			return posixPair{}, fmt.Errorf("%w: read as an ACL from %v: default ACL: %w", ErrInvalid, src.System, err)
		}
		if len(p.def.Entries) > 0 {
			if !src.IsDir {
				return posixPair{}, fmt.Errorf("%w: only a directory has a default ACL", ErrInvalid)
			}
			p.def.Sort()
			if err := p.def.Valid(); err != nil {
				return posixPair{}, fmt.Errorf("%w: default ACL: %w", ErrInvalid, err)
			}
		}
	}
	return p, nil
}

// fromPOSIX translates a POSIX ACL, or a mode that stands for one.
func (t *Translator) fromPOSIX(ctx context.Context, src *Source, pair *posixPair, ls *losses) (Result, Level, error) {
	switch t.to.Model {
	case POSIXACL:
		res, err := encodePOSIX(pair)
		return res, Lossless, err

	case NFS4ACL:
		// OWNER@ and GROUP@ need no name. The owner and the owning group are
		// asked about so that an entry arriving under their name is noticed.
		names, err := t.resolve(ctx, NSNFS4, t.to, append(posixPrincipals(pair), UID(src.UID), GID(src.GID)), ls)
		if err != nil {
			return Result{}, 0, err
		}
		sticky := isSticky(src) && !t.to.POSIXBacked
		aces, mode, err := t.posixToACEs(pair, ownerIDs{src.UID, src.GID}, src.IsDir, sticky, inGroupOfDir(src), names, ls)
		if err != nil {
			return Result{}, 0, err
		}
		res, err := t.encodeNFS4(&aceList{aces: aces}, mode, src.IsDir, sticky)
		best := Equivalent
		if pair.trivial() {
			// Nothing but a mode went in, and the same mode comes out.
			best = Lossless
		}
		return res, best, err

	default:
		owner, group := UID(src.UID), GID(src.GID)
		names, err := t.resolve(ctx, NSSID, t.to, append(posixPrincipals(pair), owner, group), ls)
		if err != nil {
			return Result{}, 0, err
		}
		ownerSID, groupSID, err := ownerSIDs(names, owner, group)
		if err != nil {
			return Result{}, 0, err
		}
		aces, _, err := t.posixToACEs(pair, ownerIDs{src.UID, src.GID}, src.IsDir, isSticky(src), inGroupOfDir(src), names, ls)
		if err != nil {
			return Result{}, 0, err
		}
		// A POSIX ACL is complete: the DACL is protected so that it stays so.
		l := aceList{aces: aces, hasFlags: true, flags: nfs4acl.Protected}
		res, err := encodeSD(&l, ownerSID, groupSID, inGroupOfDir(src), ls)
		return res, Equivalent, err
	}
}

// ownerSIDs picks out the owner and group SIDs, which a descriptor must have.
func ownerSIDs(names resolution, owner, group Principal) (ownerSID, groupSID Principal, err error) {
	ownerSID, ok := names[owner]
	if !ok {
		return Principal{}, Principal{}, fmt.Errorf("%w: the owner %v has no SID", ErrUnmappable, owner)
	}
	groupSID, ok = names[group]
	if !ok {
		return Principal{}, Principal{}, fmt.Errorf("%w: the owning group %v has no SID", ErrUnmappable, group)
	}
	return ownerSID, groupSID, nil
}

// fromACEs translates an NFSv4 ACL or a Windows DACL to another model.
func (t *Translator) fromACEs(ctx context.Context, src *Source, l *aceList, ls *losses) (Result, Level, error) {
	fromWindows := src.System.Model == SecurityDescriptor
	// A SID does not say whether it is a user or a group: the question does.
	var ownerQ, groupQ Principal
	if fromWindows {
		if !l.owner.IsZero() {
			ownerQ = Principal{NS: NSSID, Kind: KindUser, Name: l.owner.Name}
		}
		if !l.group.IsZero() {
			groupQ = Principal{NS: NSSID, Kind: KindGroup, Name: l.group.Name}
		}
	}

	switch {
	case t.to.Model == POSIXACL || t.to.POSIXBacked:
		uid, gid := src.UID, src.GID
		var ids resolution
		var err error
		if fromWindows {
			if ownerQ.IsZero() || groupQ.IsZero() {
				return Result{}, 0, fmt.Errorf("%w: the security descriptor names no owner or no group; a POSIX ACL cannot be built without them", ErrInvalid)
			}
			ls.owners = [2]Principal{identity(ownerQ), identity(groupQ)}
			ids, err = t.sidKinds(ctx, l, NSUnix, ls, ownerQ, groupQ)
		} else {
			ids, err = t.resolve(ctx, NSUnix, t.to, listPrincipals(l), ls)
		}
		if err != nil {
			return Result{}, 0, err
		}
		if fromWindows {
			o, ok := ids[ownerQ]
			if !ok {
				return Result{}, 0, fmt.Errorf("%w: the owner %v has no uid", ErrUnmappable, l.owner)
			}
			g, ok := ids[groupQ]
			if !ok {
				return Result{}, 0, fmt.Errorf("%w: the group %v has no gid", ErrUnmappable, l.group)
			}
			uid, gid = o.ID, g.ID
		}
		// The ACL flags and the inherited mark do not change who may do what.
		if l.hasFlags && l.flags != 0 {
			ls.add(Lost, FlagNotRepresentable, 0, Principal{}, 0)
		}
		for i := range l.aces {
			if e := &l.aces[i]; e.flags&flagInherited != 0 && (e.kind == aceAllow || e.kind == aceDeny) {
				ls.add(Lost, FlagNotRepresentable, e.index, e.who, 0)
			}
		}
		pair, err := t.acesToPOSIX(ctx, l, ids, uid, gid, src.IsDir, isSticky(src), inGroupOfDir(src), ls)
		if err != nil {
			return Result{}, 0, err
		}
		var res Result
		if t.to.Model == POSIXACL {
			res, err = encodePOSIX(&pair)
		} else {
			// A server that keeps POSIX ACLs reads this form back unchanged.
			var names resolution
			if names, err = t.resolve(ctx, NSNFS4, t.to, posixPrincipals(&pair), ls); err != nil {
				return Result{}, 0, err
			}
			var aces []ace
			var mode uint32
			// It finds the sticky bit in the mode and applies it itself.
			if aces, mode, err = t.posixToACEs(&pair, ownerIDs{uid, gid}, src.IsDir, false, inGroupOfDir(src), names, ls); err != nil {
				return Result{}, 0, err
			}
			res, err = t.encodeNFS4(&aceList{aces: aces}, mode, src.IsDir, false)
		}
		if fromWindows {
			res.UID, res.GID, res.HasOwner, res.HasGroup = uid, gid, true, true
		}
		return res, Equivalent, err

	case t.to.Model == NFS4ACL:
		var names resolution
		var err error
		if fromWindows {
			// The owner and the group are asked about as in fromPOSIX.
			ls.owners = [2]Principal{identity(ownerQ), identity(groupQ)}
			names, err = t.sidKinds(ctx, l, NSNFS4, ls, ownerQ, groupQ)
		} else {
			names, err = t.resolve(ctx, NSNFS4, t.to, listPrincipals(l), ls)
		}
		if err != nil {
			return Result{}, 0, err
		}
		out, err := t.acesToACEs(l, src.IsDir, false, names, Principal{}, ls)
		if err != nil {
			return Result{}, 0, err
		}
		res, err := t.encodeNFS4(&out, out.modeOf(src.IsDir, false), src.IsDir, false)
		if err != nil {
			return Result{}, 0, err
		}
		// The ACL does not depend on the owner here, so an owner without a
		// uid is only reported: the owner then loses what ownership gives.
		ids, err := t.resolve(ctx, NSUnix, t.to, []Principal{ownerQ, groupQ}, ls)
		if err != nil {
			return Result{}, 0, err
		}
		if !ownerQ.IsZero() {
			if o, ok := ids[ownerQ]; ok {
				res.UID, res.HasOwner = o.ID, true
			} else {
				ls.add(Stricter, PrincipalUnmapped, 0, l.owner, 0)
			}
		}
		if !groupQ.IsZero() {
			if g, ok := ids[groupQ]; ok {
				res.GID, res.HasGroup = g.ID, true
			} else {
				ls.add(Stricter, PrincipalUnmapped, 0, l.group, 0)
			}
		}
		return res, Equivalent, nil

	default:
		owner, group := UID(src.UID), GID(src.GID)
		names, err := t.resolve(ctx, NSSID, t.to, append(listPrincipals(l), owner, group), ls)
		if err != nil {
			return Result{}, 0, err
		}
		ownerSID, groupSID, err := ownerSIDs(names, owner, group)
		if err != nil {
			return Result{}, 0, err
		}
		out, err := t.acesToACEs(l, src.IsDir, isSticky(src), names, ownerSID, ls)
		if err != nil {
			return Result{}, 0, err
		}
		res, err := encodeSD(&out, ownerSID, groupSID, inGroupOfDir(src), ls)
		return res, Equivalent, err
	}
}

// passNFS4 carries an NFSv4 ACL to an NFSv4 destination as it is, except that
// the 4.0 form has no place for the ACL flags and the inherited mark.
func (t *Translator) passNFS4(acl *nfs4acl.ACL, src *Source, ls *losses) (Result, Level, error) {
	out := *acl
	if t.to.ACLFlags {
		out.HasFlags = true
	} else {
		if acl.HasFlags && acl.Flags != 0 {
			ls.add(Lost, FlagNotRepresentable, 0, Principal{}, 0)
		}
		out.HasFlags, out.Flags = false, 0
		for i := range acl.ACEs {
			if acl.ACEs[i].Flags&nfs4acl.Inherited == 0 {
				continue
			}
			if &out.ACEs[0] == &acl.ACEs[0] {
				out.ACEs = append([]nfs4acl.ACE(nil), acl.ACEs...)
			}
			out.ACEs[i].Flags &^= nfs4acl.Inherited
			e := &acl.ACEs[i]
			ls.add(Lost, FlagNotRepresentable, i+1, fromNFS4Who(e.Who, e.Flags&nfs4acl.IdentifierGroup != 0), 0)
		}
	}
	blob, err := nfs4acl.Append(nil, &out)
	if err != nil {
		return Result{}, 0, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	l := aceListFromNFS4(&out)
	mode := l.modeOf(src.IsDir, isSticky(src))
	trivial := out.Flags == 0 && (isImageOfMode(l.aces, mode, src.IsDir, false) || (isSticky(src) && isImageOfMode(l.aces, mode, true, true)))
	return Result{ACL: blob, Mode: mode, Trivial: trivial}, Lossless, nil
}

func encodePOSIX(p *posixPair) (Result, error) {
	if len(p.access.Entries) > posixacl.MaxEntries || len(p.def.Entries) > posixacl.MaxEntries {
		return Result{}, fmt.Errorf("%w: a POSIX ACL holds at most %d entries", ErrTooLarge, posixacl.MaxEntries)
	}
	var res Result
	var err error
	if res.ACL, err = posixacl.Append(nil, &p.access); err != nil {
		return Result{}, fmt.Errorf("%w: access ACL: %w", ErrNotRepresentable, err)
	}
	if len(p.def.Entries) > 0 {
		if res.DefaultACL, err = posixacl.Append(nil, &p.def); err != nil {
			return Result{}, fmt.Errorf("%w: default ACL: %w", ErrNotRepresentable, err)
		}
	}
	res.Mode = p.access.Mode()
	res.Trivial = p.trivial()
	return res, nil
}

// encodeNFS4 writes the list as an NFSv4 ACL. sticky: the entries are for a
// sticky directory, which decides what a mode alone would look like.
func (t *Translator) encodeNFS4(l *aceList, mode uint32, isDir, sticky bool) (Result, error) {
	acl := l.toNFS4(t.to.ACLFlags)
	size := 8
	for i := range acl.ACEs {
		size += 16 + (len(acl.ACEs[i].Who)+3)&^3
	}
	if size > nfs4acl.MaxSize {
		return Result{}, fmt.Errorf("%w: the NFSv4 ACL would take %d bytes, the limit is %d", ErrTooLarge, size, nfs4acl.MaxSize)
	}
	blob, err := nfs4acl.Append(nil, &acl)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrNotRepresentable, err)
	}
	return Result{ACL: blob, Mode: mode, Trivial: acl.Flags == 0 && isImageOfMode(l.aces, mode, isDir, sticky)}, nil
}

// encodeSD writes the list as a descriptor with the given owner and group.
func encodeSD(l *aceList, owner, group Principal, groupOfDir bool, ls *losses) (Result, error) {
	l.aces = substituteOwner(l.aces, owner, group, groupOfDir, ls)
	if !l.canonicalOrder() {
		ls.add(Exact, OrderNotCanonical, 0, Principal{}, 0)
	}
	ownerSID, err := ntsd.ParseSID(owner.Name)
	if err != nil {
		return Result{}, fmt.Errorf("%w: the owner %v is not a SID", ErrUnmappable, owner)
	}
	groupSID, err := ntsd.ParseSID(group.Name)
	if err != nil {
		return Result{}, fmt.Errorf("%w: the group %v is not a SID", ErrUnmappable, group)
	}
	sd, err := l.toSD(ownerSID, groupSID)
	if err != nil {
		return Result{}, err
	}
	askToKeepInherited(&sd)
	blob, err := ntsd.Append(nil, &sd)
	if err != nil {
		// The entries are well formed, so the ACL is too big: 64 KiB or more.
		return Result{}, fmt.Errorf("%w: %w", ErrTooLarge, err)
	}
	return Result{ACL: blob}, nil
}
