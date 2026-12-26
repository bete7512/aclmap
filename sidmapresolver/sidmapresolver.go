// Package sidmapresolver makes an identity resolver for aclmap out of a sidmap
// resolver, which asks the identity service of the host, SSSD or winbind.
//
//	ids, err := sidmap.Detect() // SSSD first, then winbind
//	...
//	defer ids.Close()
//	ids = sidmap.WithCache(ids, 5*time.Minute, 30*time.Second)
//	tr, err := aclmap.New(aclmap.Config{
//		From: aclmap.POSIX, To: aclmap.SMB, Resolver: sidmapresolver.New(ids),
//	})
//
// It maps between SIDs and numeric ids and answers nothing about NFSv4 names.
// A principal the service does not know has no mapping; a service that cannot
// be reached is an error (aclmap.ErrUnavailable), never a missing user.
//
// Some hosts map one SID to a uid and a gid at once (sidmap.Both). Without
// [WithPrivateGroups] (SSSD) or [WithKindOf] (winbind) to say what that means,
// such a SID is used for neither on the way to SIDs: entries are left out and
// reported, and an owner or owning group fails with aclmap.ErrUnmappable.
package sidmapresolver

import (
	"context"
	"errors"
	"fmt"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/sidmap"
)

// Resolver answers the questions of a Translator from a sidmap resolver. It
// keeps no state, and is safe for concurrent use where the sidmap resolver is.
type Resolver struct {
	ids     sidmap.Resolver
	kindOf  KindFunc
	private bool
}

// KindFunc says what a SID names in the directory: aclmap.KindUser (a person
// or a machine), aclmap.KindGroup, or aclmap.KindUnknown where it cannot tell.
// An error means that the directory could not be asked: the translation fails.
type KindFunc func(ctx context.Context, sid string) (aclmap.Kind, error)

// Option changes how a Resolver answers.
type Option func(*Resolver)

// WithKindOf gives the resolver a way to tell what a SID is when the host maps
// it to a uid and a gid at once (sidmap.Both), as some id mappings of Samba's
// winbind do. f is asked about such SIDs only, and its answer is believed: a
// wrong one can give the members of a group what the source gave one user.
func WithKindOf(f KindFunc) Option { return func(r *Resolver) { r.kindOf = f } }

// WithPrivateGroups is the caller's promise that a SID that is a uid and a gid
// at once (sidmap.Both) is always the SID of a user with a private group, as
// SSSD answers for a domain with auto_private_groups; WithKindOf is not asked.
// The gid of that number is that private group (aclmap.Mapping.PrivateGroup)
// only where the host gives it the same SID: the number alone proves nothing.
//
// Where the SID of a group can be both, as with some id mappings of Samba's
// winbind, the group is taken for one user: its other members lose what its
// entries give and escape what they deny, and no report says so.
func WithPrivateGroups() Option { return func(r *Resolver) { r.private = true } }

// New returns a resolver that asks ids. It does not close ids: that stays with
// the caller. Wrap ids in sidmap.WithCache: every question that reaches the
// service is a round trip to SSSD or a wbinfo process. A nil ids is not taken
// for "no identities": every question then fails, and the translation with it.
func New(ids sidmap.Resolver, opts ...Option) *Resolver {
	r := &Resolver{ids: ids}
	for _, o := range opts {
		if o != nil {
			o(r)
		}
	}
	return r
}

var errNoService = errors.New("sidmapresolver: New was given no sidmap resolver, so there is no identity service to ask")

// noID is the uid or gid that stands for none.
const noID = 0xffffffff

// Resolve implements aclmap.Resolver. On the way to SIDs (to is aclmap.NSSID)
// a uid or a gid gets the SID the host has for it. On the way to ids (to is
// aclmap.NSUnix) a SID that comes in as a user gets its uid and one that comes
// in as a group its gid; a SID that is both gets either, unless an option
// calls it a user's. Every other question is left without an answer.
func (r *Resolver) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	clear(out)
	if r == nil || r.ids == nil {
		return errNoService
	}
	q := asking{r: r}
	for i, p := range in {
		var err error
		switch {
		case to == aclmap.NSSID && p.NS == aclmap.NSUnix:
			out[i], err = q.sidOf(ctx, p)
		case to == aclmap.NSUnix && p.NS == aclmap.NSSID:
			out[i], err = q.idOf(ctx, p)
		}
		if err != nil {
			clear(out)
			return err
		}
	}
	return nil
}

// asking is the state of one call of Resolve: what the host said so far. One
// call asks about a SID as a user and as a group, and the host is asked once.
type asking struct {
	r    *Resolver
	seen []seen
	gids []gidSID
}

type gidSID struct {
	gid   uint32
	sid   string
	known bool
}

// sidOfGID asks the host for the SID of a gid, once per call of Resolve.
func (q *asking) sidOfGID(ctx context.Context, gid uint32) (string, bool, error) {
	for i := range q.gids {
		if q.gids[i].gid == gid {
			return q.gids[i].sid, q.gids[i].known, nil
		}
	}
	id := sidmap.GID(gid)
	sid, err := q.r.ids.IDToSID(ctx, id)
	known, err := answered(ctx, err, "the SID of "+id.String())
	if err != nil {
		return "", false, err
	}
	q.gids = append(q.gids, gidSID{gid: gid, sid: sid, known: known})
	return sid, known, nil
}

// privateOf reports whether gid is the private group of the user s names: with
// WithPrivateGroups, s is both with that number and the gid has the same SID.
func (q *asking) privateOf(ctx context.Context, s *seen, gid uint32) (bool, error) {
	if !q.r.private || !s.known || s.id.Kind != sidmap.Both || s.id.ID != gid {
		return false, nil
	}
	sid, known, err := q.sidOfGID(ctx, gid)
	return known && sid == s.sid, err
}

type seen struct {
	sid   string
	id    sidmap.ID
	known bool        // the host has an id for the SID
	kind  aclmap.Kind // what the SID names, once names has been asked
	named bool
}

// lookup asks the host what id a SID has, once per call of Resolve.
func (q *asking) lookup(ctx context.Context, sid string) (*seen, error) {
	for i := range q.seen {
		if q.seen[i].sid == sid {
			return &q.seen[i], nil
		}
	}
	id, err := q.r.ids.SIDToID(ctx, sid)
	known, err := answered(ctx, err, "the id of "+sid)
	if err != nil {
		return nil, err
	}
	if known && id.Kind != sidmap.User && id.Kind != sidmap.Group && id.Kind != sidmap.Both {
		return nil, fmt.Errorf("sidmapresolver: sidmap answered for %s with a kind this package does not know (%d)", sid, id.Kind)
	}
	q.seen = append(q.seen, seen{sid: sid, id: id, known: known})
	return &q.seen[len(q.seen)-1], nil
}

// names says what a SID names: a user, a group, or aclmap.KindUnknown for a
// SID that is both and that no option settles.
func (q *asking) names(ctx context.Context, s *seen) (aclmap.Kind, error) {
	if s.named {
		return s.kind, nil
	}
	kind := aclmap.KindUnknown
	switch s.id.Kind {
	case sidmap.User:
		kind = aclmap.KindUser
	case sidmap.Group:
		kind = aclmap.KindGroup
	case sidmap.Both:
		if q.r.private {
			// On such a host only a user is both.
			kind = aclmap.KindUser
			break
		}
		if q.r.kindOf == nil {
			break
		}
		said, err := q.r.kindOf(ctx, s.sid)
		if err != nil {
			if cerr := ctx.Err(); cerr != nil && !errors.Is(err, cerr) {
				return aclmap.KindUnknown, fmt.Errorf("sidmapresolver: %w (asking what %s names: %w)", cerr, s.sid, err)
			}
			return aclmap.KindUnknown, fmt.Errorf("sidmapresolver: asking what %s names: %w", s.sid, err)
		}
		if said == aclmap.KindUser || said == aclmap.KindGroup {
			kind = said
		}
	}
	s.kind, s.named = kind, true
	return kind, nil
}

// sidOf answers for a uid or a gid on the way to SIDs.
func (q *asking) sidOf(ctx context.Context, p aclmap.Principal) (aclmap.Mapping, error) {
	var id sidmap.ID
	switch p.Kind {
	case aclmap.KindUser:
		id = sidmap.UID(p.ID)
	case aclmap.KindGroup:
		id = sidmap.GID(p.ID)
	default:
		return aclmap.Mapping{}, nil
	}
	if p.ID == noID {
		return aclmap.Mapping{}, nil
	}
	var sid string
	if p.Kind == aclmap.KindGroup {
		var known bool
		var err error
		if sid, known, err = q.sidOfGID(ctx, p.ID); !known {
			return aclmap.Mapping{}, err
		}
	} else {
		var err error
		sid, err = q.r.ids.IDToSID(ctx, id)
		if known, err := answered(ctx, err, "the SID of "+id.String()); !known {
			return aclmap.Mapping{}, err
		}
	}
	kind, private := aclmap.KindUnknown, false
	if p.Kind == aclmap.KindGroup {
		// The translator takes "a group" at its word (about the SID of a
		// uid it asks the other way round), so the host is asked what the
		// SID names. For a user's SID the translator then writes no entry
		// of a group, unless the group is that user's private group.
		s, err := q.lookup(ctx, sid)
		if err != nil {
			return aclmap.Mapping{}, err
		}
		if s.known {
			if kind, err = q.names(ctx, s); err != nil {
				return aclmap.Mapping{}, err
			}
			if private, err = q.privateOf(ctx, s, p.ID); err != nil {
				return aclmap.Mapping{}, err
			}
		}
	}
	return aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSSID, Kind: kind, Name: sid}, OK: true, PrivateGroup: private}, nil
}

// idOf answers for a SID on the way to ids. p.Kind is the role asked for.
func (q *asking) idOf(ctx context.Context, p aclmap.Principal) (aclmap.Mapping, error) {
	s, err := q.lookup(ctx, p.Name)
	if err != nil || !s.known || s.id.ID == noID {
		return aclmap.Mapping{}, err
	}
	var user, group, private bool
	switch s.id.Kind {
	case sidmap.User:
		user = true
	case sidmap.Group:
		group = true
	case sidmap.Both:
		kind, err := q.names(ctx, s)
		if err != nil {
			return aclmap.Mapping{}, err
		}
		// A group keeps the uid the host gives it, so that it can own a
		// file. A user is no group: the translator asks whether a user's
		// SID is a group's as well, and would take it from that user.
		user, group = true, kind != aclmap.KindUser
		if q.r.private && p.Kind == aclmap.KindGroup {
			// A user's SID goes with one group only, the private group
			// of that user, and the host has to say that the gid is it.
			if private, err = q.privateOf(ctx, s, s.id.ID); err != nil {
				return aclmap.Mapping{}, err
			}
			group = private
		}
	}
	switch {
	case p.Kind == aclmap.KindUser && user:
		return aclmap.Mapping{To: aclmap.UID(s.id.ID), OK: true}, nil
	case p.Kind == aclmap.KindGroup && group:
		return aclmap.Mapping{To: aclmap.GID(s.id.ID), OK: true, PrivateGroup: private}, nil
	case p.Kind != aclmap.KindUnknown:
		return aclmap.Mapping{}, nil
	}
	// Nothing says which is wanted. An entry of an ACL for a SID that is
	// both applies to the members, so the group goes first.
	if group {
		return aclmap.Mapping{To: aclmap.GID(s.id.ID), OK: true}, nil
	}
	return aclmap.Mapping{To: aclmap.UID(s.id.ID), OK: true}, nil
}

// answered sorts the error of a lookup. known says that the service gave an
// answer; false without an error says that it has no mapping. Anything else is
// an error, and never a reason to take a principal for unknown.
func answered(ctx context.Context, err error, what string) (known bool, _ error) {
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sidmap.ErrNotFound), errors.Is(err, sidmap.ErrInvalid):
		// ErrInvalid: sidmap cannot ask about the value, so it has no mapping.
		return false, nil
	}
	if cerr := ctx.Err(); cerr != nil && !errors.Is(err, cerr) {
		// The caller gave up. Say so in a way errors.Is finds.
		return false, fmt.Errorf("sidmapresolver: %w (asking for %s: %w)", cerr, what, err)
	}
	return false, fmt.Errorf("sidmapresolver: asking for %s: %w", what, err)
}
