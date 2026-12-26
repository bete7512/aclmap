package aclmap

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"unicode"
	"unicode/utf8"

	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
)

// Widen names differences a policy may accept although they widen access.
type Widen uint8

const (
	// WidenImplicit accepts a source entry that denies a right the
	// destination gives by construction, such as reading attributes at a
	// POSIX destination. Without it such a source is refused.
	WidenImplicit Widen = 1 << iota
	// WidenChildren accepts that a directory loses every entry its source
	// had for new objects to inherit, because none can be carried over:
	// objects made in it later may get more than at the source. Without it
	// such a directory is refused. A POSIX destination never needs it.
	WidenChildren
	// WidenWindowsOpen gives an allow entry of an NFSv4 ACL, on its way
	// to Windows, the rights a Windows program asks for along with read,
	// write or execute, such as reading the attributes and the ACL. It
	// never adds a right that an entry of the ACL denies to anybody, and
	// each entry that got something is reported. Without it the report
	// names the entries that are short (OpenRightsMissing).
	WidenWindowsOpen
)

// Policy holds the choices a translation leaves open. Zero never widens.
type Policy struct {
	// Compatible writes the group entries of a POSIX ACL in the order the
	// Linux NFS server and the usual tools write them, also when their
	// rights do not nest. A member of several such groups can then combine
	// their rights, which a POSIX ACL does not allow. The report says so.
	Compatible bool
	// Widen lists further differences to accept instead of failing.
	Widen Widen
	// Require is the lowest level to accept: a translation below it fails
	// with ErrNotRepresentable. Zero accepts what the other fields allow.
	Require Level
	// SpecialBits copies the set-user-id bit, and the set-group-id and
	// sticky bits of what is not a directory, from the source mode into
	// Result.Mode. By default they are left out and the report says so.
	// Those two bits of a directory are always copied (see Result.Mode).
	SpecialBits bool
}

// Mapping is the answer of a Resolver for one principal.
type Mapping struct {
	// To is the principal in the namespace that was asked for.
	To Principal
	// OK is false when there is no mapping: an answer, not an error.
	OK bool
	// PrivateGroup says that the group in question is the private group
	// of the user that goes by the same SID: a group with that user as its
	// one member and no SID of its own. It goes with the SID given for such
	// a group, and with the gid or name given for a SID that was asked
	// about as a group and names a user. The translator then takes the two
	// for one requester. It cannot check the one member: any other loses
	// what the group is given and escapes what it is denied, and no report
	// says so. Say it only where the one member is certain.
	PrivateGroup bool
}

// Resolver maps principals from one namespace to another: uids and gids,
// SIDs, NFSv4 names. Resolve gets the principals of one ACL in one call and
// stores the answer for in[i] in out[i]. A principal without a mapping keeps
// a zero Mapping, also in a namespace the resolver has nothing in. An error
// means that the identity service could not be asked (ErrUnavailable).
//
// An answer must be in the namespace to and name one user or one group, with
// its Kind unless it is a SID, and never a role: anything else counts as no
// answer. The Kind of a principal that comes in says what is asked for. A SID
// is asked about as a user and as a group: answer only what it is in that
// role, and give an answer that is a SID its Kind where it is known.
// Implementations must be safe for concurrent use; package idmap has some.
type Resolver interface {
	Resolve(ctx context.Context, to Namespace, in []Principal, out []Mapping) error
}

// Config says what a Translator is for. From and To are required.
type Config struct {
	// From is the system the ACLs are read from, or [AnySystem].
	From System
	// To is the system the ACLs are written to.
	To System

	// Resolver maps identities between the two ends. Without one, only
	// principals that need no mapping can be translated: the special ones,
	// and ids written as numbers or as S-1-22 SIDs where To allows that.
	Resolver Resolver
	// Policy holds the choices a translation leaves open.
	Policy Policy
	// CacheSize is how many distinct source ACLs the translator remembers.
	// Zero means [DefaultCacheSize]; a negative number turns the cache off.
	CacheSize int
}

// DefaultCacheSize is the cache size when Config.CacheSize is zero.
const DefaultCacheSize = 1 << 16

// Translator translates ACLs from one system to another. It is safe for
// concurrent use, starts no goroutines and holds nothing that needs closing.
type Translator struct {
	from, to System
	policy   Policy
	resolver Resolver
	cache    *cache
}

// New returns a Translator that carries ACLs from c.From to c.To. It fails
// with ErrUnsupported when one of the two is not set or not a known system.
func New(c Config) (*Translator, error) {
	if !c.From.any {
		if err := c.From.check(); err != nil {
			return nil, fmt.Errorf("%w: Config.From: %w", ErrUnsupported, err)
		}
	}
	if err := c.To.check(); err != nil {
		return nil, fmt.Errorf("%w: Config.To: %w", ErrUnsupported, err)
	}
	if c.Policy.Require > Lossless {
		return nil, fmt.Errorf("%w: policy requires level %d", ErrUnsupported, c.Policy.Require)
	}
	t := &Translator{from: c.From, to: c.To, policy: c.Policy, resolver: c.Resolver}
	switch {
	case c.CacheSize == 0:
		t.cache = newCache(DefaultCacheSize)
	case c.CacheSize > 0:
		t.cache = newCache(c.CacheSize)
	}
	return t, nil
}

// From returns the system the translator reads from, which may be [AnySystem].
func (t *Translator) From() System { return t.from }

// To returns the system the translator writes for.
func (t *Translator) To() System { return t.to }

// String names the two ends, as in "nfs4 to posix".
func (t *Translator) String() string { return t.from.String() + " to " + t.to.String() }

// Translate turns the permissions of one object at the source into the
// permissions to write at the destination. The answer for a source seen
// before comes from the cache. A translation that fails returns an error
// that matches one of the Err values of this package, or the error of ctx
// when ctx has ended. Failures are remembered like successes, except
// ErrUnavailable and an error of ctx.
func (t *Translator) Translate(ctx context.Context, src Source) (Result, error) {
	if err := t.settle(&src); err != nil {
		return Result{UID: noID, GID: noID}, err
	}
	var res Result
	var err error
	if t.cache == nil {
		res, err = t.translate(ctx, &src)
	} else {
		res, err = t.cache.get(ctx, t, &src)
	}
	if err == nil && src.System.Model != SecurityDescriptor && t.to.Model != SecurityDescriptor {
		// Where both ends have numeric owners the owner and group stay.
		// Filled in here: files of many owners share one cache entry.
		res.UID, res.GID, res.HasOwner, res.HasGroup = src.UID, src.GID, true, true
	}
	// An owner or group the result does not name is noID, never 0 (root).
	if !res.HasOwner {
		res.UID = noID
	}
	if !res.HasGroup {
		res.GID = noID
	}
	return res, err
}

// settle decides which system a source is from, and checks the source.
func (t *Translator) settle(src *Source) error {
	switch {
	case src.System == System{}:
		if t.from.any {
			return fmt.Errorf("%w: the source does not say which system it is from, and the translator was made for any", ErrInvalid)
		}
		src.System = t.from
	case t.from.any:
		if err := src.System.check(); err != nil {
			return fmt.Errorf("%w: the system of the source: %w", ErrUnsupported, err)
		}
	case !src.System.sameACLs(t.from):
		return fmt.Errorf("%w: a source from %v was given to a translator from %v", ErrUnsupported, src.System, t.from)
	default:
		src.System = t.from
	}
	return checkSource(src)
}

const (
	modeType = 0o170000
	modeDir  = 0o040000
	modeLink = 0o120000
)

// checkSource refuses what no object has: a mode with bits no st_mode has,
// at odds with IsDir or of a symbolic link, and nobody's id as owner or group.
func checkSource(src *Source) error {
	if src.Mode&^(modeType|0o7777) != 0 {
		return fmt.Errorf("%w: the mode %#o has bits that no file mode has. Source.Mode is the st_mode of the object, as fstat returns it, and not an os.FileMode", ErrInvalid, src.Mode)
	}
	if kind := src.Mode & modeType; kind != 0 && (kind == modeDir) != src.IsDir {
		return fmt.Errorf("%w: the mode %#o and Source.IsDir (%v) do not agree on whether the object is a directory", ErrInvalid, src.Mode, src.IsDir)
	}
	if src.Mode&modeType == modeLink {
		// lstat shows 0777 for a link, which nobody set: a link has no
		// permissions. Translated, it would give everyone everything.
		return fmt.Errorf("%w: the mode %#o is that of a symbolic link, which has no permissions of its own. Read the object it points to, or leave the link out", ErrInvalid, src.Mode)
	}
	if src.System.Model != SecurityDescriptor && (src.UID == noID || src.GID == noID) {
		return fmt.Errorf("%w: %d is the id that stands for no user and no group, and cannot own an object", ErrInvalid, uint32(noID))
	}
	return nil
}

// Stats says how the cache of a Translator is doing.
type Stats struct {
	Hits      uint64 // answers taken from the cache
	Misses    uint64 // translations done
	Evictions uint64 // entries dropped to stay within the size
	Entries   int    // distinct sources held now
}

// Stats returns the cache counters. They are all zero when the cache is off.
func (t *Translator) Stats() Stats {
	if t.cache == nil {
		return Stats{}
	}
	return t.cache.stats()
}

func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// resolverError returns a context error as it is when the caller's context
// has ended, and ErrUnavailable otherwise: a resolver has deadlines of its own.
func resolverError(ctx context.Context, err error) error {
	if isContextError(err) && ctx.Err() != nil {
		return err
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// resolution maps the principals of one ACL to one namespace.
type resolution map[Principal]Principal

// resolve maps every principal of in to the namespace to. One without a
// mapping is missing from the result. First comes what needs no resolver,
// then the resolver in one call, then S-1-22 SIDs where prof wants them.
func (t *Translator) resolve(ctx context.Context, to Namespace, prof System, in []Principal, ls *losses) (resolution, error) {
	res := make(resolution, len(in))
	// A destination that writes ids as digits needs ids from the resolver.
	numeric := to == NSNFS4 && prof.NumericIDs
	askNS := to
	if numeric {
		askNS = NSUnix
	}
	var ask []Principal           // what the resolver is asked, each question once
	var askFor [][]Principal      // the principals each question is asked for
	var asked map[Principal]int   // where in ask a question is
	var gone []taken              // the answers that count as none, see apart
	var atWord map[Principal]bool // the groups whose answer called their SID a group's
	shape := func(p Principal) Principal {
		if numeric {
			return digitsOf(p)
		}
		return p
	}
	for _, p := range in {
		if p.NS == NSSpecial || p.IsZero() {
			continue
		}
		if _, done := res[p]; done {
			continue
		}
		q := p
		if u, ok := asUnix(p); ok {
			// A SID that stands for an id is of its kind alone: as the
			// other kind it has no answer, or a user would arrive twice.
			if p.Kind != KindUnknown && p.Kind != u.Kind {
				continue
			}
			q = u
		}
		if q.NS == to && (to == NSSID || q.Kind != KindUnknown) {
			if kindFits(p.Kind, q.Kind, to) {
				res[p] = q
			}
			continue
		}
		if numeric && q.NS == NSUnix {
			res[p] = digitsOf(q)
			continue
		}
		res[p] = Principal{} // placeholder, so that a repeated principal is asked once
		at, again := asked[q]
		if !again {
			if asked == nil {
				asked = make(map[Principal]int)
			}
			at = len(ask)
			asked[q] = at
			ask = append(ask, q)
			askFor = append(askFor, nil)
		}
		askFor[at] = append(askFor[at], p)
	}
	if len(ask) > 0 && t.resolver != nil {
		out := make([]Mapping, len(ask))
		if err := t.resolver.Resolve(ctx, askNS, ask, out); err != nil {
			return nil, resolverError(ctx, err)
		}
		var open []int // the questions whose SID may be that of the other kind as well
		for i, m := range out {
			if !m.OK {
				continue
			}
			got, ok := validAnswer(askNS, m.To)
			if !ok {
				continue
			}
			// A SID that stands for an id is no answer for the other kind
			// either: an entry for the SID of a gid reaches every member
			// of that group. For its own kind nothing is left to ask.
			encodes := false
			if askNS == NSSID {
				if u, is := asUnix(got); is {
					if ask[i].Kind != KindUnknown && u.Kind != ask[i].Kind {
						continue
					}
					encodes = true
				}
			}
			// PrivateGroup is for an answer about a group. About a user,
			// or with a SID that the answer calls a group's, it makes the
			// answer void. A SID that stands for a gid is never private.
			private := false
			if m.PrivateGroup && (askNS == NSSID || ask[i].NS == NSSID) {
				if ask[i].Kind != KindGroup || askNS == NSSID && m.To.Kind == KindGroup {
					for _, p := range askFor[i] {
						gone = append(gone, taken{p: p, to: shape(got)})
					}
					continue
				}
				private = !encodes
			}
			switch said := m.To.Kind; {
			case askNS != NSSID:
				if !kindFits(ask[i].Kind, got.Kind, askNS) {
					continue
				}
			case private:
				// The group goes by its user's SID: no more questions.
			case ask[i].Kind == KindUnknown:
			case said != KindUnknown && said != ask[i].Kind:
				// The answer calls the SID that of the other kind: an
				// entry for it would be an entry for somebody else.
				for _, p := range askFor[i] {
					ls.twoFaced(identity(p), got, said)
					gone = append(gone, taken{p: p, to: got, said: said})
				}
				continue
			case ask[i].Kind == KindUser, said == KindUnknown:
				// A user's SID is asked about whatever the answer said:
				// "a user" can come from a part that knows no groups.
				// A group's SID only where the answer gave no kind.
				if !encodes {
					open = append(open, i)
				}
			default:
				// A group whose answer calls the SID a group's.
				if atWord == nil {
					atWord = make(map[Principal]bool)
				}
				for _, p := range askFor[i] {
					atWord[p] = true
				}
			}
			if numeric {
				got = digitsOf(got)
			}
			for _, p := range askFor[i] {
				res[p] = got
				if private {
					ls.privateGroup(p)
				}
			}
		}
		if err := t.otherFaces(ctx, ask, askFor, open, res, &gone, ls); err != nil {
			return nil, err
		}
	}
	for i, q := range ask {
		for _, p := range askFor[i] {
			if got, ok := res[p]; !ok || !got.IsZero() {
				continue
			}
			if to == NSSID && prof.UnixSIDs && q.NS == NSUnix && q.Kind != KindUnknown {
				res[p] = SID(unixSID(q).String())
				continue
			}
			delete(res, p)
		}
	}
	apart(res, gone, atWord, ls)
	return res, nil
}

// taken is an answer of the resolver that was not used (see apart).
type taken struct {
	p  Principal // whom the answer was for
	to Principal // the name it gave
	// said is the kind the answer gave its SID, where that is why it was
	// not used. A principal of that kind owns the SID and shares nothing.
	said Kind
}

// identity drops the kind a SID was asked about as: a SID is one principal.
func identity(p Principal) Principal {
	if p.NS == NSSID {
		p.Kind = KindUnknown
	}
	return p
}

// apart takes out of a resolution every name of the destination that two
// principals of the source share: an entry for it would give one what is
// meant for the other. Their entries are treated as unmapped, and ls
// remembers them for the report. Two principals of one namespace are two,
// and so are a user and a group; a user named in two namespaces is one, and
// a private group shares the SID of its user and of nobody else.
//
// gone holds the answers that were not used, whose names still count. Two
// pairs are no clash: an answer not used because it called its SID that of
// the other kind, beside a principal of that kind; and a uid that lost its
// SID beside a group in atWord, whose own answer called the SID a group's.
func apart(res resolution, gone []taken, atWord map[Principal]bool, ls *losses) {
	type slot struct {
		to Principal
		ns Namespace
	}
	first := make(map[slot]Principal, len(res))
	kinds := make(map[Principal]Kind, len(res))
	var clash map[Principal]bool
	mark := func(to Principal) {
		if clash == nil {
			clash = make(map[Principal]bool)
		}
		clash[to] = true
	}
	for p, to := range res {
		if ls.private[p] {
			continue
		}
		to = identity(to)
		k := slot{to, p.NS}
		id := identity(p)
		if seen, ok := first[k]; !ok {
			first[k] = id
		} else if seen != id {
			mark(to)
		}
		if p.Kind != KindUnknown {
			if seen, ok := kinds[to]; !ok {
				kinds[to] = p.Kind
			} else if seen != p.Kind {
				mark(to)
			}
		}
	}
	if len(ls.private) > 0 {
		firstPrivate := make(map[slot]Principal, len(ls.private))
		for p, to := range res {
			if !ls.private[p] {
				continue
			}
			to = identity(to)
			k := slot{to, p.NS}
			id := identity(p)
			if seen, ok := firstPrivate[k]; !ok {
				firstPrivate[k] = id
			} else if seen != id {
				mark(to)
			}
			if kinds[to] == KindGroup {
				mark(to)
			}
		}
	}
	for _, g := range gone {
		to := identity(g.to)
		shared := clash[to]
		for q, name := range res {
			if shared {
				break
			}
			if q == g.p || identity(name) != to {
				continue
			}
			if g.p.Kind == KindUser && atWord[q] {
				continue
			}
			if g.said != KindUnknown {
				shared = q.Kind != g.said
				continue
			}
			shared = q.NS == g.p.NS && identity(q) != identity(g.p) ||
				q.Kind != KindUnknown && g.p.Kind != KindUnknown && q.Kind != g.p.Kind
		}
		if !shared {
			continue
		}
		mark(to)
		// A void answer left no trace so far: the report names it too.
		if _, ok := ls.shared[identity(g.p)]; !ok {
			ls.ambiguous(identity(g.p), g.to)
		}
	}
	for p, to := range res {
		if clash[identity(to)] {
			ls.ambiguous(identity(p), to)
			delete(res, p)
		}
	}
}

// kindFits reports whether got answers a question for want: any SID does.
func kindFits(want, got Kind, to Namespace) bool {
	return want == KindUnknown || to == NSSID || got == want
}

// noID is the uid or gid for none: given it, chown leaves an owner as is.
const noID = 0xffffffff

// otherFaces asks the resolver the other way round whether the SIDs it gave
// for the questions in open name a principal of the other kind as well: Samba
// gives a group a uid to own files, and an entry for the SID of that uid
// reaches every member. Such a SID counts as no answer. The resolver is asked
// for an id and for an NFSv4 name, since it may know a group by one alone.
func (t *Translator) otherFaces(ctx context.Context, ask []Principal, askFor [][]Principal, open []int, res resolution, gone *[]taken, ls *losses) error {
	if len(open) == 0 {
		return nil
	}
	// The questions the other way round, once for each SID.
	var back []Principal
	var of [][]int // the questions each of them is asked for
	at := make(map[Principal]int, len(open))
	for _, i := range open {
		other := KindGroup
		if ask[i].Kind == KindGroup {
			other = KindUser
		}
		q := Principal{NS: NSSID, Kind: other, Name: res[askFor[i][0]].Name}
		j, again := at[q]
		if !again {
			j = len(back)
			at[q] = j
			back = append(back, q)
			of = append(of, nil)
		}
		of[j] = append(of[j], i)
	}
	out := make([]Mapping, len(back))
	for _, ns := range [...]Namespace{NSUnix, NSNFS4} {
		if len(back) == 0 {
			break
		}
		out = out[:len(back)]
		clear(out)
		if err := t.resolver.Resolve(ctx, ns, back, out); err != nil {
			return resolverError(ctx, err)
		}
		// What has another face is not asked about a second time.
		rest, restOf := back[:0], of[:0]
		for j, m := range out {
			face, ok := Principal{}, false
			if m.OK {
				face, ok = validAnswer(ns, m.To)
			}
			if !ok || face.Kind != back[j].Kind || m.PrivateGroup && back[j].Kind == KindGroup {
				// No such face here. A private group is none either.
				rest, restOf = append(rest, back[j]), append(restOf, of[j])
				continue
			}
			for _, i := range of[j] {
				for _, p := range askFor[i] {
					ls.twoFaced(identity(p), SID(back[j].Name), back[j].Kind)
					*gone = append(*gone, taken{p: p, to: SID(back[j].Name)})
					// Unanswered again: see the end of resolve.
					res[p] = Principal{}
				}
			}
		}
		back, of = rest, restOf
	}
	return nil
}

func digitsOf(p Principal) Principal {
	return Principal{NS: NSNFS4, Kind: p.Kind, Name: strconv.FormatUint(uint64(p.ID), 10)}
}

// validAnswer returns what a resolver said in the one spelling the package
// uses, if it names one user or one group. A role is no answer: it would
// turn an entry for one principal into an entry for many.
func validAnswer(to Namespace, p Principal) (Principal, bool) {
	if p.NS != to || p.Kind > KindGroup || (p.Kind == KindUnknown && to != NSSID) {
		return Principal{}, false
	}
	switch to {
	case NSUnix:
		if p.ID == noID {
			return Principal{}, false
		}
		return Principal{NS: NSUnix, Kind: p.Kind, ID: p.ID}, true
	case NSNFS4:
		name, ok := plainName(p.Name)
		if !ok {
			return Principal{}, false
		}
		return Principal{NS: NSNFS4, Kind: p.Kind, Name: name}, true
	case NSSID:
		sid, err := ntsd.ParseSID(p.Name)
		if err != nil || !accountSID(sid) {
			return Principal{}, false
		}
		// Two spellings of one SID would count as two principals.
		return SID(sid.String()), true
	}
	return Principal{}, false
}

// plainName returns an NFSv4 principal in the spelling the package uses, if
// it names one user or one group. A name that ends in @ is a special one. A
// name made of digits is an id, written without zeros in front: two
// spellings of one id would count as two principals. A colon, or a blank at
// either end, is a mistake of the resolver that a server could misread.
func plainName(name string) (string, bool) {
	if name == "" || len(name) > nfs4acl.MaxWho || !utf8.ValidString(name) {
		return "", false
	}
	if name[0] == '@' || name[len(name)-1] == '@' {
		return "", false
	}
	digits := true
	for i, r := range name {
		switch {
		case unicode.IsControl(r), r == ':', r == '\u2028', r == '\u2029':
			return "", false
		case unicode.IsSpace(r) && (i == 0 || i+utf8.RuneLen(r) == len(name)):
			return "", false
		}
		digits = digits && r >= '0' && r <= '9'
	}
	if digits {
		id, ok := decimalID(name)
		if !ok || id == noID {
			return "", false
		}
		return strconv.FormatUint(uint64(id), 10), true
	}
	return name, true
}

// accountSID reports whether a SID is known to name one account or one group:
// of a domain or a machine, a built-in group, Microsoft Entra ID, the system
// or a service, or an id as Samba and the NFS services of Windows write one.
// Everything else Windows defines is a role, a capability, a label, a session
// or a whole domain, and an entry for it would apply to whoever holds it.
func accountSID(sid ntsd.SID) bool {
	sub := sid.Sub[:sid.Count]
	switch {
	case sid.Authority == 5 && len(sub) == 1:
		// The system, the local service and the network service.
		return sub[0] == 18 || sub[0] == 19 || sub[0] == 20
	case sid.Authority == 5 && len(sub) > 1:
		switch sub[0] {
		case 21:
			// S-1-5-21-a-b-c-rid. The domain 0-0-0 holds two roles.
			return len(sub) == 5 && (sub[1] != 0 || sub[2] != 0 || sub[3] != 0)
		case 32:
			return len(sub) == 2 // S-1-5-32-rid
		case 80, 82, 83:
			// A service, an application pool, a virtual machine: five
			// numbers made of its name.
			return len(sub) == 6
		case 88:
			// S-1-5-88-1-uid and S-1-5-88-2-gid. S-1-5-88-3 is a mode.
			return len(sub) == 3 && (sub[1] == 1 || sub[1] == 2) && sub[2] != noID
		}
	case sid.Authority == 12:
		return len(sub) == 5 && sub[0] == 1 // S-1-12-1-a-b-c-d
	case sid.Authority == 22:
		// S-1-22-1-uid and S-1-22-2-gid.
		return len(sub) == 2 && (sub[0] == 1 || sub[0] == 2) && sub[1] != noID
	}
	return false
}
