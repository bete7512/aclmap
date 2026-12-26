// Package idmap holds identity resolvers for aclmap: a fixed table ([Table],
// [ParseTable]), an adapter for a lookup function ([Func]), a chain of
// resolvers ([Chain]) and a cache ([Cache]). Where the mappings come from is
// the business of the program that embeds aclmap.
package idmap

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/ntsd"
)

// Entry is one user or group as each namespace knows it.
type Entry struct {
	Kind aclmap.Kind // aclmap.KindUser or aclmap.KindGroup
	ID   uint32      // the uid or gid
	Name string      // the NFSv4 name, such as alice@example.com; empty if none
	SID  string      // the Windows SID in string form; empty if none
	// Private marks a group as the private group of a user: that user is
	// its one member, and SID is the SID of the user. The table answers
	// for it with aclmap.Mapping.PrivateGroup.
	Private bool
}

// Table is a fixed set of identities, and so is safe for concurrent use.
type Table struct {
	byID   map[aclmap.Principal]*Entry
	byName map[aclmap.Principal]*Entry
	// One SID may name a user and a group: Samba gives a group a uid so that
	// it can own files, and a private group has the SID of its user.
	bySID map[ntsd.SID][2]*Entry
}

// NewTable builds a table. Two entries of the same kind must not share an id,
// a name or a SID. A private group is a group and has a SID.
func NewTable(entries []Entry) (*Table, error) {
	entries = slices.Clone(entries) // the table keeps pointers into it
	t := &Table{
		byID:   make(map[aclmap.Principal]*Entry, len(entries)),
		byName: make(map[aclmap.Principal]*Entry, len(entries)),
		bySID:  make(map[ntsd.SID][2]*Entry, len(entries)),
	}
	for i := range entries {
		e := &entries[i]
		var id, name aclmap.Principal
		slot := 0
		switch e.Kind {
		case aclmap.KindUser:
			id, name = aclmap.UID(e.ID), aclmap.NFS4User(e.Name)
		case aclmap.KindGroup:
			id, name = aclmap.GID(e.ID), aclmap.NFS4Group(e.Name)
			slot = 1
		default:
			return nil, fmt.Errorf("idmap: entry %d is neither a user nor a group", i)
		}
		if e.Private && (e.Kind != aclmap.KindGroup || e.SID == "") {
			return nil, fmt.Errorf("idmap: entry %d: a private group is a group that has the SID of its user", i)
		}
		if _, dup := t.byID[id]; dup {
			return nil, fmt.Errorf("idmap: entry %d: %v appears twice", i, id)
		}
		t.byID[id] = e
		if e.Name != "" {
			if _, dup := t.byName[name]; dup {
				return nil, fmt.Errorf("idmap: entry %d: %v appears twice", i, name)
			}
			t.byName[name] = e
		}
		if e.SID != "" {
			sid, err := ntsd.ParseSID(e.SID)
			if err != nil {
				return nil, fmt.Errorf("idmap: entry %d: %w", i, err)
			}
			pair := t.bySID[sid]
			if pair[slot] != nil {
				return nil, fmt.Errorf("idmap: entry %d: %s appears twice", i, e.SID)
			}
			pair[slot] = e
			t.bySID[sid] = pair
		}
	}
	return t, nil
}

// ParseTable reads a table from text. A line is u<uid>, g<gid> or p<gid> (a
// private group, see Entry), the NFSv4 name and the SID, with a dash for a
// missing name or SID. Empty lines and lines that start with # are skipped.
//
//	u1000  alice@example.com  S-1-5-21-1-2-3-1000
//	p1000  -                  S-1-5-21-1-2-3-1000
func ParseTable(r io.Reader) (*Table, error) {
	var entries []Entry
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 || len(f[0]) < 2 {
			return nil, fmt.Errorf("idmap: line %d: want three fields: u<uid>, g<gid> or p<gid>, a name, a SID", n)
		}
		var e Entry
		switch f[0][0] {
		case 'u':
			e.Kind = aclmap.KindUser
		case 'g':
			e.Kind = aclmap.KindGroup
		case 'p':
			e.Kind, e.Private = aclmap.KindGroup, true
		default:
			return nil, fmt.Errorf("idmap: line %d: %q is neither u<uid>, g<gid> nor p<gid>", n, f[0])
		}
		id, err := strconv.ParseUint(f[0][1:], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("idmap: line %d: %q is not an id", n, f[0][1:])
		}
		e.ID = uint32(id)
		if f[1] != "-" {
			e.Name = f[1]
		}
		if f[2] != "-" {
			e.SID = f[2]
		}
		entries = append(entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("idmap: %w", err)
	}
	return NewTable(entries)
}

// Resolve implements aclmap.Resolver.
func (t *Table) Resolve(_ context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	for i, p := range in {
		out[i] = aclmap.Mapping{}
		e := t.find(p)
		if e == nil {
			continue
		}
		switch to {
		case aclmap.NSUnix:
			if e.Kind == aclmap.KindGroup {
				out[i] = aclmap.Mapping{To: aclmap.GID(e.ID), OK: true, PrivateGroup: e.Private}
			} else {
				out[i] = aclmap.Mapping{To: aclmap.UID(e.ID), OK: true}
			}
		case aclmap.NSNFS4:
			if e.Name == "" {
				continue
			}
			if e.Kind == aclmap.KindGroup {
				out[i] = aclmap.Mapping{To: aclmap.NFS4Group(e.Name), OK: true, PrivateGroup: e.Private}
			} else {
				out[i] = aclmap.Mapping{To: aclmap.NFS4User(e.Name), OK: true}
			}
		case aclmap.NSSID:
			if e.SID != "" {
				out[i] = aclmap.Mapping{To: aclmap.Principal{NS: aclmap.NSSID, Kind: t.kindOf(e), Name: e.SID}, OK: true, PrivateGroup: e.Private}
			}
		}
	}
	return nil
}

// kindOf says what the SID of an entry names. A SID that a user and a group
// share is the group's: an entry of an ACL for it applies to the members. A
// private group is the other way round: its SID is the SID of its user.
func (t *Table) kindOf(e *Entry) aclmap.Kind {
	if sid, err := ntsd.ParseSID(e.SID); err == nil {
		if g := t.bySID[sid][1]; g != nil {
			if g.Private {
				return aclmap.KindUser
			}
			return aclmap.KindGroup
		}
	}
	return e.Kind
}

func (t *Table) find(p aclmap.Principal) *Entry {
	switch p.NS {
	case aclmap.NSUnix:
		return t.byID[aclmap.Principal{NS: aclmap.NSUnix, Kind: p.Kind, ID: p.ID}]
	case aclmap.NSNFS4:
		if p.Kind != aclmap.KindUnknown {
			return t.byName[aclmap.Principal{NS: aclmap.NSNFS4, Kind: p.Kind, Name: p.Name}]
		}
		if e := t.byName[aclmap.NFS4User(p.Name)]; e != nil {
			return e
		}
		return t.byName[aclmap.NFS4Group(p.Name)]
	case aclmap.NSSID:
		sid, err := ntsd.ParseSID(p.Name)
		if err != nil {
			return nil
		}
		pair := t.bySID[sid]
		switch p.Kind {
		case aclmap.KindUser:
			return pair[0]
		case aclmap.KindGroup:
			return pair[1]
		}
		// Nothing says which is wanted. As in kindOf, the group goes first,
		// but for a private group, whose SID is its user's.
		if pair[1] != nil && (pair[0] == nil || !pair[1].Private) {
			return pair[1]
		}
		return pair[0]
	}
	return nil
}

// Func adapts a function that maps one principal at a time. ok is false when
// the principal has no mapping; an error means the service could not be asked.
// A Func cannot set aclmap.Mapping.PrivateGroup; a Resolver of your own can.
type Func func(ctx context.Context, to aclmap.Namespace, p aclmap.Principal) (mapped aclmap.Principal, ok bool, err error)

// Resolve implements aclmap.Resolver.
func (f Func) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	for i, p := range in {
		mapped, ok, err := f(ctx, to, p)
		if err != nil {
			return err
		}
		out[i] = aclmap.Mapping{To: mapped, OK: ok}
	}
	return nil
}

// Chain asks its resolvers in order, each only for the principals that the
// ones before it left without a mapping. The first error ends the chain.
type Chain []aclmap.Resolver

// Resolve implements aclmap.Resolver.
func (c Chain) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	clear(out)
	open := make([]int, len(in)) // positions still without a mapping
	for i := range open {
		open[i] = i
	}
	var ask []aclmap.Principal
	var got []aclmap.Mapping
	for _, r := range c {
		if len(open) == 0 {
			return nil
		}
		ask, got = ask[:0], got[:0]
		for _, i := range open {
			ask = append(ask, in[i])
			got = append(got, aclmap.Mapping{})
		}
		if err := r.Resolve(ctx, to, ask, got); err != nil {
			return err
		}
		rest := open[:0]
		for j, i := range open {
			if got[j].OK {
				out[i] = got[j]
			} else {
				rest = append(rest, i)
			}
		}
		open = rest
	}
	return nil
}

// Cache remembers the answers of a resolver, the "no mapping" answers too,
// and never an error. The zero value is not usable; see NewCache. A Translator
// already asks its resolver once per distinct ACL, so a Cache pays off when
// the same principals turn up in many different ACLs and asking is slow.
type Cache struct {
	inner aclmap.Resolver
	limit int

	mu sync.Mutex
	m  map[cacheKey]aclmap.Mapping
}

type cacheKey struct {
	to aclmap.Namespace
	p  aclmap.Principal
}

// NewCache returns a cache in front of r that holds at most limit answers.
// When it is full it starts again from empty.
func NewCache(r aclmap.Resolver, limit int) (*Cache, error) {
	if r == nil {
		return nil, errors.New("idmap: no resolver to cache")
	}
	if limit <= 0 {
		return nil, errors.New("idmap: the cache limit must be positive")
	}
	return &Cache{inner: r, limit: limit, m: make(map[cacheKey]aclmap.Mapping)}, nil
}

// Resolve implements aclmap.Resolver.
func (c *Cache) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	var missAt []int
	var ask []aclmap.Principal
	c.mu.Lock()
	for i, p := range in {
		if m, ok := c.m[cacheKey{to, p}]; ok {
			out[i] = m
			continue
		}
		missAt = append(missAt, i)
		ask = append(ask, p)
	}
	c.mu.Unlock()
	if len(ask) == 0 {
		return nil
	}
	got := make([]aclmap.Mapping, len(ask))
	if err := c.inner.Resolve(ctx, to, ask, got); err != nil {
		return err
	}
	c.mu.Lock()
	for j, i := range missAt {
		out[i] = got[j]
		if len(c.m) >= c.limit {
			clear(c.m)
		}
		c.m[cacheKey{to, ask[j]}] = got[j]
	}
	c.mu.Unlock()
	return nil
}

// Len returns the number of answers held.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}
