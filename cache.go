package aclmap

import (
	"bytes"
	"context"
	"errors"
	"hash/maphash"
	"sync"
	"sync/atomic"
)

// cache remembers the translation of each distinct source, by everything the
// translation depends on (see keyOf). A 64-bit hash finds the entry and the
// bytes confirm it, so a collision cannot hand one ACL the translation of
// another. A hit takes no lock and writes to nothing another processor reads.
type cache struct {
	seed maphash.Seed
	size int
	// m has the entry of each source by its hash, read without a lock.
	m sync.Map // of uint64 to *cacheEntry

	// mu guards adds and drops. order is the hashes as they came, a ring.
	mu    sync.Mutex
	order []uint64
	next  int
	n     atomic.Int64

	misses, evictions atomic.Uint64

	// Hits are counted per processor or nearly so, as one counter would be
	// what every lookup writes to. hitPool hands out the processor's own.
	hits    [hitCounters]hitCounter
	nextHit atomic.Uint32
	hitPool sync.Pool
}

const hitCounters = 64

// hitCounter is padded so that two counters never share a cache line.
type hitCounter struct {
	n atomic.Uint64
	_ [120]byte
}

// cacheKey holds the small fields of a key. Fields the translation does not
// depend on are zero, so that sources differing only in them share an entry.
type cacheKey struct {
	model  Model
	flags  bool // System.ACLFlags
	isDir  bool
	mode   uint32
	uid    uint32
	gid    uint32
	owned  uint8 // which of uid and gid are part of the key
	backed bool  // System.POSIXBacked, where it matters
}

const (
	keyUID = 1 << iota
	keyGID
)

type cacheEntry struct {
	key cacheKey
	raw []byte
	def []byte

	// done is set once res and err are final. Until then one caller at a
	// time translates and the others wait on busy, which mu guards.
	done atomic.Bool
	mu   sync.Mutex
	busy chan struct{}
	res  Result
	err  error
}

func newCache(size int) *cache {
	c := &cache{seed: maphash.MakeSeed(), size: max(size, 1)}
	c.hitPool.New = func() any { return &c.hits[c.nextHit.Add(1)%hitCounters] }
	return c
}

func (c *cache) hit() {
	h := c.hitPool.Get().(*hitCounter)
	h.n.Add(1)
	c.hitPool.Put(h)
}

func (e *cacheEntry) is(key *cacheKey, src *Source) bool {
	return e.key == *key && bytes.Equal(e.raw, src.ACL) && bytes.Equal(e.def, src.DefaultACL)
}

// keyOf reduces a source to what its translation by t depends on.
func (t *Translator) keyOf(src *Source) cacheKey {
	k := cacheKey{model: src.System.Model, flags: src.System.ACLFlags, isDir: src.IsDir}
	if src.System.Model == POSIXACL || src.System.Model == NFS4ACL {
		if modeOnly(src) {
			k.mode = src.Mode & 0o777
		}
		// The special bits: some go into the result, two of them change
		// what a directory's entries mean, and the rest are reported.
		k.mode |= src.Mode & 0o7000
		byUID, byGID := true, true
		if src.System.Model == NFS4ACL && src.System.POSIXBacked && len(src.ACL) > 0 {
			// Read as a POSIX ACL: the mode says how the server reads it,
			// and the ACL may name the owner by id.
			k.backed = true
			k.mode |= src.Mode & 0o777
		} else if !t.needsOwner(src.System.Model) {
			// The owner and the owning group are written as roles. They
			// matter all the same to an ACL that names anybody: an entry
			// for the owner's uid or gid is the owner's, and one that would
			// arrive under the owner's name stops the translation.
			byUID, byGID = false, false
			if src.System.Model == POSIXACL && (posixNames(src.ACL) || posixNames(src.DefaultACL)) {
				byUID, byGID = true, true
			}
		}
		if byUID {
			k.uid, k.owned = src.UID, k.owned|keyUID
		}
		if byGID {
			k.gid, k.owned = src.GID, k.owned|keyGID
		}
	}
	return k
}

// modeOnly reports whether the source has no ACL, so that its mode has to be
// part of the key. A POSIX value too short for an entry counts: it is a header
// alone, which decodePOSIX reads as no ACL, or it fails whatever the mode.
func modeOnly(src *Source) bool {
	const header, entry = 4, 8
	if src.System.Model == POSIXACL {
		return len(src.ACL) < header+entry
	}
	return len(src.ACL) == 0
}

// posixNames reports whether a POSIX ACL in its attribute form names any user
// or group. It checks nothing: an invalid ACL fails whoever owns the object.
func posixNames(raw []byte) bool {
	const header, entry, tagUser, tagGroup = 4, 8, 0x02, 0x08
	for i := header; i+entry <= len(raw); i += entry {
		if tag := uint16(raw[i]) | uint16(raw[i+1])<<8; tag == tagUser || tag == tagGroup {
			return true
		}
	}
	return false
}

// needsOwner reports whether the translation of a source of this model
// depends on who owns the object. A security descriptor names its own owner.
func (t *Translator) needsOwner(src Model) bool {
	switch src {
	case POSIXACL:
		// OWNER@ and GROUP@ need no identity; a descriptor does.
		return t.to.Model == SecurityDescriptor
	case NFS4ACL:
		// An entry that names the owner counts as the owner entry of a
		// POSIX ACL, and a descriptor needs an owner.
		return t.to.Model != NFS4ACL || t.to.POSIXBacked
	}
	return false
}

func (c *cache) hash(k *cacheKey, src *Source) uint64 {
	var h maphash.Hash
	h.SetSeed(c.seed)
	var small [16]byte
	small[0] = byte(k.model)
	if k.flags {
		small[1] = 1
	}
	if k.isDir {
		small[2] = 1
	}
	small[3] = k.owned
	if k.backed {
		small[6] = 1
	}
	small[4], small[5] = byte(k.mode), byte(k.mode>>8)
	small[8], small[9], small[10], small[11] = byte(k.uid), byte(k.uid>>8), byte(k.uid>>16), byte(k.uid>>24)
	small[12], small[13], small[14], small[15] = byte(k.gid), byte(k.gid>>8), byte(k.gid>>16), byte(k.gid>>24)
	h.Write(small[:])
	// The length keeps "ab" + "c" apart from "a" + "bc".
	n := len(src.ACL)
	h.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)})
	h.Write(src.ACL)
	h.Write(src.DefaultACL)
	return h.Sum64()
}

func (c *cache) get(ctx context.Context, t *Translator, src *Source) (Result, error) {
	key := t.keyOf(src)
	sum := c.hash(&key, src)

	var e *cacheEntry
	if v, ok := c.m.Load(sum); ok {
		e = v.(*cacheEntry)
	} else {
		e = c.add(sum, &key, src)
	}
	if !e.is(&key, src) {
		// Another source with the same 64-bit hash has the place, which
		// is not expected in one job: this one is translated each time.
		c.misses.Add(1)
		return t.translate(ctx, src)
	}

	for {
		if e.done.Load() {
			c.hit()
			return e.res, e.err
		}
		e.mu.Lock()
		if e.done.Load() {
			e.mu.Unlock()
			c.hit()
			return e.res, e.err
		}
		busy := e.busy
		if busy == nil {
			busy = make(chan struct{})
			e.busy = busy
			e.mu.Unlock()
			return c.fill(ctx, t, src, sum, e, busy)
		}
		e.mu.Unlock()
		// Another call translates this source: wait, then look again.
		select {
		case <-busy:
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}
}

func (c *cache) fill(ctx context.Context, t *Translator, src *Source, sum uint64, e *cacheEntry, busy chan struct{}) (res Result, err error) {
	final := false
	// Deferred, so that a resolver that panics leaves nobody waiting.
	defer func() {
		e.mu.Lock()
		if final {
			e.res, e.err = res, err
			e.done.Store(true)
		}
		e.busy = nil
		e.mu.Unlock()
		close(busy)
		if !final {
			// Not an answer about the ACL: the next call is to ask again.
			c.remove(sum, e)
		}
	}()
	c.misses.Add(1)
	res, err = t.translate(ctx, src)
	final = err == nil || !(errors.Is(err, ErrUnavailable) || isContextError(err))
	if !final {
		res = Result{}
	}
	return res, err
}

// add puts an entry for the source in the place of its hash, or returns the
// one that is there, this source's or another's. When full, the oldest goes.
func (c *cache) add(sum uint64, key *cacheKey, src *Source) *cacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.m.Load(sum); ok {
		return v.(*cacheEntry)
	}
	if len(c.order) < c.size {
		c.order = append(c.order, sum)
	} else {
		// The entry of this place may be gone already (see fill).
		if _, had := c.m.LoadAndDelete(c.order[c.next]); had {
			c.n.Add(-1)
			c.evictions.Add(1)
		}
		c.order[c.next] = sum
		c.next = (c.next + 1) % c.size
	}
	e := &cacheEntry{key: *key, raw: bytes.Clone(src.ACL), def: bytes.Clone(src.DefaultACL)}
	c.m.Store(sum, e)
	c.n.Add(1)
	return e
}

func (c *cache) remove(sum uint64, target *cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m.CompareAndDelete(sum, target) {
		c.n.Add(-1)
	}
}

func (c *cache) stats() Stats {
	s := Stats{Misses: c.misses.Load(), Evictions: c.evictions.Load(), Entries: int(c.n.Load())}
	for i := range c.hits {
		s.Hits += c.hits[i].n.Load()
	}
	return s
}
