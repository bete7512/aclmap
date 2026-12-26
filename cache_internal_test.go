package aclmap

import (
	"context"
	"reflect"
	"testing"
)

// TestCacheOldestGoesFirst: a full cache gives up the entry that has been in
// it longest, and holds as many as it was told to (H4).
func TestCacheOldestGoesFirst(t *testing.T) {
	ctx := context.Background()
	const size = 8
	tr, err := New(Config{From: POSIX, To: NFSv4, CacheSize: size})
	if err != nil {
		t.Fatal(err)
	}
	translate := func(mode int) {
		t.Helper()
		if _, err := tr.Translate(ctx, Source{System: POSIX, Mode: uint32(mode)}); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(when string, want Stats) {
		t.Helper()
		if got := tr.Stats(); got != want {
			t.Errorf("%s: %+v, want %+v", when, got, want)
		}
	}
	for mode := range size {
		translate(mode)
	}
	for mode := range size {
		translate(mode)
	}
	expect("full, every source seen twice", Stats{Hits: size, Misses: size, Entries: size})

	translate(size) // one more than fits: the first one goes
	expect("one more", Stats{Hits: size, Misses: size + 1, Evictions: 1, Entries: size})
	for mode := 1; mode <= size; mode++ {
		translate(mode)
	}
	expect("the others are still there", Stats{Hits: 2 * size, Misses: size + 1, Evictions: 1, Entries: size})

	translate(0) // the one that went is translated again, and the second oldest goes
	expect("the first again", Stats{Hits: 2 * size, Misses: size + 2, Evictions: 2, Entries: size})
	translate(1)
	expect("the second oldest went for it", Stats{Hits: 2 * size, Misses: size + 3, Evictions: 3, Entries: size})
}

// TestCacheSharedPlace: two sources with one 64-bit hash. The one that came
// second is translated every time, never gets the answer of the first, and
// leaves the first where it is (H9).
func TestCacheSharedPlace(t *testing.T) {
	ctx := context.Background()
	tr, err := New(Config{From: POSIX, To: NFSv4})
	if err != nil {
		t.Fatal(err)
	}
	uncached, err := New(Config{From: POSIX, To: NFSv4, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	a := Source{System: POSIX, Mode: 0o640}
	b := Source{System: POSIX, Mode: 0o755, IsDir: true}
	first, err := tr.Translate(ctx, a)
	if err != nil {
		t.Fatal(err)
	}

	// Put the entry of a where b is looked for, which is what one hash for
	// the two would do.
	c := tr.cache
	keyA, keyB := tr.keyOf(&a), tr.keyOf(&b)
	entry, ok := c.m.Load(c.hash(&keyA, &a))
	if !ok {
		t.Fatal("the first source has no entry")
	}
	c.m.Store(c.hash(&keyB, &b), entry)

	want, err := uncached.Translate(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(want, first) {
		t.Fatal("the two sources translate alike: the test shows nothing")
	}
	for range 3 {
		got, err := tr.Translate(ctx, b)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("the second source got\n%+v\n(%v), want\n%+v", got, err, want)
		}
	}
	if st := tr.Stats(); st.Hits != 0 || st.Misses != 4 {
		t.Errorf("after one source and three calls for the other: %+v", st)
	}
	again, err := tr.Translate(ctx, a)
	if err != nil || !reflect.DeepEqual(again, first) || tr.Stats().Hits != 1 {
		t.Errorf("the first source afterwards: %+v, %v, %+v", again, err, tr.Stats())
	}
}
