package aclmap

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/bete7512/aclmap/nfs4acl"
)

// Effect says what one difference does to access decisions.
type Effect uint8

const (
	// Exact: no decision changes. The line is a note.
	Exact Effect = iota + 1
	// Stricter: the destination refuses something the source allowed.
	Stricter
	// Wider: the destination allows something the source refused.
	Wider
	// Lost: the destination model has no place for it (a right it does not
	// have, a flag, a mask value) and decides by its own fixed rule.
	Lost
)

func (e Effect) String() string {
	switch e {
	case Exact:
		return "exact"
	case Stricter:
		return "stricter"
	case Wider:
		return "wider"
	case Lost:
		return "lost"
	}
	return "effect(" + strconv.Itoa(int(e)) + ")"
}

// Reason says why something changed. The text of each reason is stable.
type Reason uint8

const (
	// ACEDropped: an entry for a role the destination lacks was left out.
	ACEDropped Reason = iota + 1
	// BitsNarrowed: an entry's rights do not all arrive.
	BitsNarrowed
	// PrincipalUnmapped: an entry was left out for lack of a mapping.
	PrincipalUnmapped
	// PrincipalSubstituted: a role was written as whoever holds it now.
	PrincipalSubstituted
	// FlagNotRepresentable: an ACL flag or an inherited mark has no place.
	FlagNotRepresentable
	// TypeNotRepresentable: an entry type has no counterpart.
	TypeNotRepresentable
	// RightNotRepresentable: a right has no counterpart.
	RightNotRepresentable
	// MaskNotPreserved: the mask of a POSIX ACL was applied and is gone.
	MaskNotPreserved
	// InheritanceNarrowed: an entry is inherited by fewer objects or none.
	InheritanceNarrowed
	// EntriesManufactured: entries say what the source says without any.
	EntriesManufactured
	// OrderNotCanonical: the order is not the one Windows tools expect.
	OrderNotCanonical
	// ImplicitRight: the source denies what the destination always gives.
	ImplicitRight
	// GroupsNotAdditive: group entries whose rights do not nest behave
	// differently for a member of several of them.
	GroupsNotAdditive
	// StickyNotPreserved: the sticky bit of a directory has no counterpart.
	StickyNotPreserved
	// PrincipalAmbiguous: an entry was left out because its principal and
	// another of the ACL have the same name at the destination.
	PrincipalAmbiguous
	// SpecialBitsNotCarried: the source has the set-user-id bit, or the
	// set-group-id or sticky bit on what is not a directory, and the result
	// has not: the policy did not ask, or the destination has no mode.
	SpecialBitsNotCarried
	// GenericRightsUnmapped: an entry of a descriptor names generic rights
	// for the object itself, whose effect is not certain. An allow was read
	// as giving nothing by them and a deny as taking what they stand for.
	GenericRightsUnmapped
	// OpenRightsMissing: an allow entry of an NFSv4 ACL arrived at Windows
	// without all that a Windows program asks for along with read, write or
	// execute. Nothing differs from the source; WidenWindowsOpen adds it.
	OpenRightsMissing
	// OpenRightsAdded: WidenWindowsOpen added what OpenRightsMissing names.
	OpenRightsAdded
)

var reasonNames = [...]string{
	ACEDropped:            "ace-dropped",
	BitsNarrowed:          "bits-narrowed",
	PrincipalUnmapped:     "principal-unmapped",
	PrincipalAmbiguous:    "principal-ambiguous",
	PrincipalSubstituted:  "principal-substituted",
	FlagNotRepresentable:  "flag-not-representable",
	TypeNotRepresentable:  "type-not-representable",
	RightNotRepresentable: "right-not-representable",
	MaskNotPreserved:      "mask-not-preserved",
	InheritanceNarrowed:   "inheritance-narrowed",
	EntriesManufactured:   "entries-manufactured",
	OrderNotCanonical:     "order-not-canonical",
	ImplicitRight:         "implicit-right",
	GroupsNotAdditive:     "groups-not-additive",
	StickyNotPreserved:    "sticky-not-preserved",
	SpecialBitsNotCarried: "special-bits-not-carried",
	GenericRightsUnmapped: "generic-rights-unmapped",
	OpenRightsMissing:     "open-rights-missing",
	OpenRightsAdded:       "open-rights-added",
}

func (r Reason) String() string {
	if int(r) < len(reasonNames) && reasonNames[r] != "" {
		return reasonNames[r]
	}
	return "reason(" + strconv.Itoa(int(r)) + ")"
}

// Loss is one line of a report.
type Loss struct {
	Effect Effect
	Reason Reason
	// Entry is the source entry's position, from 1. Zero is the whole ACL.
	Entry int
	// Who is the principal, as the source names it. The zero value is none.
	Who Principal
	// Rights are the access mask bits concerned, in the bit layout NFSv4
	// and Windows share. Zero means none.
	Rights uint32
}

// String returns the line as "effect reason entry=N who=P rights=R". A dash
// stands for the whole ACL, no principal or no rights. Rights are the letters
// of nfs4_getfacl, then a plus sign and the bits without a letter in hex.
func (l Loss) String() string {
	var b strings.Builder
	b.WriteString(l.Effect.String())
	b.WriteByte(' ')
	b.WriteString(l.Reason.String())
	b.WriteString(" entry=")
	if l.Entry == 0 {
		b.WriteByte('-')
	} else {
		b.WriteString(strconv.Itoa(l.Entry))
	}
	b.WriteString(" who=")
	b.WriteString(l.Who.String())
	b.WriteString(" rights=")
	b.WriteString(RightsString(l.Rights))
	return b.String()
}

// The bits that have a letter in the text form of an NFSv4 ACL.
const lettered = 0x001f01ff

// RightsString returns access mask bits as reports print them.
func RightsString(mask uint32) string {
	if mask == 0 {
		return "-"
	}
	s := ""
	if mask&lettered != 0 {
		s = nfs4acl.MaskString(mask & lettered)
	}
	if rest := mask &^ lettered; rest != 0 {
		s += "+0x" + strconv.FormatUint(uint64(rest), 16)
	}
	return s
}

// Report says what a translation kept and what it did not.
type Report struct {
	Level  Level
	Losses []Loss
}

// String returns the lines of the report, one per line.
func (r *Report) String() string {
	if r == nil {
		return ""
	}
	lines := make([]string, len(r.Losses))
	for i, l := range r.Losses {
		lines[i] = l.String()
	}
	return strings.Join(lines, "\n")
}

// Has reports whether the report has a line with the given reason.
func (r *Report) Has(reason Reason) bool {
	if r == nil {
		return false
	}
	for _, l := range r.Losses {
		if l.Reason == reason {
			return true
		}
	}
	return false
}

// losses collects the lines of one translation.
type losses struct {
	list []Loss
	// shared holds the principals of the source that were left without a
	// mapping because another principal has the same one, and that mapping.
	shared map[Principal]Principal
	// faced holds those of them whose SID at the destination names a
	// principal of the other kind as well, and that kind.
	faced map[Principal]Kind
	// owners are the owner and the owning group of the source, or zero.
	owners [2]Principal
	// private holds the groups of the source that the resolver called
	// the private group of a user (Mapping.PrivateGroup).
	private map[Principal]bool
}

func (ls *losses) privateGroup(p Principal) {
	if ls.private == nil {
		ls.private = make(map[Principal]bool)
	}
	ls.private[p] = true
}

func (ls *losses) ambiguous(p, to Principal) {
	if ls.shared == nil {
		ls.shared = make(map[Principal]Principal)
	}
	ls.shared[p] = to
}

func (ls *losses) twoFaced(p, to Principal, other Kind) {
	ls.ambiguous(p, to)
	if ls.faced == nil {
		ls.faced = make(map[Principal]Kind)
	}
	ls.faced[p] = other
}

// sharedNote describes the shared names for an error message, or is empty.
func (ls *losses) sharedNote() string {
	if len(ls.shared) == 0 {
		return ""
	}
	byName := make(map[Principal][]string)
	var notes []string
	for p, to := range ls.shared {
		if other, ok := ls.faced[p]; ok {
			also, way := "group", "a resolver that knows the SID to be no group's gives no answer when it is asked about the SID as a group"
			if other == KindUser {
				also, way = "user", "a resolver that knows the SID to be a group's says so with the kind of its answer"
			}
			notes = append(notes, p.String()+" would be "+to.String()+" at the destination, and that SID names a "+also+" as well, so an entry for it would not be for "+p.String()+" alone ("+way+")")
			continue
		}
		byName[to] = append(byName[to], p.String())
	}
	for to, who := range byName {
		slices.Sort(who)
		each := "both"
		if len(who) > 2 {
			each = "all"
		}
		notes = append(notes, strings.Join(who, " and ")+" would "+each+" be "+to.String()+" at the destination, which could not tell them apart")
	}
	slices.Sort(notes)
	return strings.Join(notes, "; ")
}

// named gives a reason and a principal their form in the report: a SID is one
// principal, and one left out for sharing its name is ambiguous, not unmapped.
func (ls *losses) named(reason Reason, who Principal) (Reason, Principal) {
	who = identity(who)
	if _, ok := ls.shared[who]; ok && reason == PrincipalUnmapped {
		reason = PrincipalAmbiguous
	}
	return reason, who
}

func (ls *losses) find(effect Effect, reason Reason, entry int, who Principal) *Loss {
	reason, who = ls.named(reason, who)
	for i := range ls.list {
		l := &ls.list[i]
		if l.Effect == effect && l.Reason == reason && l.Entry == entry && l.Who == who {
			return l
		}
	}
	return nil
}

// add records a line. A second line for the same entry, principal, reason
// and effect adds its rights to the first.
func (ls *losses) add(effect Effect, reason Reason, entry int, who Principal, rights uint32) {
	reason, who = ls.named(reason, who)
	if l := ls.find(effect, reason, entry, who); l != nil {
		l.Rights |= rights
		return
	}
	// An entry can be left out at no cost in one part of an ACL (access,
	// default) and at a cost in the other. The line with the cost stays.
	switch {
	case effect == Exact && rights == 0:
		if ls.find(Stricter, reason, entry, who) != nil {
			return
		}
	case effect == Stricter:
		if l := ls.find(Exact, reason, entry, who); l != nil && l.Rights == 0 {
			l.Effect, l.Rights = Stricter, rights
			return
		}
	}
	ls.list = append(ls.list, Loss{Effect: effect, Reason: reason, Entry: entry, Who: who, Rights: rights})
}

// report orders the lines, those about the whole ACL last, and works out the
// level. best is the level the translation has when nothing was lost.
func (ls *losses) report(best Level) *Report {
	slices.SortStableFunc(ls.list, func(x, y Loss) int {
		xe, ye := x.Entry, y.Entry
		if xe == 0 {
			xe = int(^uint(0) >> 1)
		}
		if ye == 0 {
			ye = int(^uint(0) >> 1)
		}
		switch {
		case xe < ye:
			return -1
		case xe > ye:
			return 1
		}
		return 0
	})
	level := best
	for _, l := range ls.list {
		switch l.Effect {
		case Wider:
			level = Widened
		case Stricter:
			if level > Conservative {
				level = Conservative
			}
		case Lost:
			if level > Equivalent {
				level = Equivalent
			}
		}
	}
	return &Report{Level: level, Losses: ls.list}
}

// Tally counts the outcomes of many translations, as the record of a run or of
// a dry run. The zero value is ready to use and safe for concurrent use.
type Tally struct {
	mu       sync.Mutex
	objects  int
	levels   [4]int
	reasons  map[Reason]int
	failures map[string]int
	distinct map[*Report]struct{}
}

// Add records the outcome of one Translate call.
func (t *Tally) Add(res Result, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.objects++
	if err != nil {
		if t.failures == nil {
			t.failures = make(map[string]int)
		}
		t.failures[errorName(err)]++
		return
	}
	t.levels[res.Level]++
	if res.Report == nil {
		return
	}
	if t.distinct == nil {
		t.distinct = make(map[*Report]struct{})
		t.reasons = make(map[Reason]int)
	}
	t.distinct[res.Report] = struct{}{}
	var seen [32]bool
	for _, l := range res.Report.Losses {
		if int(l.Reason) < len(seen) && !seen[l.Reason] {
			seen[l.Reason] = true
			t.reasons[l.Reason]++
		}
	}
}

// Counts is a snapshot of a Tally.
type Counts struct {
	// Objects is the number of translations recorded.
	Objects int
	// DistinctACLs is the number of different source ACLs among those that
	// succeeded, as far as the translator's cache still knew them apart.
	DistinctACLs int
	// Levels counts the successful translations by level.
	Levels map[Level]int
	// Reasons counts, by reason, the objects whose report has it.
	Reasons map[Reason]int
	// Failures counts the failed translations by kind of error: "invalid",
	// "unsupported", "unmappable", "not-representable", "too-large",
	// "unavailable", "canceled" or "other".
	Failures map[string]int
}

// Counts returns what the tally holds now.
func (t *Tally) Counts() Counts {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := Counts{Objects: t.objects, DistinctACLs: len(t.distinct), Levels: map[Level]int{}, Reasons: map[Reason]int{}, Failures: map[string]int{}}
	for l, n := range t.levels {
		if n != 0 {
			c.Levels[Level(l)] = n
		}
	}
	for r, n := range t.reasons {
		c.Reasons[r] = n
	}
	for f, n := range t.failures {
		c.Failures[f] = n
	}
	return c
}

// String returns the counts as a few lines of text, in a fixed order.
func (c Counts) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "objects %d, distinct ACLs %d\n", c.Objects, c.DistinctACLs)
	for _, l := range []Level{Lossless, Equivalent, Conservative, Widened} {
		if n := c.Levels[l]; n != 0 {
			fmt.Fprintf(&b, "  %-13s %d\n", l, n)
		}
	}
	reasons := make([]Reason, 0, len(c.Reasons))
	for r := range c.Reasons {
		reasons = append(reasons, r)
	}
	slices.Sort(reasons)
	for _, r := range reasons {
		fmt.Fprintf(&b, "  reason %-24s %d\n", r, c.Reasons[r])
	}
	failures := make([]string, 0, len(c.Failures))
	for f := range c.Failures {
		failures = append(failures, f)
	}
	slices.Sort(failures)
	for _, f := range failures {
		fmt.Fprintf(&b, "  failed %-24s %d\n", f, c.Failures[f])
	}
	return strings.TrimRight(b.String(), "\n")
}

func errorName(err error) string {
	switch {
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrUnsupported):
		return "unsupported"
	case errors.Is(err, ErrUnmappable):
		return "unmappable"
	case errors.Is(err, ErrNotRepresentable):
		return "not-representable"
	case errors.Is(err, ErrTooLarge):
		return "too-large"
	case errors.Is(err, ErrUnavailable):
		return "unavailable"
	case isContextError(err):
		return "canceled"
	}
	return "other"
}
