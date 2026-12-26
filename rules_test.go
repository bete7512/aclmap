package aclmap_test

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bete7512/aclmap"
	"github.com/bete7512/aclmap/idmap"
	"github.com/bete7512/aclmap/nfs4acl"
	"github.com/bete7512/aclmap/ntsd"
	"github.com/bete7512/aclmap/posixacl"
)

// The expected outputs of the translator are written down as cases: a source,
// a destination, and the ACL, level and report that must come out. They live
// in testdata/cases.md, and TestCases runs every one of them.
//
// The author keeps the same cases in docs/rules.md next to the rules they
// illustrate. That file is not in the repository, so TestCasesInSync only
// runs where it exists; "go test -run TestCasesInSync -update" copies its
// cases into testdata/cases.md.

var update = flag.Bool("update", false, "rewrite testdata/cases.md from docs/rules.md")

const (
	casesFile = "testdata/cases.md"
	rulesFile = "docs/rules.md"
)

type ruleCase struct {
	name, from, to string
	isDir          bool
	mode           uint32
	uid, gid       uint32
	policy         []string
	hasSource      bool
	source, want   []string
	report         []string
	hasReport      bool
	level          string
	wantMode       string
	trivial        string
	owner          string
	err            string
}

// block is one fenced block of a Markdown file with the paragraph before it.
type block struct {
	kind  string // the word after the opening fence
	intro string
	lines []string
}

func fencedBlocks(text string) []block {
	var blocks []block
	var cur *block
	var para []string
	for _, line := range strings.Split(text, "\n") {
		switch {
		case cur != nil && strings.HasPrefix(line, "```"):
			blocks = append(blocks, *cur)
			cur = nil
			para = nil
		case cur != nil:
			cur.lines = append(cur.lines, line)
		case strings.HasPrefix(line, "```"):
			cur = &block{kind: strings.TrimPrefix(line, "```"), intro: strings.Join(para, "\n")}
		case strings.TrimSpace(line) == "":
			para = nil
		default:
			para = append(para, line)
		}
	}
	return blocks
}

func parseCase(lines []string) (ruleCase, error) {
	c := ruleCase{uid: 1000, gid: 100, mode: 0o644}
	var list *[]string
	for _, line := range lines {
		if strings.HasPrefix(line, "  ") {
			if list == nil {
				return c, fmt.Errorf("indented line outside a list: %q", line)
			}
			*list = append(*list, strings.TrimPrefix(line, "  "))
			continue
		}
		list = nil
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return c, fmt.Errorf("no key in %q", line)
		}
		value = strings.TrimSpace(value)
		switch key {
		case "name":
			c.name = value
		case "from":
			c.from = value
		case "to":
			c.to = value
		case "policy":
			c.policy = strings.Fields(value)
		case "object":
			for _, f := range strings.Fields(value) {
				switch {
				case f == "dir":
					c.isDir = true
				case f == "file":
					c.isDir = false
				case strings.HasPrefix(f, "mode="):
					m, err := strconv.ParseUint(f[5:], 8, 32)
					if err != nil {
						return c, fmt.Errorf("bad mode in %q", line)
					}
					c.mode = uint32(m)
				case strings.HasPrefix(f, "owner="):
					u, g, _ := strings.Cut(f[6:], ":")
					uid, err1 := strconv.ParseUint(u, 10, 32)
					gid, err2 := strconv.ParseUint(g, 10, 32)
					if err1 != nil || err2 != nil {
						return c, fmt.Errorf("bad owner in %q", line)
					}
					c.uid, c.gid = uint32(uid), uint32(gid)
				default:
					return c, fmt.Errorf("unknown word %q in %q", f, line)
				}
			}
		case "source":
			c.hasSource, list = true, &c.source
		case "want":
			list = &c.want
		case "report":
			c.hasReport, list = true, &c.report
		case "level":
			c.level = value
		case "mode":
			c.wantMode = value
		case "trivial":
			c.trivial = value
		case "owner":
			c.owner = value
		case "error":
			c.err = value
		default:
			return c, fmt.Errorf("unknown key %q", key)
		}
	}
	if c.name == "" || c.from == "" || c.to == "" {
		return c, errors.New("a case needs name, from and to")
	}
	return c, nil
}

// loadCases reads the identity table and the cases of a Markdown file.
func loadCases(t testing.TB, path string) (*idmap.Table, []ruleCase) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var table *idmap.Table
	var cases []ruleCase
	for _, b := range fencedBlocks(string(data)) {
		switch b.kind {
		case "text":
			if table == nil {
				if table, err = idmap.ParseTable(strings.NewReader(strings.Join(b.lines, "\n"))); err != nil {
					t.Fatalf("%s: identity table: %v", path, err)
				}
			}
		case "case":
			c, err := parseCase(b.lines)
			if err != nil {
				t.Fatalf("%s: case %q: %v", path, c.name, err)
			}
			cases = append(cases, c)
		}
	}
	if table == nil {
		t.Fatalf("%s: no identity table", path)
	}
	return table, cases
}

// systems are the systems a case can name, each by the name it prints as:
// posix, nfs4, nfs4.1, linux-nfs-server, smb.
var systems = func() map[string]aclmap.System {
	m := make(map[string]aclmap.System)
	for _, s := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer, aclmap.SMB} {
		m[s.String()] = s
	}
	return m
}()

var errorsByName = map[string]error{
	"invalid":           aclmap.ErrInvalid,
	"unsupported":       aclmap.ErrUnsupported,
	"unmappable":        aclmap.ErrUnmappable,
	"not-representable": aclmap.ErrNotRepresentable,
	"too-large":         aclmap.ErrTooLarge,
	"unavailable":       aclmap.ErrUnavailable,
}

func policyOf(words []string) (aclmap.Policy, error) {
	var p aclmap.Policy
	for _, w := range words {
		switch w {
		case "compatible":
			p.Compatible = true
		case "widen-implicit":
			p.Widen |= aclmap.WidenImplicit
		case "widen-children":
			p.Widen |= aclmap.WidenChildren
		case "widen-windows-open":
			p.Widen |= aclmap.WidenWindowsOpen
		case "require-equivalent":
			p.Require = aclmap.Equivalent
		case "require-lossless":
			p.Require = aclmap.Lossless
		case "special-bits":
			p.SpecialBits = true
		default:
			return p, fmt.Errorf("unknown policy word %q", w)
		}
	}
	return p, nil
}

// sourceOf builds the Source a case describes.
func sourceOf(c *ruleCase) (aclmap.Source, error) {
	src := aclmap.Source{IsDir: c.isDir, Mode: c.mode, UID: c.uid, GID: c.gid}
	text := strings.Join(c.source, "\n")
	from, ok := systems[c.from]
	if !ok {
		return src, fmt.Errorf("unknown source system %q", c.from)
	}
	src.System = from
	var err error
	switch from.Model {
	case aclmap.POSIXACL:
		if !c.hasSource {
			break
		}
		access, def, perr := posixacl.Parse(text)
		if perr != nil {
			return src, perr
		}
		if len(access.Entries) > 0 {
			if src.ACL, err = posixacl.Append(nil, &access); err != nil {
				return src, err
			}
		}
		if len(def.Entries) > 0 {
			src.DefaultACL, err = posixacl.Append(nil, &def)
		}
	case aclmap.NFS4ACL:
		// From linux-nfs-server it is an NFSv4 ACL as a server that keeps
		// POSIX ACLs shows it; the mode of the object goes with it.
		if !c.hasSource {
			break
		}
		acl, perr := nfs4acl.Parse(text)
		if perr != nil {
			return src, perr
		}
		acl.HasFlags = from.ACLFlags
		src.ACL, err = nfs4acl.Append(nil, &acl)
	default:
		sd, perr := ntsd.ParseSDDL(text)
		if perr != nil {
			return src, perr
		}
		src.ACL, err = ntsd.Append(nil, &sd)
	}
	return src, err
}

// resultText prints a result in the text form of its model.
func resultText(res *aclmap.Result) (string, error) {
	switch res.System.Model {
	case aclmap.POSIXACL:
		var access, def posixacl.ACL
		if err := posixacl.Decode(&access, res.ACL); err != nil {
			return "", err
		}
		if err := posixacl.Decode(&def, res.DefaultACL); len(res.DefaultACL) > 0 && err != nil {
			return "", err
		}
		return strings.TrimRight(posixacl.Format(&access, &def), "\n"), nil
	case aclmap.NFS4ACL:
		var acl nfs4acl.ACL
		var err error
		if res.System.ACLFlags {
			err = nfs4acl.DecodeFlagged(&acl, res.ACL)
		} else {
			err = nfs4acl.Decode(&acl, res.ACL)
		}
		return strings.TrimRight(acl.String(), "\n"), err
	case aclmap.SecurityDescriptor:
		var sd ntsd.SD
		if err := ntsd.Decode(&sd, res.ACL); err != nil {
			return "", err
		}
		return sd.SDDL()
	}
	return "", fmt.Errorf("unknown result model %v", res.System.Model)
}

// sameACL compares a result with the text a case expects, as values and not
// as strings, so that spacing and the order of flag letters do not matter.
func sameACL(res *aclmap.Result, want string) (bool, error) {
	switch res.System.Model {
	case aclmap.POSIXACL:
		wantAccess, wantDef, err := posixacl.Parse(want)
		if err != nil {
			return false, err
		}
		var access, def posixacl.ACL
		if err := posixacl.Decode(&access, res.ACL); err != nil {
			return false, err
		}
		if len(res.DefaultACL) > 0 {
			if err := posixacl.Decode(&def, res.DefaultACL); err != nil {
				return false, err
			}
		}
		return access.Equal(&wantAccess) && def.Equal(&wantDef), nil
	case aclmap.NFS4ACL:
		wantACL, err := nfs4acl.Parse(want)
		if err != nil {
			return false, err
		}
		var acl nfs4acl.ACL
		if res.System.ACLFlags {
			err = nfs4acl.DecodeFlagged(&acl, res.ACL)
			wantACL.HasFlags = true
		} else {
			err = nfs4acl.Decode(&acl, res.ACL)
		}
		if err != nil {
			return false, err
		}
		return acl.Equal(&wantACL), nil
	case aclmap.SecurityDescriptor:
		wantSD, err := ntsd.ParseSDDL(want)
		if err != nil {
			return false, err
		}
		var sd ntsd.SD
		if err := ntsd.Decode(&sd, res.ACL); err != nil {
			return false, err
		}
		return sd.Equal(&wantSD), nil
	}
	return false, fmt.Errorf("unknown result model %v", res.System.Model)
}

func runCase(t *testing.T, table *idmap.Table, c *ruleCase) {
	dest, ok := systems[c.to]
	if !ok {
		t.Fatalf("unknown destination system %q", c.to)
	}
	policy, err := policyOf(c.policy)
	if err != nil {
		t.Fatal(err)
	}
	src, err := sourceOf(c)
	if err != nil {
		t.Fatalf("source: %v", err)
	}
	// The translator is made for the two systems the case names, and the
	// source is handed over without a system of its own, as a mover does
	// that reads one kind of ACL.
	tr, err := aclmap.New(aclmap.Config{From: src.System, To: dest, Policy: policy, Resolver: table})
	if err != nil {
		t.Fatal(err)
	}
	labelled := src
	src.System = aclmap.System{}
	res, err := tr.Translate(context.Background(), src)

	if c.err != "" {
		want, ok := errorsByName[c.err]
		if !ok {
			t.Fatalf("unknown error name %q", c.err)
		}
		if !errors.Is(err, want) {
			t.Fatalf("error = %v, want %v", err, want)
		}
		for name, other := range errorsByName {
			if name != c.err && errors.Is(err, other) {
				t.Errorf("error %v also matches %v", err, other)
			}
		}
		return
	}
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}

	got, err := resultText(&res)
	if err != nil {
		t.Fatalf("the result does not decode: %v", err)
	}
	want := strings.Join(c.want, "\n")
	same, err := sameACL(&res, want)
	if err != nil {
		t.Fatalf("want: %v", err)
	}
	if !same {
		t.Errorf("ACL:\n%s\nwant:\n%s", got, want)
	}
	if res.Level.String() != c.level {
		t.Errorf("level = %v, want %s", res.Level, c.level)
	}
	if res.Report == nil || res.Report.Level != res.Level {
		t.Errorf("the report and the result disagree on the level")
	}
	if c.wantMode != "" {
		if m := fmt.Sprintf("%04o", res.Mode); m != c.wantMode {
			t.Errorf("mode = %s, want %s", m, c.wantMode)
		}
	}
	if c.trivial != "" {
		if tv := strconv.FormatBool(res.Trivial); tv != c.trivial {
			t.Errorf("trivial = %s, want %s", tv, c.trivial)
		}
	}
	if c.owner != "" {
		o := "-"
		if res.HasOwner && res.HasGroup {
			o = fmt.Sprintf("%d:%d", res.UID, res.GID)
		}
		if o != c.owner {
			t.Errorf("owner = %s, want %s", o, c.owner)
		}
	}
	if gotReport, wantReport := res.Report.String(), strings.Join(c.report, "\n"); gotReport != wantReport {
		t.Errorf("report:\n%s\nwant:\n%s", gotReport, wantReport)
	}

	// The same call again gives the same bytes and the same report (T1, H2).
	again, err := tr.Translate(context.Background(), src)
	if err != nil || !bytes.Equal(again.ACL, res.ACL) || !bytes.Equal(again.DefaultACL, res.DefaultACL) || again.Report != res.Report {
		t.Errorf("a second call differs from the first")
	}
	// So does a translator that has never seen the source, and one that is
	// told by each source where it is from (T1, E6).
	fresh, _ := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: dest, Policy: policy, Resolver: table, CacheSize: -1})
	cold, err := fresh.Translate(context.Background(), labelled)
	if err != nil || !bytes.Equal(cold.ACL, res.ACL) || !bytes.Equal(cold.DefaultACL, res.DefaultACL) || cold.Report.String() != res.Report.String() {
		t.Errorf("a translator without a cache gives a different result")
	}
}

func TestCases(t *testing.T) {
	table, cases := loadCases(t, casesFile)
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	seen := make(map[string]bool)
	for i := range cases {
		c := &cases[i]
		if seen[c.name] {
			t.Errorf("case %q appears twice", c.name)
		}
		seen[c.name] = true
		t.Run(c.name, func(t *testing.T) { runCase(t, table, c) })
	}
}

// casesDocument renders the cases of the rules page as the file the tests
// run.
func casesDocument(rules string) string {
	var b strings.Builder
	b.WriteString("# Translation cases\n\n")
	b.WriteString("Each block below is one translation and the result it must give: the ACL, the level, the mode and the report. `go test` runs every one of them (`TestCases` in `rules_test.go`).\n\n")
	b.WriteString("A case names its two ends, `from` and `to`, the way the library prints a system: `posix`, `nfs4`, `nfs4.1`, `linux-nfs-server`, `smb`. Where it matters it also gives the object and the policy. The ACLs are written in the text form of their model: `getfacl`, `nfs4_getfacl`, SDDL. Unless a case says otherwise the object is a file owned by uid 1000 and gid 100, and every case uses this identity table:\n\n")
	table := false
	for _, blk := range fencedBlocks(rules) {
		switch {
		case blk.kind == "text" && !table:
			table = true
			b.WriteString("```text\n" + strings.Join(blk.lines, "\n") + "\n```\n")
		case blk.kind == "case":
			b.WriteString("\n")
			if blk.intro != "" {
				b.WriteString(blk.intro + "\n\n")
			}
			b.WriteString("```case\n" + strings.Join(blk.lines, "\n") + "\n```\n")
		}
	}
	return b.String()
}

func TestCasesInSync(t *testing.T) {
	rules, err := os.ReadFile(rulesFile)
	if errors.Is(err, os.ErrNotExist) {
		t.Skipf("%s is not here; the cases in %s stand on their own", rulesFile, casesFile)
	}
	if err != nil {
		t.Fatal(err)
	}
	want := casesDocument(string(rules))
	if *update {
		if err := os.WriteFile(casesFile, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(casesFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("%s and the cases of %s differ; run: go test -run TestCasesInSync -update", casesFile, rulesFile)
	}
}

var allSystems = []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer, aclmap.NFSv4, aclmap.NFSv41, aclmap.SMB}

// differ says how two outcomes of the same translation differ, or "".
func differ(a aclmap.Result, aerr error, b aclmap.Result, berr error) string {
	switch {
	case (aerr == nil) != (berr == nil):
		return "one fails and the other does not: " + errText(aerr) + " / " + errText(berr)
	case aerr != nil:
		if aerr.Error() != berr.Error() {
			return "errors: " + aerr.Error() + " / " + berr.Error()
		}
		return ""
	case !bytes.Equal(a.ACL, b.ACL):
		return "the ACLs differ"
	case !bytes.Equal(a.DefaultACL, b.DefaultACL):
		return "the default ACLs differ"
	case a.System != b.System || a.IsDir != b.IsDir || a.Mode != b.Mode || a.Trivial != b.Trivial:
		return "system, kind of object, mode or the trivial mark differ"
	case a.UID != b.UID || a.GID != b.GID || a.HasOwner != b.HasOwner || a.HasGroup != b.HasGroup:
		return "the owners differ"
	case a.Level != b.Level || a.Report.String() != b.Report.String():
		return "level or report differ"
	}
	return ""
}

func errText(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}

// TestModeOnlyAndTheCache: a POSIX ACL without entries stands for the mode of
// its object, also when it comes as the four bytes of an empty attribute
// value and not as no value at all. Two files that differ in their mode must
// not share an answer. (They did: the second got the permissions of the
// first.)
func TestModeOnlyAndTheCache(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	for _, to := range allSystems {
		for _, raw := range [][]byte{nil, {}, {2, 0, 0, 0}} {
			for _, from := range []aclmap.System{aclmap.POSIX, aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer} {
				if from.Model == aclmap.NFS4ACL && len(raw) != 0 {
					// Four zero bytes would be an NFSv4 ACL without
					// entries, which is not a mode.
					continue
				}
				cached, err := aclmap.New(aclmap.Config{From: from, To: to, Resolver: w.table})
				if err != nil {
					t.Fatal(err)
				}
				fresh, err := aclmap.New(aclmap.Config{From: from, To: to, Resolver: w.table, CacheSize: -1})
				if err != nil {
					t.Fatal(err)
				}
				for _, isDir := range []bool{false, true} {
					for _, mode := range []uint32{0o666, 0o600, 0o640, 0o777, 0, 0o604, 0o1777, 0o1700} {
						src := aclmap.Source{ACL: raw, Mode: mode, UID: ownerUID, GID: ownerGID, IsDir: isDir}
						got, gotErr := cached.Translate(ctx, src)
						want, wantErr := fresh.Translate(ctx, src)
						if d := differ(got, gotErr, want, wantErr); d != "" {
							t.Fatalf("%v to %v, ACL % x, mode %04o, directory %v: with the cache and without: %s", from, to, raw, mode, isDir, d)
						}
						if gotErr != nil {
							t.Fatalf("%v to %v, mode %04o: %v", from, to, mode, gotErr)
						}
						sticky := uint32(0)
						if isDir {
							sticky = mode & 0o1000
						}
						if to.Model != aclmap.SecurityDescriptor && (got.Mode != mode&0o777|sticky || !got.Trivial) {
							t.Errorf("%v to %v, ACL % x, mode %04o, directory %v: the result has mode %04o, trivial %v", from, to, raw, mode, isDir, got.Mode, got.Trivial)
						}
					}
				}
			}
		}
	}
}

// TestCacheAgreesInSequence feeds one translator with a cache and one without
// the same run of sources, drawn from a small pool so that they meet again
// in every combination of ACL, mode, owner and kind of object. Whatever came
// before, both must answer alike.
func TestCacheAgreesInSequence(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	type shape struct {
		sys aclmap.System
		acl []byte
		def []byte
	}
	posixACL := mustPOSIX(t, sharedACL)
	ownerNamed := mustPOSIX(t, "user::rw-\nuser:1000:r--\ngroup::r--\ngroup:100:rw-\nmask::rw-\nother::---")
	nfs := mustNFS4(t, "A::OWNER@:rwatTcCy\nD:g:qa@example.com:wa\nA:g:eng@example.com:rwatcy\nA::EVERYONE@:rtcy")
	nfsOwner := mustNFS4(t, "A::alice@example.com:rwatTcCy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy")
	var flagged nfs4acl.ACL
	if err := nfs4acl.Decode(&flagged, nfs); err != nil {
		t.Fatal(err)
	}
	flagged.HasFlags = true
	nfs41, err := nfs4acl.Append(nil, &flagged)
	if err != nil {
		t.Fatal(err)
	}
	sd := sdSource(t, sdOf(w), false).ACL
	pool := []shape{
		{sys: aclmap.POSIX}, {sys: aclmap.POSIX, acl: []byte{2, 0, 0, 0}}, {sys: aclmap.POSIX, acl: posixACL},
		{sys: aclmap.POSIX, acl: ownerNamed}, {sys: aclmap.POSIX, acl: posixACL, def: posixACL}, {sys: aclmap.POSIX, def: posixACL},
		{sys: aclmap.POSIX, acl: []byte{2, 0, 0, 0}, def: []byte{2, 0, 0, 0}}, {sys: aclmap.POSIX, acl: []byte{1, 2, 3}},
		{sys: aclmap.NFSv4}, {sys: aclmap.NFSv4, acl: nfs}, {sys: aclmap.NFSv4, acl: nfsOwner}, {sys: aclmap.NFSv4, acl: []byte{0, 0, 0, 0}},
		{sys: aclmap.NFSv41, acl: nfs41}, {sys: aclmap.NFSv41},
		{sys: aclmap.LinuxNFSServer}, {sys: aclmap.LinuxNFSServer, acl: nfs}, {sys: aclmap.LinuxNFSServer, acl: nfsOwner},
		{sys: aclmap.SMB, acl: sd},
	}
	modes := []uint32{0o644, 0o600, 0o666, 0o1777, 0o2755, 0o4755, 0o640, 0}
	owners := [][2]uint32{{ownerUID, ownerGID}, {namedUID, groupA}, {ownerUID, groupA}}
	policies := []aclmap.Policy{{}, {SpecialBits: true}, {Compatible: true, Widen: aclmap.WidenImplicit | aclmap.WidenChildren}}
	for _, to := range allSystems {
		for _, policy := range policies {
			cached, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: w.table, Policy: policy})
			if err != nil {
				t.Fatal(err)
			}
			small, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: w.table, Policy: policy, CacheSize: 7})
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: w.table, Policy: policy, CacheSize: -1})
			if err != nil {
				t.Fatal(err)
			}
			rng := rand.New(rand.NewPCG(11, uint64(len(to.String()))))
			for i := range rounds(4000, 40000) {
				sh := pool[rng.IntN(len(pool))]
				own := owners[rng.IntN(len(owners))]
				src := aclmap.Source{System: sh.sys, ACL: sh.acl, DefaultACL: sh.def, IsDir: rng.IntN(2) == 0, Mode: modes[rng.IntN(len(modes))], UID: own[0], GID: own[1]}
				want, wantErr := fresh.Translate(ctx, src)
				for name, tr := range map[string]*aclmap.Translator{"the cache": cached, "a small cache": small} {
					got, gotErr := tr.Translate(ctx, src)
					if d := differ(got, gotErr, want, wantErr); d != "" {
						t.Fatalf("step %d, %v to %v, policy %+v: with %s and without: %s\nsource: %+v", i, sh.sys, to, policy, name, d, src)
					}
				}
			}
		}
	}
}

// TestPassThroughSticky: an NFSv4 ACL that goes to an NFSv4 server as it is
// still gets the right mode and the right trivial mark, also in the form a
// sticky directory has, where others may add but not remove. (The mode came
// out as 1755 for what 1777 is written as.)
func TestPassThroughSticky(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	for _, mode := range []uint32{0o1777, 0o1775, 0o1770, 0o1755, 0o1700, 0o777, 0o750} {
		there, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.NFSv4, Resolver: w.table})
		if err != nil {
			t.Fatal(err)
		}
		first, err := there.Translate(ctx, aclmap.Source{IsDir: true, Mode: mode, UID: ownerUID, GID: ownerGID})
		if err != nil {
			t.Fatal(err)
		}
		if first.Mode != mode || !first.Trivial {
			t.Fatalf("mode %04o to NFSv4: mode %04o, trivial %v", mode, first.Mode, first.Trivial)
		}
		for _, to := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41} {
			again, err := aclmap.New(aclmap.Config{From: aclmap.NFSv4, To: to, Resolver: w.table})
			if err != nil {
				t.Fatal(err)
			}
			res, err := again.Translate(ctx, aclmap.Source{ACL: first.ACL, IsDir: true, Mode: mode, UID: ownerUID, GID: ownerGID})
			if err != nil {
				t.Fatal(err)
			}
			if res.Mode != mode || !res.Trivial || res.Level != aclmap.Lossless {
				text, _ := resultText(&res)
				t.Errorf("what mode %04o is written as, passed on to %v: mode %04o, trivial %v, level %v\n%s", mode, to, res.Mode, res.Trivial, res.Level, text)
			}
		}
	}
}

func sdOf(w *world) *ntsd.SD {
	sd := w.randomSD(rand.New(rand.NewPCG(7, 7)), false, false)
	return &sd
}

// panicking is a resolver that panics on its first call.
type panicking struct {
	inner aclmap.Resolver
	calls *atomic.Int32
}

func (p panicking) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	if p.calls.Add(1) == 1 {
		panic("the resolver fell over")
	}
	return p.inner.Resolve(ctx, to, in, out)
}

// slow is a resolver that waits until it is told to go on.
type slow struct {
	inner   aclmap.Resolver
	entered chan<- struct{}
	release <-chan struct{}
}

func (s slow) Resolve(ctx context.Context, to aclmap.Namespace, in []aclmap.Principal, out []aclmap.Mapping) error {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.release
	return s.inner.Resolve(ctx, to, in, out)
}

// TestCacheAndSharedNames: two files with the same ACL are not the same
// source when the ACL names somebody, because a user or group of the ACL that
// arrives under the name of the owner or the owning group stops the
// translation, and who that is differs from file to file (rules T1, I9, H6).
// (The owner was left out of the key unless the ACL named it by id. The second
// file then got the answer of the first: an ACL in which the shared name gave
// the members of its owning group what was meant for the other group.)
func TestCacheAndSharedNames(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	groups := alias{inner: w.table, from: w.forms(aclmap.GID(groupA)), as: w.forms(aclmap.GID(ownerGID))}
	users := alias{inner: w.table, from: w.forms(aclmap.UID(namedUID)), as: w.forms(aclmap.UID(ownerUID))}

	t.Run("the case that was wider", func(t *testing.T) {
		acl := mustPOSIX(t, "user::rwx\ngroup::r-x\ngroup:2001:rwx\nmask::rwx\nother::---")
		for _, to := range []aclmap.System{aclmap.NFSv4, aclmap.NFSv41, aclmap.LinuxNFSServer} {
			for _, order := range [][2]uint32{{groupB, ownerGID}, {ownerGID, groupB}} {
				tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: to, Resolver: groups})
				if err != nil {
					t.Fatal(err)
				}
				for _, gid := range order {
					_, err := tr.Translate(ctx, aclmap.Source{ACL: acl, Mode: 0o770, UID: ownerUID, GID: gid})
					// The group 2001 arrives under the name of the group
					// 100. A file that the group 100 owns cannot have both.
					if clash := gid == ownerGID; clash != errors.Is(err, aclmap.ErrUnmappable) {
						t.Errorf("to %v, owning groups in the order %v, group %d: %v", to, order, gid, err)
					}
				}
			}
		}
	})

	type shape struct {
		sys aclmap.System
		acl []byte
		def []byte
	}
	named := mustPOSIX(t, sharedACL)
	plain := mustPOSIX(t, "user::rw-\ngroup::r--\nother::---")
	pool := []shape{
		{sys: aclmap.POSIX}, {sys: aclmap.POSIX, acl: plain}, {sys: aclmap.POSIX, acl: named},
		{sys: aclmap.POSIX, acl: plain, def: named}, {sys: aclmap.POSIX, acl: named, def: named},
		{sys: aclmap.POSIX, acl: mustPOSIX(t, "user::rw-\nuser:1001:rw-\ngroup::r--\nmask::rw-\nother::---")},
		{sys: aclmap.NFSv4}, {sys: aclmap.NFSv41},
		{sys: aclmap.NFSv4, acl: mustNFS4(t, "A::OWNER@:rwatTcCy\nA:g:eng@example.com:rwatcy\nA::bob@example.com:rtcy\nA::EVERYONE@:rtcy")},
		{sys: aclmap.LinuxNFSServer}, {sys: aclmap.LinuxNFSServer, acl: mustNFS4(t, "A::OWNER@:rwatTcCy\nA:g:eng@example.com:rtcy\nA::GROUP@:rtcy\nA::EVERYONE@:tcy")},
		{sys: aclmap.SMB, acl: sdSource(t, sdOf(w), false).ACL},
	}
	owners := [][2]uint32{{ownerUID, ownerGID}, {ownerUID, groupB}, {strangerUID, ownerGID}, {strangerUID, groupB}, {namedUID, groupA}}
	differed := false
	for name, resolver := range map[string]aclmap.Resolver{"two groups, one name": groups, "two users, one name": users, "every name its own": w.table} {
		for _, to := range allSystems {
			cached, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: resolver})
			if err != nil {
				t.Fatal(err)
			}
			fresh, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to, Resolver: resolver, CacheSize: -1})
			if err != nil {
				t.Fatal(err)
			}
			rng := rand.New(rand.NewPCG(13, uint64(len(name)+len(to.String()))))
			for i := range rounds(3000, 30000) {
				sh := pool[rng.IntN(len(pool))]
				own := owners[rng.IntN(len(owners))]
				src := aclmap.Source{System: sh.sys, ACL: sh.acl, DefaultACL: sh.def, IsDir: sh.def != nil || rng.IntN(2) == 0, Mode: 0o664, UID: own[0], GID: own[1]}
				want, wantErr := fresh.Translate(ctx, src)
				got, gotErr := cached.Translate(ctx, src)
				if d := differ(got, gotErr, want, wantErr); d != "" {
					t.Fatalf("%s, step %d, %v to %v: with the cache and without: %s\nsource: %+v", name, i, sh.sys, to, d, src)
				}
				// The test is worth something only if the owner decides
				// somewhere.
				if name != "every name its own" && errors.Is(wantErr, aclmap.ErrUnmappable) {
					differed = true
				}
			}
		}
	}
	if !differed {
		t.Error("no source was refused for a shared name: the test does not reach the case it is for")
	}
}

// TestCacheAndAPanickingResolver: a resolver that panics takes its caller
// down and nobody else. (The entry stayed locked, and every later call for
// the same ACL waited for ever.)
func TestCacheAndAPanickingResolver(t *testing.T) {
	w := newWorld(t)
	var calls atomic.Int32
	tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.NFSv4, Resolver: panicking{inner: w.table, calls: &calls}})
	if err != nil {
		t.Fatal(err)
	}
	src := aclmap.Source{ACL: mustPOSIX(t, sharedACL), UID: ownerUID, GID: ownerGID}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic of the resolver did not reach the caller")
			}
		}()
		_, _ = tr.Translate(context.Background(), src)
	}()
	done := make(chan error, 1)
	go func() {
		_, err := tr.Translate(context.Background(), src)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the call after the panic: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the call after the panic never returned")
	}
	if st := tr.Stats(); st.Entries != 1 {
		t.Errorf("stats %+v", st)
	}
}

// TestCacheWaiterAndItsContext: a call that waits for another call's answer
// to the same ACL stops waiting when its own context ends, and the answer is
// there for whoever asks next (rule H3). (It waited for as long as the other
// call's resolver took.)
func TestCacheWaiterAndItsContext(t *testing.T) {
	w := newWorld(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.NFSv4, Resolver: slow{inner: w.table, entered: entered, release: release}})
	if err != nil {
		t.Fatal(err)
	}
	src := aclmap.Source{ACL: mustPOSIX(t, sharedACL), UID: ownerUID, GID: ownerGID}
	first := make(chan error, 1)
	go func() {
		_, err := tr.Translate(context.Background(), src)
		first <- err
	}()
	<-entered // the first call is inside the resolver now

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	waited := make(chan error, 1)
	go func() {
		_, err := tr.Translate(ctx, src)
		waited <- err
	}()
	select {
	case err := <-waited:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("the waiting call: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting call outlived its context")
	}

	close(release)
	if err := <-first; err != nil {
		t.Fatalf("the first call: %v", err)
	}
	if _, err := tr.Translate(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	if st := tr.Stats(); st.Misses != 1 || st.Hits != 1 || st.Entries != 1 {
		t.Errorf("one translation was to serve both: %+v", st)
	}
}

// largestACLs returns the longest lists that fit into the 64 KiB a file
// system or a bucket hands over: an NFSv4 ACL and a descriptor of some
// thousand entries, every principal with an allow and a deny of its own.
func largestACLs(t testing.TB) map[string]aclmap.Source {
	t.Helper()
	var l nfs4acl.ACL
	for i := range 3270 {
		e := nfs4acl.ACE{Type: nfs4acl.Allow, Who: strconv.Itoa(5000 + i/2), Mask: nfs4acl.ReadData | nfs4acl.Execute, Flags: nfs4acl.FileInherit | nfs4acl.DirectoryInherit}
		if i%2 == 1 {
			e.Type, e.Mask = nfs4acl.Deny, nfs4acl.WriteData
		}
		if i%4 >= 2 {
			e.Flags |= nfs4acl.IdentifierGroup
		}
		l.ACEs = append(l.ACEs, e)
	}
	nfs, err := nfs4acl.Append(nil, &l)
	if err != nil {
		t.Fatal(err)
	}
	sid := func(text string) ntsd.SID {
		s, err := ntsd.ParseSID(text)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sd := ntsd.SD{Control: ntsd.SelfRelative | ntsd.DACLPresent, Owner: sid("S-1-22-1-1000"), Group: sid("S-1-22-2-100")}
	for i := range 2700 {
		e := ntsd.ACE{Type: ntsd.AccessAllowed, SID: sid("S-1-22-" + strconv.Itoa(1+i%2) + "-" + strconv.Itoa(5000+i/2)), Mask: ntsd.FileGenericRead, Flags: ntsd.ObjectInherit | ntsd.ContainerInherit}
		if i%3 == 2 {
			e.Type, e.Mask = ntsd.AccessDenied, ntsd.WriteData
		}
		sd.DACL.ACEs = append(sd.DACL.ACEs, e)
	}
	smb, err := ntsd.Append(nil, &sd)
	if err != nil {
		t.Fatal(err)
	}
	if len(nfs) < 60<<10 || len(smb) < 60<<10 {
		t.Fatalf("%d and %d bytes: not the largest", len(nfs), len(smb))
	}
	return map[string]aclmap.Source{
		"an NFSv4 ACL":          {System: aclmap.NFSv4, ACL: nfs, IsDir: true, Mode: 0o770, UID: ownerUID, GID: ownerGID},
		"a security descriptor": {System: aclmap.SMB, ACL: smb, IsDir: true},
	}
}

// TestLargestACLs: the largest ACL a server or a bucket can hand over is
// translated in a time that grows with the square of its length and no
// faster, and the translation stops when the context of its caller ends.
// (Reading the list for each of its principals looked every principal up
// anew, which made it the cube: 64 KiB kept one call busy for ten seconds,
// whatever its context said.)
func TestLargestACLs(t *testing.T) {
	for name, src := range largestACLs(t) {
		for _, to := range []aclmap.System{aclmap.POSIX, aclmap.LinuxNFSServer} {
			tr, err := aclmap.New(aclmap.Config{From: aclmap.AnySystem, To: to})
			if err != nil {
				t.Fatal(err)
			}
			ended, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := tr.Translate(ended, src); !errors.Is(err, context.Canceled) {
				t.Errorf("%s to %v with a context that has ended: %v", name, to, err)
			}
			// The call that was cut short is no answer about the ACL.
			done := make(chan error, 1)
			go func() {
				_, err := tr.Translate(context.Background(), src)
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil && !errors.Is(err, aclmap.ErrTooLarge) && !errors.Is(err, aclmap.ErrUnmappable) {
					t.Errorf("%s to %v: %v", name, to, err)
				}
			case <-time.After(2 * time.Minute):
				t.Fatalf("%s to %v: no answer after two minutes", name, to)
			}
		}
	}
}

// TestLargestACLsGrowth measures the growth: four times the entries may take
// sixteen times as long, not sixty-four. It is a measurement and can be
// disturbed, so it belongs to the long run.
func TestLargestACLsGrowth(t *testing.T) {
	if !full() {
		t.Skip("set ACLMAP_FULL=1 to run it")
	}
	tr, err := aclmap.New(aclmap.Config{From: aclmap.NFSv4, To: aclmap.POSIX, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	timeOf := func(entries int) time.Duration {
		var l nfs4acl.ACL
		for i := range entries {
			e := nfs4acl.ACE{Type: nfs4acl.Allow, Who: strconv.Itoa(5000 + i/2), Mask: nfs4acl.ReadData | nfs4acl.Execute, Flags: nfs4acl.FileInherit | nfs4acl.DirectoryInherit}
			if i%2 == 1 {
				e.Type, e.Mask = nfs4acl.Deny, nfs4acl.WriteData
			}
			if i%4 >= 2 {
				e.Flags |= nfs4acl.IdentifierGroup
			}
			l.ACEs = append(l.ACEs, e)
		}
		raw, err := nfs4acl.Append(nil, &l)
		if err != nil {
			t.Fatal(err)
		}
		best := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			if _, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw, IsDir: true, Mode: 0o770, UID: ownerUID, GID: ownerGID}); err != nil {
				t.Fatal(err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	small, large := timeOf(800), timeOf(3200)
	t.Logf("800 entries: %v, 3200 entries: %v, %.1f times as long", small, large, float64(large)/float64(small))
	if large > 40*small {
		t.Errorf("four times the entries took %.0f times as long", float64(large)/float64(small))
	}
}

// TestGenericRightsOfEveryAllowingType: a descriptor that goes to another SMB
// server is rewritten where an entry allows by generic rights for the object
// itself, because that server would turn them into file rights the entry did
// not give at the source (T9, N2). That holds for every type of entry that
// allows, and not for the plain allow alone. (An allow under a condition went
// across as it was, and the result was called lossless.)
func TestGenericRightsOfEveryAllowingType(t *testing.T) {
	w := newWorld(t)
	owner, group, bob := w.sids[aclmap.UID(ownerUID)], w.sids[aclmap.GID(ownerGID)], w.sids[aclmap.UID(namedUID)]
	// What follows the mask in an entry for a kind of object: four bytes
	// of flags that announce no GUID, and the SID.
	object, err := bob.AppendBinary([]byte{0, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	const generic = ntsd.GenericAll | ntsd.GenericRead | 0x40000000 | 0x20000000
	tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.SMB, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		typ    uint8
		data   []byte
		allows bool
		quiet  bool // decides nothing in a DACL, and nothing is said of it
	}{
		{"allow", ntsd.AccessAllowed, nil, true, false},
		{"compound allow", ntsd.AccessAllowedCompound, object, true, false},
		{"allow for a kind of object", ntsd.AccessAllowedObject, object, true, false},
		{"allow under a condition", ntsd.AccessAllowedCallback, []byte("artx"), true, false},
		{"allow under a condition for a kind of object", ntsd.AccessAllowedCallbackObject, object, true, false},
		{"deny", ntsd.AccessDenied, nil, false, false},
		{"deny for a kind of object", ntsd.AccessDeniedObject, object, false, false},
		{"deny under a condition", ntsd.AccessDeniedCallback, []byte("artx"), false, false},
		{"deny under a condition for a kind of object", ntsd.AccessDeniedCallbackObject, object, false, false},
		{"a type nobody knows", 0x30, object, false, false},
		{"audit", ntsd.SystemAudit, nil, false, true},
	} {
		for _, flags := range []uint8{0, ntsd.ObjectInherit | ntsd.ContainerInherit} {
			e := ntsd.ACE{Type: c.typ, Flags: flags, Mask: ntsd.GenericAll, Data: c.data}
			if ntsd.HasSID(c.typ) {
				e.SID = bob
			}
			sd := ntsd.SD{Control: ntsd.SelfRelative | ntsd.DACLPresent | ntsd.DACLProtected, Owner: owner, Group: group}
			sd.DACL.ACEs = []ntsd.ACE{{Type: ntsd.AccessAllowed, Mask: ntsd.FileAllAccess, SID: owner}, e}
			raw, err := ntsd.Append(nil, &sd)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw, IsDir: flags != 0})
			if err != nil {
				t.Errorf("%s, flags %#x: %v", c.name, flags, err)
				continue
			}
			var out ntsd.SD
			if err := ntsd.Decode(&out, res.ACL); err != nil {
				t.Fatal(err)
			}
			itself, heirs := false, false
			for _, o := range out.DACL.ACEs {
				if o.Type != c.typ || o.Mask&generic == 0 {
					continue
				}
				if o.Flags&ntsd.InheritOnly == 0 {
					itself = true
				} else {
					heirs = true
				}
			}
			said := res.Report.Has(aclmap.GenericRightsUnmapped)
			switch {
			case c.quiet:
				if !bytes.Equal(res.ACL, raw) || said || res.Level != aclmap.Lossless {
					t.Errorf("%s, flags %#x: level %v, %v", c.name, flags, res.Level, res.Report)
				}
			case c.allows:
				if itself {
					t.Errorf("%s, flags %#x: generic rights for the object itself go to the other server as they are, level %v, %v", c.name, flags, res.Level, res.Report)
				}
				if heirs != (flags != 0) {
					t.Errorf("%s, flags %#x: what new objects inherit: kept %v", c.name, flags, heirs)
				}
				if !said || res.Level != aclmap.Conservative {
					t.Errorf("%s, flags %#x: level %v, %v", c.name, flags, res.Level, res.Report)
				}
			default:
				// A deny goes across as it is: the other server refuses
				// more by it, never less. The report says so.
				if !bytes.Equal(res.ACL, raw) || !said || res.Level != aclmap.Conservative {
					t.Errorf("%s, flags %#x: level %v, %v", c.name, flags, res.Level, res.Report)
				}
			}
		}
	}
}

// TestCreatorEntryWithoutFlags: an entry for CREATOR OWNER or CREATOR GROUP
// that nothing inherits says nothing: nobody is the creator of what exists.
// (On a file it was refused, with a message about an inheritance flag the
// entry does not have.) With a flag on a file it is refused like any other
// entry for new objects.
func TestCreatorEntryWithoutFlags(t *testing.T) {
	w := newWorld(t)
	const head = "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513D:P(A;;FA;;;S-1-5-21-1-2-3-1000)"
	for _, to := range allSystems {
		tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: to, Resolver: w.table, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		for _, isDir := range []bool{false, true} {
			plain, err := tr.Translate(context.Background(), aclmap.Source{ACL: mustSDDL(t, head+"(A;;FR;;;WD)"), IsDir: isDir})
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range []string{"(A;;FA;;;CO)", "(D;;FA;;;CO)", "(A;;FA;;;CG)", "(A;NP;FA;;;CO)", "(A;IO;FA;;;CO)"} {
				res, err := tr.Translate(context.Background(), aclmap.Source{ACL: mustSDDL(t, head+entry+"(A;;FR;;;WD)"), IsDir: isDir})
				if err != nil {
					t.Errorf("to %v, directory %v, %s: %v", to, isDir, entry, err)
					continue
				}
				if to.Model == aclmap.SecurityDescriptor {
					continue // it goes across as it is
				}
				if d := differ(plain, nil, res, nil); d != "" {
					t.Errorf("to %v, directory %v, %s: not what the descriptor gives without the entry: %s", to, isDir, entry, d)
				}
			}
		}
		if to.Model == aclmap.SecurityDescriptor {
			continue
		}
		_, err = tr.Translate(context.Background(), aclmap.Source{ACL: mustSDDL(t, head+"(A;OICI;FA;;;CO)(A;;FR;;;WD)")})
		if !errors.Is(err, aclmap.ErrInvalid) {
			t.Errorf("to %v: an entry for new objects on a file: %v", to, err)
		}
	}
}

// TestCacheAndTheModeOfAServerSource: rule H6. For a source read from a Linux
// NFS server the permission bits of the mode are part of the ACL: the group
// bits are the mask of the POSIX ACL behind it, and with an empty mask Linux
// does not read that ACL at all (K4). Two files with one ACL and two modes
// are two sources, and the cache has to keep them apart. No test failed
// without the mode in the key.
func TestCacheAndTheModeOfAServerSource(t *testing.T) {
	w := newWorld(t)
	shown, err := mustTr(t, aclmap.POSIX, aclmap.LinuxNFSServer, w.table, -1).Translate(context.Background(), aclmap.Source{
		Mode: 0o604, UID: ownerUID, GID: ownerGID,
		ACL: mustPOSIX(t, "user::rw-\nuser:1001:---\ngroup::---\nmask::---\nother::r--"),
	})
	if err != nil {
		t.Fatal(err)
	}
	first := aclmap.Source{ACL: shown.ACL, Mode: 0o604, UID: ownerUID, GID: ownerGID}
	second := first
	second.Mode = 0o644
	for _, to := range allSystems {
		plain := mustTr(t, aclmap.LinuxNFSServer, to, w.table, -1)
		want1, werr1 := plain.Translate(context.Background(), first)
		want2, werr2 := plain.Translate(context.Background(), second)
		if to.Model == aclmap.POSIXACL && differ(want1, werr1, want2, werr2) == "" {
			t.Errorf("to %v: the two modes give one result, and the test shows nothing", to)
		}
		for _, order := range [][2]aclmap.Source{{first, second}, {second, first}} {
			cached := mustTr(t, aclmap.LinuxNFSServer, to, w.table, 0)
			for _, src := range order {
				want, werr := want1, werr1
				if src.Mode == second.Mode {
					want, werr = want2, werr2
				}
				got, gerr := cached.Translate(context.Background(), src)
				if d := differ(want, werr, got, gerr); d != "" {
					t.Errorf("to %v, mode %04o after mode %04o, with the cache: %s", to, src.Mode, order[0].Mode, d)
				}
			}
		}
	}
}

// mustTr makes a translator between two systems.
func mustTr(t testing.TB, from, to aclmap.System, ids aclmap.Resolver, cache int) *aclmap.Translator {
	t.Helper()
	tr, err := aclmap.New(aclmap.Config{From: from, To: to, Resolver: ids, CacheSize: cache})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// A deadline of the resolver's own is not the caller giving up (I3). An
// identity service that takes too long ends its question with a deadline
// error of its own, and the copy must count that as a service that could
// not be asked and not as a copy that was called off.
func TestDeadlineOfTheResolver(t *testing.T) {
	access, _, err := posixacl.Parse("user::rw-,group::r--,other::---")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := posixacl.Append(nil, &access)
	if err != nil {
		t.Fatal(err)
	}
	src := aclmap.Source{ACL: raw, UID: 1000, GID: 100}
	slow := fmt.Errorf("identity service: no answer in five seconds: %w", context.DeadlineExceeded)
	translate := func(ctx context.Context, fail func(context.Context) error) error {
		ids := idmap.Func(func(ctx context.Context, _ aclmap.Namespace, _ aclmap.Principal) (aclmap.Principal, bool, error) {
			return aclmap.Principal{}, false, fail(ctx)
		})
		tr, err := aclmap.New(aclmap.Config{From: aclmap.POSIX, To: aclmap.SMB, Resolver: ids, CacheSize: -1})
		if err != nil {
			t.Fatal(err)
		}
		_, err = tr.Translate(ctx, src)
		return err
	}
	name := func(err error) string {
		var tally aclmap.Tally
		tally.Add(aclmap.Result{}, err)
		for k := range tally.Counts().Failures {
			return k
		}
		return ""
	}

	// The caller is still waiting: the service could not be asked. The
	// cause stays in the error.
	err = translate(context.Background(), func(context.Context) error { return slow })
	if !errors.Is(err, aclmap.ErrUnavailable) || !errors.Is(err, slow) || name(err) != "unavailable" {
		t.Errorf("a deadline of the resolver: %v, counted as %q", err, name(err))
	}

	// The caller gave up: the context error comes back as it is.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	err = translate(ended, func(ctx context.Context) error { return ctx.Err() })
	if !errors.Is(err, context.Canceled) || errors.Is(err, aclmap.ErrUnavailable) || name(err) != "canceled" {
		t.Errorf("a context that has ended: %v, counted as %q", err, name(err))
	}
}

// Each list of a descriptor gets the request that goes with its own mark of
// inheritance and no other (N14): the entries for access and the entries
// for auditing are marked apart.
func TestInheritedMarkOfEachList(t *testing.T) {
	tr, err := aclmap.New(aclmap.Config{From: aclmap.SMB, To: aclmap.SMB, CacheSize: -1})
	if err != nil {
		t.Fatal(err)
	}
	const owner = "O:S-1-5-21-1-2-3-1000G:S-1-5-21-1-2-3-513"
	for _, c := range []struct{ source, want string }{
		{"D:(A;;FA;;;WD)S:(AU;SAFA;FA;;;WD)", "D:(A;;FA;;;WD)S:(AU;SAFA;FA;;;WD)"},
		{"D:AI(A;;FA;;;WD)S:(AU;SAFA;FA;;;WD)", "D:ARAI(A;;FA;;;WD)S:(AU;SAFA;FA;;;WD)"},
		{"D:(A;;FA;;;WD)S:AI(AU;SAFA;FA;;;WD)", "D:(A;;FA;;;WD)S:ARAI(AU;SAFA;FA;;;WD)"},
		{"D:AI(A;;FA;;;WD)S:AI(AU;SAFA;FA;;;WD)", "D:ARAI(A;;FA;;;WD)S:ARAI(AU;SAFA;FA;;;WD)"},
		{"D:PAI(A;;FA;;;WD)", "D:PARAI(A;;FA;;;WD)"},
	} {
		sd, err := ntsd.ParseSDDL(owner + c.source)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ntsd.Append(nil, &sd)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.Translate(context.Background(), aclmap.Source{ACL: raw})
		if err != nil {
			t.Fatal(err)
		}
		out := decodeSD(t, res.ACL)
		got, err := out.SDDL()
		if err != nil {
			t.Fatal(err)
		}
		if got != owner+c.want {
			t.Errorf("%s came out as\n%s, want\n%s", c.source, got, owner+c.want)
		}
		// The two requests are the whole difference.
		if rest := out.Control &^ (ntsd.DACLAutoInheritReq | ntsd.SACLAutoInheritReq); rest != sd.Control {
			t.Errorf("%s: control bits %#x became %#x", c.source, sd.Control, out.Control)
		}
	}
}
