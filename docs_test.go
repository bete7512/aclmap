package aclmap_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The documents name the API: aclmap.New, linuxfs.Probe, Result.Mode. This
// test reads them and checks that every such name exists, so that a change
// to the API cannot leave the documents behind.

// documented are the files that are read. docs/rules.md is not part of the
// repository and is read where it exists.
var documented = []string{
	"README.md", "CONTRIBUTING.md", "docs/guide.md", "docs/architecture.md", "docs/translation.md", "docs/rules.md", "testdata/cases.md",
}

// packages maps the name a package is written with to its directory.
var packages = map[string]string{
	"aclmap": ".", "posixacl": "posixacl", "nfs4acl": "nfs4acl", "ntsd": "ntsd", "idmap": "idmap",
	"linuxfs": "linuxfs", "objmeta": "objmeta", "aclmaptest": "aclmaptest", "examples": "examples",
	"sidmapresolver": "sidmapresolver",
}

// exported is what one package declares: its exported names, and for every
// exported type its exported fields and methods.
type exported struct {
	names   map[string]bool
	members map[string]map[string]bool
}

func exportsOf(t *testing.T, dir string) exported {
	t.Helper()
	e := exported{names: map[string]bool{}, members: map[string]map[string]bool{}}
	member := func(typ, name string) {
		if !ast.IsExported(typ) || !ast.IsExported(name) {
			return
		}
		if e.members[typ] == nil {
			e.members[typ] = map[string]bool{}
		}
		e.members[typ][name] = true
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		// Every file is read whatever system it is for: the documents
		// describe the Linux endpoint on any machine.
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					e.names[d.Name.Name] = true
					continue
				}
				recv := d.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				if id, ok := recv.(*ast.Ident); ok {
					member(id.Name, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.ValueSpec:
						for _, n := range s.Names {
							e.names[n.Name] = true
						}
					case *ast.TypeSpec:
						e.names[s.Name.Name] = true
						switch typ := s.Type.(type) {
						case *ast.StructType:
							for _, field := range typ.Fields.List {
								for _, n := range field.Names {
									member(s.Name.Name, n.Name)
								}
							}
						case *ast.InterfaceType:
							for _, m := range typ.Methods.List {
								for _, n := range m.Names {
									member(s.Name.Name, n.Name)
								}
							}
						}
					}
				}
			}
		}
	}
	return e
}

var (
	qualified = regexp.MustCompile(`\b([a-z][a-z0-9]*)\.([A-Z][A-Za-z0-9_]*)(?:\.([A-Z][A-Za-z0-9_]*))?`)
	member    = regexp.MustCompile("`([A-Z][A-Za-z0-9]*)\\.([A-Z][A-Za-z0-9_]*)(?:\\(\\))?`")
)

func TestDocumentsNameWhatExists(t *testing.T) {
	all := map[string]exported{}
	for pkg, dir := range packages {
		all[pkg] = exportsOf(t, dir)
	}
	// A type and its members, whichever package has the type.
	members := map[string]map[string]bool{}
	for _, e := range all {
		for typ, m := range e.members {
			if members[typ] == nil {
				members[typ] = map[string]bool{}
			}
			for name := range m {
				members[typ][name] = true
			}
		}
	}
	isType := func(name string) bool {
		for _, e := range all {
			if e.names[name] && e.members[name] != nil {
				return true
			}
		}
		return false
	}

	read := 0
	for _, name := range documented {
		data, err := os.ReadFile(name)
		if os.IsNotExist(err) && name == "docs/rules.md" {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		read++
		missing := map[string]bool{}
		for n, line := range strings.Split(string(data), "\n") {
			for _, m := range qualified.FindAllStringSubmatch(line, -1) {
				e, ok := all[m[1]]
				if !ok {
					continue // os.Open, fmt.Println, example.com
				}
				switch {
				case !e.names[m[2]]:
					missing[m[1]+"."+m[2]] = true
					t.Errorf("%s:%d: %s.%s does not exist", name, n+1, m[1], m[2])
				case m[3] != "" && e.members[m[2]] != nil && !e.members[m[2]][m[3]]:
					t.Errorf("%s:%d: %s.%s has no %s", name, n+1, m[1], m[2], m[3])
				}
			}
			for _, m := range member.FindAllStringSubmatch(line, -1) {
				if isType(m[1]) && !members[m[1]][m[2]] {
					t.Errorf("%s:%d: %s has no field or method %s", name, n+1, m[1], m[2])
				}
			}
		}
	}
	if read < 4 {
		t.Errorf("only %d documents were read", read)
	}

	// The other way round, for the package a mover starts with: what the
	// root package and the two I/O packages export is mentioned somewhere.
	var text strings.Builder
	for _, name := range documented {
		data, _ := os.ReadFile(name)
		text.Write(data)
	}
	docs := text.String()
	var unmentioned []string
	for _, pkg := range []string{"linuxfs", "objmeta"} {
		for name := range all[pkg].names {
			if ast.IsExported(name) && !strings.Contains(docs, name) {
				unmentioned = append(unmentioned, pkg+"."+name)
			}
		}
	}
	sort.Strings(unmentioned)
	if len(unmentioned) > 0 {
		t.Logf("exported and not mentioned in any document: %s", strings.Join(unmentioned, ", "))
	}
}

// TestNothingBehindTheCallersBack checks what a mover that embeds the library
// is promised (rules H3, L1, L6, O6 and B2): no package starts a goroutine or
// runs a program, every package imports the standard library and this module
// and nothing else, only the Linux endpoint and the examples touch the
// operating system, and the endpoint takes descriptors and never a name.
//
// One package is the exception to one of these, and it is there for that:
// sidmapresolver imports sidmap, which asks the identity service of the
// host. It does no I/O of its own, and no other package imports sidmap, so a
// program that does not import sidmapresolver has none of it.
// systemPackages are the packages of the standard library that reach files,
// the network or the kernel.
var systemPackages = []string{"os", "os/exec", "os/signal", "syscall", "unsafe", "net", "net/http", "io/fs", "path/filepath", "plugin"}

func TestNothingBehindTheCallersBack(t *testing.T) {
	const module = "github.com/bete7512/aclmap"
	const sidmap = "github.com/bete7512/sidmap"
	fset := token.NewFileSet()
	checked := 0
	// Every directory with Go files is a package this test knows.
	dirs, err := filepath.Glob("*/*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range dirs {
		dir := filepath.Dir(file)
		if _, ok := packages[dir]; !ok && dir != "testdata" && dir != "research_notes" {
			t.Errorf("%s: a package the tests do not know: add it to packages", dir)
		}
	}
	for pkg, dir := range packages {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			checked++
			for _, imp := range f.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				std := !strings.Contains(strings.SplitN(path, "/", 2)[0], ".")
				// sidmap is the one module beside this one, for the package
				// that adapts it and for the examples that show its use.
				if !std && path != module && !strings.HasPrefix(path, module+"/") && !((pkg == "sidmapresolver" || pkg == "examples") && path == sidmap) {
					t.Errorf("%s imports %s", name, path)
				}
				// The package that asks a host is nothing the others rest on.
				if path == module+"/sidmapresolver" && pkg != "examples" {
					t.Errorf("%s imports sidmapresolver: only a program that asks a host does, and the examples", name)
				}
				if path == "os/exec" {
					t.Errorf("%s imports os/exec: no package runs a program", name)
				}
				if slices.Contains(systemPackages, path) && pkg != "linuxfs" && pkg != "examples" {
					t.Errorf("%s imports %s: only linuxfs and examples do I/O", name, path)
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if g, ok := n.(*ast.GoStmt); ok {
					t.Errorf("%s: a goroutine is started", fset.Position(g.Pos()))
				}
				return true
			})
			if pkg != "linuxfs" {
				continue
			}
			// A Mount is reached by descriptor only. A Plan is the one
			// type that takes paths (L13, L14).
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || !fn.Name.IsExported() {
					continue
				}
				ofPlan := false
				if fn.Recv != nil && len(fn.Recv.List) == 1 {
					recv := fn.Recv.List[0].Type
					if star, ok := recv.(*ast.StarExpr); ok {
						recv = star.X
					}
					if id, ok := recv.(*ast.Ident); ok && id.Name == "Plan" {
						ofPlan = true
					}
				}
				for _, p := range fn.Type.Params.List {
					if id, ok := p.Type.(*ast.Ident); ok && id.Name == "string" && !ofPlan {
						t.Errorf("%s: %s takes a string; only a Plan takes paths", fset.Position(fn.Pos()), fn.Name.Name)
					}
				}
			}
		}
	}
	if checked < 15 {
		t.Errorf("only %d files were read", checked)
	}
}
