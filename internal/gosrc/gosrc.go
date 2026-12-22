// Package gosrc reads the Go source of a program TinyGo compiles, for what its IR does not describe: the types of a
// function the program only declares, such as a kfunc, whose IR declaration TinyGo gives no debug info, the types of the
// pointers it reads fields through, which TinyGo describes only for variables, and the directives TinyGo ignores.
package gosrc

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Program is a Go program's type-checked packages.
type Program struct {
	fset  *token.FileSet
	root  *types.Package
	pkgs  map[string]*types.Package // by import path
	files []*ast.File               // of the program's own package and those of modules, not the standard library's
	reads map[position][]types.Type // Pointees of each field selector in files, by its field name's position
}

// position is a position in a source file, as debug info gives one.
type position struct {
	file         string
	line, column int
}

// Load type-checks the package that pattern names, from dir, and the packages it imports, as TinyGo builds them:
// with the variables env sets, such as GOOS, GOARCH, and TinyGo's GOROOT, and the build tags tags.
func Load(ctx context.Context, dir, pattern string, env, tags []string) (*Program, error) {
	cfg := &packages.Config{
		Context: ctx,
		Fset:    token.NewFileSet(),
		// Syntax and type information for every package type-checks the imported ones from source too, as TinyGo
		// does: export data would come from the gc compiler, which rejects a function without a body.
		Mode: packages.NeedName | packages.NeedImports | packages.NeedDeps | packages.NeedTypes |
			packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedModule,
		Dir:        dir,
		Env:        append(append(os.Environ(), "CGO_ENABLED=0"), env...),
		BuildFlags: []string{"-tags=" + strings.Join(tags, ",")},
	}
	roots, err := packages.Load(cfg, pattern)
	if err != nil {
		return nil, fmt.Errorf("loading %s: %w", pattern, err)
	}
	if len(roots) != 1 {
		return nil, fmt.Errorf("loading %s: %d packages, want 1", pattern, len(roots))
	}
	p := &Program{fset: cfg.Fset, root: roots[0].Types, pkgs: map[string]*types.Package{},
		reads: map[position][]types.Type{}}
	var errs []error
	packages.Visit(roots, nil, func(pkg *packages.Package) {
		for _, e := range pkg.Errors {
			errs = append(errs, e)
		}
		if pkg.Types != nil {
			p.pkgs[pkg.PkgPath] = pkg.Types
		}
		// The package of files a build names, rather than a package's path, is in no module.
		if pkg.Module != nil || pkg == roots[0] {
			p.files = append(p.files, pkg.Syntax...)
			p.addReads(pkg.TypesInfo)
		}
	})
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("type-checking %s: %w", pattern, err)
	}
	return p, nil
}

// Func returns the function named name of the package with path pkg, or of the program's own package if pkg is main,
// as TinyGo names it, or nil if there is none.
func (p *Program) Func(pkg, name string) *types.Func {
	scope := p.root
	if pkg != "main" {
		scope = p.pkgs[pkg]
	}
	if scope == nil {
		return nil
	}
	fn, _ := scope.Scope().Lookup(name).(*types.Func)
	return fn
}

// Position returns the source position of pos, a position in one of p's packages.
func (p *Program) Position(pos token.Pos) token.Position {
	return p.fset.Position(pos)
}

// Pointees returns what the pointer that each field access of a field selector, as in task.Tgid, goes through points to,
// by the position of the field's name: one type, or, for a field promoted from embedded structs, one for each of them
// and the field, outermost first. A type is nil if the access goes through no pointer, but to a field of a variable or
// of the access before it. Pointees returns nil if p has no field selector there.
func (p *Program) Pointees(file string, line, column int) []types.Type {
	return p.reads[position{file, line, column}]
}

// addReads adds the Pointees of each field selector info describes.
func (p *Program) addReads(info *types.Info) {
	for sel, s := range info.Selections {
		if s.Kind() != types.FieldVal {
			continue
		}
		pointee := pointeeOf(s.Recv())
		if pointee == nil && isIndirect(info, sel.X) {
			pointee = s.Recv()
		}
		pointees := []types.Type{pointee}
		t := s.Recv()
		for _, i := range s.Index()[:len(s.Index())-1] {
			if elem := pointeeOf(t); elem != nil {
				t = elem
			}
			t = t.Underlying().(*types.Struct).Field(i).Type()
			pointees = append(pointees, pointeeOf(t))
		}
		pos := p.fset.Position(sel.Sel.Pos())
		p.reads[position{pos.Filename, pos.Line, pos.Column}] = pointees
	}
}

// pointeeOf returns what t points to, or nil if t is not a pointer type.
func pointeeOf(t types.Type) types.Type {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		return ptr.Elem()
	}
	return nil
}

// isIndirect reports whether e, a struct, is what a pointer points to: *p, or an element of a slice or of the array a
// pointer points to.
func isIndirect(info *types.Info, e ast.Expr) bool {
	switch e := ast.Unparen(e).(type) {
	case *ast.StarExpr:
		return true
	case *ast.IndexExpr:
		x := info.TypeOf(e.X)
		_, slice := x.Underlying().(*types.Slice)
		return slice || pointeeOf(x) != nil
	}
	return false
}

// varDirectives are the directives TinyGo reads on a variable, and only in the comment above a var declaration of one
// spec, such as var x int or var x, y int: TinyGo ignores them on a var block of more, and on a spec of a block.
var varDirectives = []string{"//go:extern", "//go:section", "//go:align", "//go:linkname"}

// IgnoredDirectives returns an error for each of varDirectives in p's own packages, not the standard library's, that
// TinyGo ignores, which would leave its variables as if it were not there: writable, or defined, not the kernel's.
func (p *Program) IgnoredDirectives() []error {
	var errs []error
	for _, f := range p.files {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR || !gen.Lparen.IsValid() {
				continue
			}
			if len(gen.Specs) > 1 {
				errs = append(errs, p.ignoredIn(gen.Doc, gen.Specs)...)
			}
			for _, spec := range gen.Specs {
				errs = append(errs, p.ignoredIn(spec.(*ast.ValueSpec).Doc, []ast.Spec{spec})...)
			}
		}
	}
	return errs
}

// ignoredIn returns an error for each of varDirectives in doc, a comment TinyGo does not read, on the variables specs
// declare.
func (p *Program) ignoredIn(doc *ast.CommentGroup, specs []ast.Spec) []error {
	if doc == nil {
		return nil
	}
	var names []string
	for _, spec := range specs {
		for _, name := range spec.(*ast.ValueSpec).Names {
			names = append(names, name.Name)
		}
	}
	var errs []error
	for _, c := range doc.List {
		if slices.Contains(varDirectives, strings.Fields(c.Text)[0]) {
			pos := p.fset.Position(c.Slash)
			errs = append(errs, fmt.Errorf("%s on var %s is ignored, as TinyGo reads it only above a var declaration "+
				"of its own (%s:%d)", c.Text, strings.Join(names, ", "), pos.Filename, pos.Line))
		}
	}
	return errs
}
