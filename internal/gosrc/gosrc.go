// Package gosrc reads the Go declarations of a program TinyGo compiles, for what its IR does not describe: the types of
// a function the program only declares, such as a kfunc, whose IR declaration TinyGo gives no debug info, and the
// directives TinyGo ignores.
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
	files []*ast.File               // of the packages of modules, not the standard library's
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
	p := &Program{fset: cfg.Fset, root: roots[0].Types, pkgs: map[string]*types.Package{}}
	var errs []error
	packages.Visit(roots, nil, func(pkg *packages.Package) {
		for _, e := range pkg.Errors {
			errs = append(errs, e)
		}
		if pkg.Types != nil {
			p.pkgs[pkg.PkgPath] = pkg.Types
		}
		if pkg.Module != nil {
			p.files = append(p.files, pkg.Syntax...)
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
