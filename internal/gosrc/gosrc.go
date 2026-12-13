// Package gosrc reads the Go declarations of a program TinyGo compiles, for what its IR does not describe: the types of
// a function the program only declares, such as a kfunc, whose IR declaration TinyGo gives no debug info.
package gosrc

import (
	"context"
	"errors"
	"fmt"
	"go/token"
	"go/types"
	"os"
	"strings"

	"golang.org/x/tools/go/packages"
)

// Program is a Go program's type-checked packages.
type Program struct {
	fset *token.FileSet
	root *types.Package
	pkgs map[string]*types.Package // by import path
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
			packages.NeedSyntax | packages.NeedTypesInfo,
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
