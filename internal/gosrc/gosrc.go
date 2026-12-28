// Package gosrc reads the Go source of a program TinyGo compiles, for what its IR does not describe: the types of a
// function the program only declares, such as a kfunc, whose IR declaration TinyGo gives no debug info, the types of the
// structs it reads fields of, which TinyGo describes only for pointer variables, the license, in a variable TinyGo
// leaves out if the program does not use it, the field accesses it compiles to constants, and the directives it ignores.
package gosrc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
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
	files []file                    // of the program's own package and those of modules, not the standard library's
	reads map[position][]types.Type // Pointees of each field selector in files, by its field name's position

	// ConstantReads are the field accesses at constant addresses in files, by position.
	ConstantReads []ConstantRead
}

// file is a source file, with the types of its package.
type file struct {
	*ast.File
	info *types.Info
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
	// The package of files a build names, rather than a package's path, is in no module.
	inFiles := func(pkg *packages.Package) bool { return pkg.Module != nil || pkg == roots[0] }
	var errs []error
	packages.Visit(roots, nil, func(pkg *packages.Package) {
		for _, e := range pkg.Errors {
			errs = append(errs, e)
		}
		if pkg.Types != nil {
			p.pkgs[pkg.PkgPath] = pkg.Types
		}
		if inFiles(pkg) {
			for _, f := range pkg.Syntax {
				p.files = append(p.files, file{f, pkg.TypesInfo})
			}
			p.addReads(pkg.TypesInfo)
		}
	})
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("type-checking %s: %w", pattern, err)
	}
	p.ConstantReads = constantReads(roots, inFiles)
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

// line returns the file and line of pos.
func (p *Program) line(pos token.Pos) string {
	at := p.fset.Position(pos)
	return fmt.Sprintf("%s:%d", at.Filename, at.Line)
}

// Pointees returns the struct that each field access of a field selector, as in task.Tgid, starts from, what a pointer
// points to or a variable, by the position of the field's name: one type, or, for a field promoted from embedded
// structs, one for each of them and the field, outermost first. A type is nil if the access is to a field of the access
// before it, or of a value in no variable. Pointees returns nil if p has no field selector there.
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
		if pointee == nil && isInMemory(info, sel.X) {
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

// isInMemory reports whether e, a struct or an array, is a variable, what a pointer points to, or an element of a slice
// or of such an array, rather than a field of another struct, or a value.
func isInMemory(info *types.Info, e ast.Expr) bool {
	switch e := ast.Unparen(e).(type) {
	case *ast.Ident, *ast.StarExpr:
		return true
	case *ast.SelectorExpr:
		return info.Selections[e] == nil // another package's variable
	case *ast.IndexExpr:
		switch info.TypeOf(e.X).Underlying().(type) {
		case *types.Slice, *types.Pointer:
			return true
		case *types.Array:
			return isInMemory(info, e.X)
		}
	}
	return false
}

// License returns the variable that a //go:section directive places in section license, as C's SEC("license") does, or
// nil if there is none, and its text, that of a constant string or of an array of constant bytes. It fails for any other
// variable there, and for a second one.
func (p *Program) License() (*types.Var, string, error) {
	var license *types.Var
	var text string
	for _, f := range p.files {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR || len(gen.Specs) != 1 || !isInSection(gen.Doc, "license") {
				continue
			}
			spec := gen.Specs[0].(*ast.ValueSpec)
			for i, name := range spec.Names {
				v := f.info.Defs[name].(*types.Var)
				if license != nil {
					return nil, "", fmt.Errorf("the program has two licenses, var %s (%s) and var %s (%s)", license.Name(),
						p.line(license.Pos()), v.Name(), p.line(v.Pos()))
				}
				license, ok = v, false
				if len(spec.Values) == len(spec.Names) {
					text, ok = constantText(f.info, spec.Values[i])
				}
				if !ok {
					return nil, "", fmt.Errorf("license var %s holds no constant text (%s)", v.Name(), p.line(v.Pos()))
				}
			}
		}
	}
	return license, text, nil
}

// isInSection reports whether doc, the comment above a var declaration, places its variables in section.
func isInSection(doc *ast.CommentGroup, section string) bool {
	return doc != nil && slices.ContainsFunc(doc.List, func(c *ast.Comment) bool {
		return slices.Equal(strings.Fields(c.Text), []string{"//go:section", section})
	})
}

// constantText returns the text of e, up to its first NUL, as C reads it, and whether e is a constant string or an
// array of constant bytes.
func constantText(info *types.Info, e ast.Expr) (string, bool) {
	var text []byte
	switch tv := info.Types[e]; t := tv.Type.Underlying().(type) {
	case *types.Basic:
		if tv.Value == nil || tv.Value.Kind() != constant.String {
			return "", false
		}
		text = []byte(constant.StringVal(tv.Value))
	case *types.Array:
		lit, ok := ast.Unparen(e).(*ast.CompositeLit)
		if elem, isBasic := t.Elem().Underlying().(*types.Basic); !ok || !isBasic || elem.Kind() != types.Uint8 {
			return "", false
		}
		text = make([]byte, t.Len())
		at := int64(0)
		for _, value := range lit.Elts {
			if keyed, ok := value.(*ast.KeyValueExpr); ok {
				at, _ = constant.Int64Val(info.Types[keyed.Key].Value)
				value = keyed.Value
			}
			if info.Types[value].Value == nil {
				return "", false
			}
			b, _ := constant.Uint64Val(constant.ToInt(info.Types[value].Value))
			text[at] = byte(b) //nolint:gosec // a byte, as the program type-checks
			at++
		}
	default:
		return "", false
	}
	text, _, _ = bytes.Cut(text, []byte{0})
	return string(text), true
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
			errs = append(errs, fmt.Errorf("%s on var %s is ignored, as TinyGo reads it only above a var declaration "+
				"of its own (%s)", c.Text, strings.Join(names, ", "), p.line(c.Slash)))
		}
	}
	return errs
}
