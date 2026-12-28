// Package codegen generates type-safe Go loader code from compiled BPF ELF objects.
package codegen

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"unicode"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/mod/module"

	"github.com/kyleseneker/tinybpf/internal/object"
)

// Types returns the types a loader for c declares in Go, as bpf2go does, sorted by name: the structs, unions, and enums
// of the maps' keys and values and of the variables, and the types names names, such as an event struct a ring buffer
// carries, whatever holds them. It fails for two types of one name that Go would declare differently.
func Types(c *object.Contents, names []string) ([]btf.Type, error) {
	var held []btf.Type
	for _, name := range c.Maps {
		// A struct_ops map's value is the kernel's struct of operations, which is the kernel's alone to read.
		if m := c.Spec.Maps[name]; m.Type != ebpf.StructOpsMap {
			held = append(held, m.Key, m.Value)
		}
	}
	for _, name := range c.Variables {
		if v := c.Spec.Variables[name].Type; v != nil {
			held = append(held, v.Type)
		}
	}
	for _, name := range names {
		if c.Spec.Types == nil {
			return nil, fmt.Errorf("type %s: the object has no BTF, which describes its types", name)
		}
		typ, err := c.Spec.Types.AnyTypeByName(name)
		if err != nil {
			return nil, fmt.Errorf("type %s: %w", name, err)
		}
		if declaredType(typ) == nil {
			return nil, fmt.Errorf("type %s is no struct, union, or enum, which a loader declares", name)
		}
		held = append(held, typ)
	}
	var types []btf.Type
	for _, t := range held {
		var err error
		if types, err = addType(types, t); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(types, func(a, b btf.Type) int { return strings.Compare(a.TypeName(), b.TypeName()) })
	return types, nil
}

// addType adds to types the type a loader declares for t, unless types holds it: the struct, union, or enum t is,
// through qualifiers and arrays, with the typedef that names it. Other types, such as integers, are Go's. It fails if
// types holds another type of its name, as btf-names names a type of another package for the last part of its path.
func addType(types []btf.Type, t btf.Type) ([]btf.Type, error) {
	if t = declaredType(t); t == nil {
		return types, nil
	}
	for _, u := range types {
		if u.TypeName() != t.TypeName() {
			continue
		}
		if !sameDeclaration(t, u) {
			return nil, fmt.Errorf("two types named %s differ, and the loader can declare only one: name one of them in "+
				"package main, as type other pkg.Stat does", t.TypeName())
		}
		return types, nil
	}
	return append(types, t), nil
}

// sameDeclaration reports whether Go declares a and b, types that declaredType returns, alike.
func sameDeclaration(a, b btf.Type) bool {
	if a == b {
		return true
	}
	declare := func(t btf.Type) (string, error) {
		typeNames := map[btf.Type]string{t: "T"}
		namePointers(typeNames, t)
		return (&btf.GoFormatter{Names: typeNames, Identifier: ExportedName}).TypeDeclaration("T", t)
	}
	inA, errA := declare(a)
	inB, errB := declare(b)
	return errA == nil && errB == nil && inA == inB
}

// declaredType returns the named struct, union, or enum t is, through qualifiers and arrays, keeping the typedef that
// names it, or nil.
func declaredType(t btf.Type) btf.Type {
	if t == nil {
		return nil
	}
	switch u := btf.UnderlyingType(t).(type) {
	case *btf.Struct, *btf.Union, *btf.Enum:
		if t = btf.QualifiedType(t); t.TypeName() != "" {
			return t
		}
	case *btf.Array:
		return declaredType(u.Type)
	}
	return nil
}

// Options are what Generate generates a loader with.
type Options struct {
	// Package is the loader's Go package.
	Package string
	// EmbedPath is the object's path from the loader's directory, which the loader embeds; if empty, the loader's
	// functions take the object's path.
	EmbedPath string
	// Types are the types the loader declares, as Types returns them.
	Types []btf.Type
	// Ident prefixes the loader's top-level identifiers, as bpf2go's identifier stem does, so a package can hold the
	// loaders of several objects: Probe gives ProbeObjects and LoadProbe, and probe keeps them unexported, as
	// probeObjects and loadProbe. If empty, they are Objects and Load.
	Ident string
}

//go:embed loader.go.tmpl
var loaderSource string

// loaderTemplate is the generated loader's source.
var loaderTemplate = template.Must(template.New("loader").Parse(loaderSource))

// loader is what loaderTemplate executes with.
type loader struct {
	Package      string
	Embed        string // the go:embed pattern of the object the loader embeds; empty if it takes the object's path
	What         string // the object the loader loads, as its comments name it
	N            names
	Programs     []field
	Maps         []field
	Variables    []field
	Types        []string // the declarations of the object's types
	NeedsStructs bool     // whether Types declares a struct, whose layout structs.HostLayout keeps
	Arch         string   // the architecture the loader builds for, that of the object it embeds; empty for any
}

// field is a struct field of the loader, for the program, map, or variable Name of the object.
type field struct {
	Name, Field string
}

// fields returns the loader's fields for names.
func fields(names []string) []field {
	fs := make([]field, len(names))
	for i, name := range names {
		fs[i] = field{Name: name, Field: ExportedName(name)}
	}
	return fs
}

// Generate returns the formatted Go source of a loader for c.
func Generate(c *object.Contents, opts Options) ([]byte, error) {
	if !token.IsIdentifier(opts.Package) || opts.Package == "_" {
		return nil, fmt.Errorf("package name %q is not a Go identifier that a package can have", opts.Package)
	}
	if opts.Ident != "" && !token.IsIdentifier(opts.Ident) {
		return nil, fmt.Errorf("identifier prefix %q is not a Go identifier", opts.Ident)
	}
	pattern, err := embedPattern(opts.EmbedPath)
	if err != nil {
		return nil, err
	}
	if err := CheckNames(c); err != nil {
		return nil, err
	}
	data := loader{
		Package:   opts.Package,
		Embed:     pattern,
		What:      "the BPF object from objectPath",
		N:         names{opts.Ident},
		Programs:  fields(c.Programs),
		Maps:      fields(c.Maps),
		Variables: fields(c.Variables),
	}
	if opts.EmbedPath != "" {
		data.What = "the embedded BPF object"
		// The embedded object is for one architecture, while one a loader takes the path of can be for any.
		data.Arch = c.Arch
	}
	if data.Types, data.NeedsStructs, err = typeDeclarations(opts.Types, data.N, opts.EmbedPath != ""); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := loaderTemplate.Execute(&b, data); err != nil {
		return nil, fmt.Errorf("generate loader: %w", err)
	}
	src, err := format.Source(b.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format generated source: %w", err)
	}
	return src, nil
}

// embedPattern returns the go:embed pattern that matches the file at path alone, or "" if path is. It fails for a path
// that Go can't embed, one that a module can't hold.
func embedPattern(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	if err := module.CheckFilePath(path); err != nil {
		return "", fmt.Errorf("go:embed can't embed the object, so rename it: %w", err)
	}
	pattern := strings.ReplaceAll(path, "[", "[[]") // the only character of such a path that patterns give a meaning
	if strings.Contains(pattern, " ") {
		pattern = strconv.Quote(pattern)
	}
	return pattern, nil
}

// typeDeclarations returns the Go declarations of types, each named for its BTF name after the stem of n, as bpf2go
// names them: Stat for stat, and ProbeStat with the stem Probe. A pointer, which holds an address of the kernel's, is a
// uint64. It reports whether one declares a struct, and fails for a type whose name another type or the loader has.
func typeDeclarations(types []btf.Type, n names, embedded bool) ([]string, bool, error) {
	taken := map[string]string{}
	for _, name := range n.all(embedded) {
		taken[name] = "the loader's " + name
	}
	typeNames := make(map[btf.Type]string, len(types))
	for _, typ := range types {
		name := n.stem + ExportedName(typ.TypeName())
		if what, ok := taken[name]; ok {
			return nil, false, fmt.Errorf("type %s would be named %s, as %s is", typ.TypeName(), name, what)
		}
		if err := checkMembers(typ); err != nil {
			return nil, false, fmt.Errorf("type %s: %w", typ.TypeName(), err)
		}
		taken[name] = "type " + typ.TypeName()
		typeNames[typ] = name
		namePointers(typeNames, typ)
	}
	gf := &btf.GoFormatter{Names: typeNames, Identifier: ExportedName}
	decls := make([]string, 0, len(types))
	needsStructs := false
	for _, typ := range types {
		decl, err := gf.TypeDeclaration(typeNames[typ], typ)
		if err != nil {
			return nil, false, fmt.Errorf("declare type %s in Go: %w", typ.TypeName(), err)
		}
		decls = append(decls, decl)
		_, isStruct := btf.As[*btf.Struct](typ)
		needsStructs = needsStructs || isStruct
	}
	return decls, needsStructs, nil
}

// checkMembers fails if two members of a struct that t declares would be one Go field, as src_ip and srcIp would.
func checkMembers(t btf.Type) error {
	var members []btf.Member
	switch u := btf.UnderlyingType(t).(type) {
	case *btf.Array:
		return checkMembers(u.Type)
	case *btf.Struct:
		members = u.Members
	case *btf.Union:
		members = u.Members[:min(1, len(u.Members))] // Go declares a union as its first member
	}
	fields := make(map[string]string, len(members))
	for _, m := range members {
		field := ExportedName(m.Name)
		if other, ok := fields[field]; ok && field != "_" {
			return fmt.Errorf("its members %s and %s would both be named %s", other, m.Name, field)
		}
		fields[field] = m.Name
		if err := checkMembers(m.Type); err != nil {
			return err
		}
	}
	return nil
}

// namePointers names uint64 in typeNames each pointer that t holds.
func namePointers(typeNames map[btf.Type]string, t btf.Type) {
	switch u := btf.UnderlyingType(t).(type) {
	case *btf.Pointer:
		typeNames[u] = "uint64"
	case *btf.Array:
		namePointers(typeNames, u.Type)
	case *btf.Struct:
		for _, m := range u.Members {
			namePointers(typeNames, m.Type)
		}
	case *btf.Union:
		for _, m := range u.Members {
			namePointers(typeNames, m.Type)
		}
	}
}

// names are the loader's top-level identifiers, which stem prefixes as Options.Ident describes.
type names struct {
	stem string
}

func (n names) Objects() string       { return n.stem + "Objects" }
func (n names) Programs() string      { return n.stem + "Programs" }
func (n names) Maps() string          { return n.stem + "Maps" }
func (n names) Variables() string     { return n.stem + "Variables" }
func (n names) Specs() string         { return n.stem + "Specs" }
func (n names) ProgramSpecs() string  { return n.stem + "ProgramSpecs" }
func (n names) MapSpecs() string      { return n.stem + "MapSpecs" }
func (n names) VariableSpecs() string { return n.stem + "VariableSpecs" }

// Load returns the name of the function that loads the object: Load, LoadProbe for the stem Probe, and loadProbe for
// probe.
func (n names) Load() string {
	if n.stem == "" || unicode.IsUpper(rune(n.stem[0])) {
		return "Load" + n.stem
	}
	return "load" + upperFirst(n.stem)
}

func (n names) LoadWith() string        { return n.Load() + "With" }
func (n names) LoadWithOptions() string { return n.Load() + "WithOptions" }

// ConfigureSpec returns the name of the unexported function that configures the object's spec. A stem keeps its case
// in it, as in Bytes, so stems that differ in case alone, such as Probe and probe, give two functions.
func (n names) ConfigureSpec() string {
	if n.stem == "" {
		return "configureSpec"
	}
	return "_" + n.stem + "ConfigureSpec"
}

// Bytes returns the name of the unexported variable that holds the embedded object.
func (n names) Bytes() string {
	if n.stem == "" {
		return "_bpfBytes"
	}
	return "_" + n.stem + "Bytes"
}

// all returns every top-level identifier of the loader: its types and functions, and the variable that holds the
// object when the loader embeds it.
func (n names) all(embedded bool) []string {
	all := []string{n.Objects(), n.Programs(), n.Maps(), n.Variables(), n.Specs(), n.ProgramSpecs(), n.MapSpecs(),
		n.VariableSpecs(), n.Load(), n.LoadWith(), n.LoadWithOptions(), n.ConfigureSpec()}
	if embedded {
		all = append(all, n.Bytes())
	}
	return all
}

// upperFirst returns s with its first letter in upper case.
func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ExportedName converts a snake_case symbol name to the PascalCase field name tinybpf generate gives it, or to the blank
// identifier for a name of underscores, such as the _ of a Go struct's padding. A name that starts with a digit, as _1's
// would, starts with X.
func ExportedName(s string) string {
	var b strings.Builder
	for _, part := range strings.Split(s, "_") {
		if part == "" {
			continue
		}
		c := part[0]
		if c >= 'a' && c <= 'z' {
			b.WriteByte(c - 'a' + 'A')
		} else {
			b.WriteByte(c)
		}
		b.WriteString(part[1:])
	}
	switch name := b.String(); {
	case name == "":
		return "_"
	case name[0] >= '0' && name[0] <= '9':
		return "X" + name
	default:
		return name
	}
}

// CheckNames returns an error for a program, map, or variable whose loader field would not compile or could not be
// set: one that is no exported Go identifier, the name of its struct's Close method, or another's field.
func CheckNames(c *object.Contents) error {
	seen := make(map[string]string)
	for _, group := range []struct {
		kind   string
		names  []string
		closer bool // whether the struct has a Close method
	}{{"program", c.Programs, true}, {"map", c.Maps, true}, {"variable", c.Variables, false}} {
		for _, name := range group.names {
			field := ExportedName(name)
			switch {
			case !token.IsIdentifier(field) || !token.IsExported(field):
				return fmt.Errorf("%s %q gives the field %q, which is no exported Go identifier", group.kind, name, field)
			case group.closer && field == "Close":
				return fmt.Errorf("%s %q gives the field Close, which is its struct's Close method", group.kind, name)
			}
			if prev, ok := seen[field]; ok {
				return fmt.Errorf("name collision: %q and %q both map to %q", prev, name, field)
			}
			seen[field] = name
		}
	}
	return nil
}
