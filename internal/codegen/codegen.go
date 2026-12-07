// Package codegen generates type-safe Go loader code from compiled BPF ELF objects.
package codegen

import (
	"bytes"
	"debug/elf"
	_ "embed"
	"errors"
	"fmt"
	"go/format"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strings"
	"text/template"
	"unicode"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// Object holds the programs, maps, global variables, and types of a BPF object, as cilium/ebpf reads them for the
// loader.
type Object struct {
	Programs  []string
	Maps      []string
	Variables []string
	// Types are the types the loader declares in Go, as bpf2go does: the structs, unions, and enums of the maps' keys
	// and values and of the variables, and the types ReadObject is asked for, sorted by name.
	Types []btf.Type
	// Arch is the architecture of the kernels the object is for, such as "amd64", as tinybpf build records it, or empty
	// if the object records none.
	Arch string
}

// ReadObject reads the BPF object at path with cilium/ebpf's LoadCollectionSpec, the reading the generated loader
// loads it by, so the two can't disagree: a function in .text, such as an exported one a program calls, is no program.
// Its Types include those named types, such as an event struct a ring buffer carries, whatever holds them.
func ReadObject(path string, types []string) (*Object, error) {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, fmt.Errorf("read BPF object: %w", err)
	}
	obj, err := objectOf(spec)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if obj.Arch, err = objectArch(path); err != nil {
		return nil, fmt.Errorf("read BPF object: %w", err)
	}
	for _, name := range types {
		typ, err := spec.Types.AnyTypeByName(name)
		if err != nil {
			return nil, fmt.Errorf("type %s: %w", name, err)
		}
		if declaredType(typ) == nil {
			return nil, fmt.Errorf("type %s is no struct, union, or enum, which a loader declares", name)
		}
		obj.Types = addType(obj.Types, typ)
	}
	slices.SortFunc(obj.Types, func(a, b btf.Type) int { return strings.Compare(a.TypeName(), b.TypeName()) })
	return obj, nil
}

// archPrefix starts the string of an object's .comment section in which tinybpf build records the architecture of the
// kernels the object is for, as "tinybpf arch=amd64".
const archPrefix = "tinybpf arch="

// reGOARCH matches a GOARCH, as a build constraint names it.
var reGOARCH = regexp.MustCompile(`^[a-z][a-z0-9]*$`)

// objectArch returns the architecture that the object at path records in its .comment section, or "" if it records
// none, as an object from another compiler or an older tinybpf does.
func objectArch(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sec := f.Section(".comment")
	if sec == nil {
		return "", nil
	}
	data, err := sec.Data()
	if err != nil {
		return "", fmt.Errorf("%s: .comment: %w", path, err)
	}
	for _, s := range strings.Split(string(data), "\x00") {
		arch, ok := strings.CutPrefix(s, archPrefix)
		if !ok {
			continue
		}
		if !reGOARCH.MatchString(arch) {
			return "", fmt.Errorf("%s: .comment records architecture %q, which is no GOARCH", path, arch)
		}
		return arch, nil
	}
	return "", nil
}

// objectOf returns the programs, maps, variables, and types of spec, each sorted. Its maps are those the program
// declares, not the maps of .data, .bss, and .rodata sections that hold the variables, whose names start with a dot.
func objectOf(spec *ebpf.CollectionSpec) (*Object, error) {
	obj := &Object{
		Programs:  slices.Sorted(maps.Keys(spec.Programs)),
		Variables: slices.Sorted(maps.Keys(spec.Variables)),
	}
	structOps := false
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		if m := spec.Maps[name]; !strings.HasPrefix(name, ".") {
			obj.Maps = append(obj.Maps, name)
			// A struct_ops map's value is the kernel's struct of operations, whose function pointers Go can't declare.
			if m.Type == ebpf.StructOpsMap {
				structOps = true
				continue
			}
			obj.Types = addType(addType(obj.Types, m.Key), m.Value)
		}
	}
	for _, name := range obj.Variables {
		if v := spec.Variables[name].Type; v != nil {
			obj.Types = addType(obj.Types, v.Type)
		}
	}
	slices.SortFunc(obj.Types, func(a, b btf.Type) int { return strings.Compare(a.TypeName(), b.TypeName()) })
	// An object of struct_ops maps alone, such as a sched_ext scheduler with the kernel's default operations, has
	// no programs.
	if len(obj.Programs) == 0 && !structOps {
		return nil, errors.New("no BPF programs or struct_ops maps")
	}
	return obj, nil
}

// addType adds to types the type a loader declares for t, unless types holds one of its name: the struct, union, or
// enum t is, through qualifiers and arrays, with the typedef that names it. Other types, such as integers, are Go's.
func addType(types []btf.Type, t btf.Type) []btf.Type {
	if t = declaredType(t); t == nil || slices.ContainsFunc(types, func(u btf.Type) bool {
		return u.TypeName() == t.TypeName()
	}) {
		return types
	}
	return append(types, t)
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
	Embed        string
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

// Generate returns the formatted Go source of a loader for obj.
func Generate(obj *Object, opts Options) ([]byte, error) {
	if !token.IsIdentifier(opts.Package) {
		return nil, fmt.Errorf("package name %q is not a Go identifier", opts.Package)
	}
	if opts.Ident != "" && !token.IsIdentifier(opts.Ident) {
		return nil, fmt.Errorf("identifier prefix %q is not a Go identifier", opts.Ident)
	}
	if strings.ContainsAny(opts.EmbedPath, "\n\r") {
		return nil, fmt.Errorf("embed path %q has a line break", opts.EmbedPath)
	}
	if err := CheckNames(obj); err != nil {
		return nil, err
	}
	data := loader{
		Package:   opts.Package,
		Embed:     opts.EmbedPath,
		What:      "the BPF object from objectPath",
		N:         names{opts.Ident},
		Programs:  fields(obj.Programs),
		Maps:      fields(obj.Maps),
		Variables: fields(obj.Variables),
	}
	if opts.EmbedPath != "" {
		data.What = "the embedded BPF object"
		// The embedded object is for one architecture, while one a loader takes the path of can be for any.
		data.Arch = obj.Arch
	}
	var err error
	if data.Types, data.NeedsStructs, err = typeDeclarations(obj.Types, data.N, opts.EmbedPath != ""); err != nil {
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

// typeDeclarations returns the Go declarations of types, each named for its BTF name after the stem of n, as bpf2go
// names them: Stat for stat, and ProbeStat with the stem Probe. It reports whether one declares a struct, and fails for
// a type whose name another type or the loader has.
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
		taken[name] = "type " + typ.TypeName()
		typeNames[typ] = name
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
// identifier for a name of underscores, such as the _ of a Go struct's padding.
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
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}

// CheckNames returns an error for a program, map, or variable whose loader field would not compile or could not be
// set: one that is no exported Go identifier, the name of its struct's Close method, or another's field.
func CheckNames(obj *Object) error {
	seen := make(map[string]string)
	for _, group := range []struct {
		kind   string
		names  []string
		closer bool // whether the struct has a Close method
	}{{"program", obj.Programs, true}, {"map", obj.Maps, true}, {"variable", obj.Variables, false}} {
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
