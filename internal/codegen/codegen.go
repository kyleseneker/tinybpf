// Package codegen generates type-safe Go loader code from compiled BPF ELF objects.
package codegen

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"go/format"
	"go/token"
	"maps"
	"slices"
	"strings"
	"text/template"
	"unicode"

	"github.com/cilium/ebpf"
)

// Object holds the programs, maps, and global variables of a BPF object, as cilium/ebpf reads them for the loader.
type Object struct {
	Programs  []string
	Maps      []string
	Variables []string
}

// ReadObject reads the BPF object at path with cilium/ebpf's LoadCollectionSpec, the reading the generated loader
// loads it by, so the two can't disagree: a function in .text, such as an exported one a program calls, is no program.
func ReadObject(path string) (*Object, error) {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, fmt.Errorf("read BPF object: %w", err)
	}
	obj, err := objectOf(spec)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return obj, nil
}

// objectOf returns the programs, maps, and variables of spec, each sorted. Its maps are those the program declares,
// not the maps of .data, .bss, and .rodata sections that hold the variables, whose names start with a dot.
func objectOf(spec *ebpf.CollectionSpec) (*Object, error) {
	obj := &Object{
		Programs:  slices.Sorted(maps.Keys(spec.Programs)),
		Variables: slices.Sorted(maps.Keys(spec.Variables)),
	}
	structOps := false
	for name, m := range spec.Maps {
		if !strings.HasPrefix(name, ".") {
			obj.Maps = append(obj.Maps, name)
			structOps = structOps || m.Type == ebpf.StructOpsMap
		}
	}
	slices.Sort(obj.Maps)
	// An object of struct_ops maps alone, such as a sched_ext scheduler with the kernel's default operations, has
	// no programs.
	if len(obj.Programs) == 0 && !structOps {
		return nil, errors.New("no BPF programs or struct_ops maps")
	}
	return obj, nil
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
	Package   string
	Embed     string
	What      string // the object the loader loads, as its comments name it
	N         names
	Programs  []field
	Maps      []field
	Variables []field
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
	if err := checkNameCollisions(obj); err != nil {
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

// upperFirst returns s with its first letter in upper case.
func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ExportedName converts a snake_case symbol name to the PascalCase field name tinybpf generate gives it.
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
	return b.String()
}

func checkNameCollisions(obj *Object) error {
	seen := make(map[string]string)
	for _, name := range slices.Concat(obj.Programs, obj.Maps, obj.Variables) {
		exported := ExportedName(name)
		if prev, ok := seen[exported]; ok {
			return fmt.Errorf("name collision: %q and %q both map to %q", prev, name, exported)
		}
		seen[exported] = name
	}
	return nil
}
