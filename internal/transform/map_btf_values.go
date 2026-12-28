package transform

import (
	"cmp"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// mapTypeProgArray is BPF_MAP_TYPE_PROG_ARRAY, the type of every bpf.ProgArray.
const mapTypeProgArray = 3

// mapTypeHashOfMaps is BPF_MAP_TYPE_HASH_OF_MAPS.
const mapTypeHashOfMaps = 13

// progArrayFields are the libbpf names of a prog array's integer members: the type and key size every prog array
// has, and a bpf.ProgArray's fields.
var progArrayFields = []mapFieldInfo{
	{"Type", "type"},
	{"MaxEntries", "max_entries"},
	{"KeySize", "key_size"},
	{"Pinning", "pinning"},
}

// The indexes of a bpf.MapOfMaps's fields in its struct.
const (
	mapOfMapsInnerField  = 4
	mapOfMapsValuesField = 5
	mapOfMapsFields      = 7
)

// valuesMap is a map whose BTF definition ends in values, as C declares with __array(values, ...): a bpf.ProgArray,
// whose values are programs, or a bpf.MapOfMaps, whose values are maps.
type valuesMap struct {
	g        *ir.Global
	name     string
	programs bool // a prog array, whose values are programs
	fields   []mapFieldInfo
	values   []int
	types    []mapTypeMember // the key type of a map of maps
	inner    *mapDefinition  // the definition of the maps a map of maps holds, or nil for that of its first map
	refs     []string        // the program or map at each index, as @name, or null
	backing  *ir.Global      // the array that held refs in the Go program
}

// mapDefinition is the definition of the maps a map of maps holds: its integer members, and the key and value types of
// a bpf.Map.
type mapDefinition struct {
	fields []mapFieldInfo
	values []int
	types  []mapTypeMember
}

// collectValuesMaps returns the module's bpf.ProgArray and bpf.MapOfMaps globals, and an error for each it cannot read.
func collectValuesMaps(m *ir.Module) ([]valuesMap, []error) {
	globals := m.GlobalsByName()
	var maps []valuesMap
	var errs []error
	for _, e := range m.Entries {
		if e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		var vm valuesMap
		var err error
		switch g, t := e.Global, globalTypeName(m, e.Global); {
		case t == bpfPackageProgArray:
			vm, err = readProgArray(g, globals)
		case isGenericInstance(t, bpfPackageMapOfMapsPrefix):
			vm, err = readMapOfMaps(m, g, globals)
		default:
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w%s", e.Global.Name, err, goLine(globalLoc(m, e.Global))))
			continue
		}
		vm.g, vm.name = e.Global, e.Global.Name
		maps = append(maps, vm)
	}
	return maps, errs
}

// readProgArray reads a bpf.ProgArray global: its MaxEntries and Pinning, and the programs the prog-arrays pass put in
// the array that backs its Programs.
func readProgArray(g *ir.Global, globals map[string]*ir.Global) (valuesMap, error) {
	ints, err := leadingInts(g.Initializer, 2)
	if err != nil {
		return valuesMap{}, err
	}
	refs, backing, err := sliceRefs(g, progArraysField, globals)
	if err != nil {
		return valuesMap{}, fmt.Errorf("its Programs: %w", err)
	}
	return valuesMap{
		programs: true,
		fields:   progArrayFields,
		values:   []int{mapTypeProgArray, ints[0], 4, ints[1]},
		refs:     refs,
		backing:  backing,
	}, nil
}

// readMapOfMaps reads g, a bpf.MapOfMaps global of m: its integer fields, its key type, the definition of the maps it
// holds, and the maps in its Values.
func readMapOfMaps(m *ir.Module, g *ir.Global, globals map[string]*ir.Global) (valuesMap, error) {
	init := strings.TrimSpace(g.Initializer)
	if isZeroInitializer(init) {
		return valuesMap{}, errors.New("give it a Type, MaxEntries, and an Inner or Values")
	}
	fields := ir.SplitOperands(strings.TrimSuffix(strings.TrimPrefix(init, "{"), "}"))
	if len(fields) != mapOfMapsFields {
		return valuesMap{}, fmt.Errorf("its initializer has %d fields, want %d", len(fields), mapOfMapsFields)
	}
	ints := i32Values(fields[:len(typedMapFields)])
	if ints == nil {
		return valuesMap{}, errors.New("give each field a constant value")
	}
	gv, err := globalVar(m, g)
	if err != nil {
		return valuesMap{}, err
	}
	if gv == nil {
		return valuesMap{}, errors.New("it has no debug information, which TinyGo emits unless -no-debug turns it off")
	}
	members := compositeMembers(m, gv.Fields["type"])
	if members["key"] == "" || members["Inner"] == "" {
		return valuesMap{}, errors.New("its debug type has no key and Inner members")
	}
	inner, err := readInnerMap(m, fields[mapOfMapsInnerField], members["Inner"])
	if err != nil {
		return valuesMap{}, err
	}
	refs, backing, err := sliceRefs(g, mapOfMapsValuesField, globals)
	if err != nil {
		return valuesMap{}, fmt.Errorf("its Values: %w", err)
	}
	if inner == nil && !hasRef(refs) {
		return valuesMap{}, errors.New("give it an Inner, the definition of the maps it holds, or Values")
	}
	// Loaders put each map in Values at its index, as a 4-byte key.
	if ints[0] == mapTypeHashOfMaps && hasRef(refs) && pointeeSize(m, members["key"]) != 4 {
		return valuesMap{}, errors.New("a hash of maps with Values needs a 4-byte key, such as uint32, as loaders " +
			"put each map at its index")
	}
	return valuesMap{
		fields:  typedMapFields,
		values:  ints,
		types:   []mapTypeMember{{cName: "key", ref: members["key"]}},
		inner:   inner,
		refs:    refs,
		backing: backing,
	}, nil
}

// readInnerMap reads a map of maps' Inner, field, a bpf.Map or bpf.MapDef whose debug type is the node of m that ref
// refers to. It returns nil when Inner is zero, for the definition of the map of maps' first map.
func readInnerMap(m *ir.Module, field, ref string) (*mapDefinition, error) {
	op := ir.ParseOperand(field)
	var def mapDefinition
	switch t := typeName(m, ref, op.Type); {
	case isGenericInstance(t, bpfPackageMapPrefix):
		members := compositeMembers(m, ref)
		if members["key"] == "" || members["value"] == "" {
			return nil, errors.New("the debug type of its Inner has no key and value members")
		}
		def.fields = typedMapFields
		def.types = []mapTypeMember{{cName: "key", ref: members["key"]}, {cName: "value", ref: members["value"]}}
	case t == bpfPackageMapDef:
		def.fields = mapFields
	default:
		return nil, fmt.Errorf("its Inner, a %s, is not a bpf.Map or a bpf.MapDef", cmp.Or(t, op.Type))
	}
	ints, err := leadingInts(op.Value, len(def.fields))
	if err != nil {
		return nil, fmt.Errorf("its Inner: %w", err)
	}
	for _, v := range ints {
		if v != 0 {
			def.values = ints
			return &def, nil
		}
	}
	return nil, nil
}

// leadingInts returns the first n fields of init, a struct initializer, as integers, which are 0 for a zeroinitializer.
func leadingInts(init string, n int) ([]int, error) {
	init = strings.TrimSpace(init)
	if isZeroInitializer(init) {
		return make([]int, n), nil
	}
	fields := ir.SplitOperands(strings.TrimSuffix(strings.TrimPrefix(init, "{"), "}"))
	if len(fields) < n {
		return nil, fmt.Errorf("its initializer has %d fields, want at least %d", len(fields), n)
	}
	ints := i32Values(fields[:n])
	if ints == nil {
		return nil, errors.New("give each field a constant value")
	}
	return ints, nil
}

// sliceRefs returns the symbol each element of the slice in field i of g points to, or null, and the global that
// backs the slice, or nil for a nil slice.
func sliceRefs(g *ir.Global, i int, globals map[string]*ir.Global) ([]string, *ir.Global, error) {
	backing, n, err := sliceBacking(g, i, globals)
	if err != nil || backing == nil {
		return nil, nil, err
	}
	words, err := pointerWords(backing.Type, backing.Initializer)
	if err != nil {
		return nil, nil, err
	}
	if len(words) < n {
		return nil, nil, fmt.Errorf("its elements hold %d pointers, not %d", len(words), n)
	}
	return words[:n], backing, nil
}

// pointeeSize returns the size in bytes of the type that ref, a pointer's debug type, points to, or 0 if its debug
// information gives none.
func pointeeSize(m *ir.Module, ref string) int {
	ptr := m.Meta(ref)
	if ptr == nil {
		return 0
	}
	t := resolveTypedefs(m, m.Meta(ptr.Fields["baseType"]))
	if t == nil {
		return 0
	}
	bits, err := strconv.Atoi(t.Fields["size"])
	if err != nil {
		return 0
	}
	return bits / 8
}

// hasRef reports whether refs holds a symbol.
func hasRef(refs []string) bool {
	for _, r := range refs {
		if r != "null" {
			return true
		}
	}
	return false
}

// emitValuesMap adds the BTF map definition of vm to m, whose values member is an array of pointers to function
// prototypes for a prog array, or to the definition of the maps a map of maps holds, points vm's variable at it, and
// gives the variable vm's programs or maps after its members. intType is a reference to the debug type of a C int,
// and defs holds each map's definition, by the map's name.
func emitValuesMap(m *ir.Module, intType string, vm valuesMap, defs map[string]mapDefinition) error {
	var target string
	if vm.programs {
		// int (void *), as C's __array(values, int(void *)) declares.
		ptr := m.AddMetadata("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)")
		target = m.AddMetadata(fmt.Sprintf("!DISubroutineType(types: !{%s, %s})", intType, ptr))
	} else {
		inner, err := innerDefinition(vm, defs)
		if err != nil {
			return err
		}
		target = emitMapDefStruct(m, intType, inner.fields, inner.values, inner.types, "")
	}
	ptr := m.AddMetadata(fmt.Sprintf("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64)", target))
	subrange := m.AddMetadata("!DISubrange(count: -1)")
	array := m.AddMetadata(fmt.Sprintf("!DICompositeType(tag: DW_TAG_array_type, baseType: %s, elements: !{%s})",
		ptr, subrange))
	ref := emitMapDefStruct(m, intType, vm.fields, vm.values, vm.types, array)
	if err := repointMapVarType(m, vm.g, ref); err != nil {
		return err
	}
	rewriteMapGlobal(vm.g, len(vm.fields)+len(vm.types), vm.refs)
	return nil
}

// innerDefinition returns the definition of the maps vm, a map of maps, holds: its Inner, or the definition of its
// first map, in defs, without the pinning member, which loaders refuse in the definition of an inner map. It returns
// an error for a value that is not a map.
func innerDefinition(vm valuesMap, defs map[string]mapDefinition) (mapDefinition, error) {
	var inner *mapDefinition
	if vm.inner != nil {
		inner = vm.inner
	}
	for i, r := range vm.refs {
		if r == "null" {
			continue
		}
		def, ok := defs[ir.RefName(r)]
		if !ok {
			return mapDefinition{}, fmt.Errorf("its Values[%d], %s, is not a map", i, ir.RefName(r))
		}
		if inner == nil {
			inner = &def
		}
	}
	if inner == nil {
		return mapDefinition{}, errors.New("give it an Inner, the definition of the maps it holds, or Values")
	}
	unpinned := mapDefinition{types: inner.types}
	for i, f := range inner.fields {
		if f.cName != "pinning" {
			unpinned.fields = append(unpinned.fields, f)
			unpinned.values = append(unpinned.values, inner.values[i])
		}
	}
	return unpinned, nil
}
