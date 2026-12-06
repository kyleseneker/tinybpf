package transform

import (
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
	entryIdx int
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
func collectValuesMaps(m *ir.Module, metaByID map[int]*ir.MetadataNode) ([]valuesMap, []error) {
	globals := make(map[string]*ir.Global, len(m.Globals))
	for _, g := range m.Globals {
		globals[g.Name] = g
	}
	var maps []valuesMap
	var errs []error
	for i, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		var vm valuesMap
		var err error
		switch g := e.Global; {
		case g.Type == bpfPackageProgArray:
			vm, err = readProgArray(g, globals)
		case strings.HasPrefix(g.Type, bpfPackageMapOfMapsPrefix):
			vm, err = readMapOfMaps(g, globals, metaByID)
		default:
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w", e.Global.Name, err))
			continue
		}
		vm.entryIdx, vm.name = i, e.Global.Name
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

// readMapOfMaps reads a bpf.MapOfMaps global: its integer fields, its key type, the definition of the maps it holds,
// and the maps in its Values.
func readMapOfMaps(g *ir.Global, globals map[string]*ir.Global, metaByID map[int]*ir.MetadataNode) (valuesMap, error) {
	init := strings.TrimSpace(g.Initializer)
	if isZeroInitializer(init) {
		return valuesMap{}, errors.New("give it a Type, MaxEntries, and an Inner or Values")
	}
	fields := splitAggregate(strings.TrimSuffix(strings.TrimPrefix(init, "{"), "}"))
	if len(fields) != mapOfMapsFields {
		return valuesMap{}, fmt.Errorf("its initializer has %d fields, want %d: %s", len(fields), mapOfMapsFields, init)
	}
	ints := parseI32Initializer(strings.Join(fields[:len(typedMapFields)], ","))
	if ints == nil {
		return valuesMap{}, fmt.Errorf("give each field a constant value: %s", init)
	}
	gv, err := globalVarDI(g, metaByID)
	if err != nil {
		return valuesMap{}, err
	}
	if gv == nil {
		return valuesMap{}, errors.New("it has no debug information")
	}
	members := compositeMembers(gv.Fields["type"], metaByID)
	if members["key"] == "" || members["Inner"] == "" {
		return valuesMap{}, errors.New("its debug type has no key and Inner members")
	}
	inner, err := readInnerMap(fields[mapOfMapsInnerField], members["Inner"], metaByID)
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
	if ints[0] == mapTypeHashOfMaps && hasRef(refs) && pointeeSize(members["key"], metaByID) != 4 {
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

// readInnerMap reads a map of maps' Inner, field, a bpf.Map or bpf.MapDef whose debug type ref refers to. It returns
// nil when Inner is zero, for the definition of the map of maps' first map.
func readInnerMap(field, ref string, metaByID map[int]*ir.MetadataNode) (*mapDefinition, error) {
	typ, val := splitTypedValue(field)
	var def mapDefinition
	switch {
	case strings.HasPrefix(typ, bpfPackageMapPrefix):
		members := compositeMembers(ref, metaByID)
		if members["key"] == "" || members["value"] == "" {
			return nil, errors.New("the debug type of its Inner has no key and value members")
		}
		def.fields = typedMapFields
		def.types = []mapTypeMember{{cName: "key", ref: members["key"]}, {cName: "value", ref: members["value"]}}
	case typ == bpfPackageMapDef:
		def.fields = mapFields[:len(mapFields)-1]
	default:
		return nil, fmt.Errorf("its Inner, a %s, is not a bpf.Map or a bpf.MapDef", typ)
	}
	ints, err := leadingInts(val, len(def.fields))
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
	fields := splitAggregate(strings.TrimSuffix(strings.TrimPrefix(init, "{"), "}"))
	if len(fields) < n {
		return nil, fmt.Errorf("its initializer has %d fields, want at least %d: %s", len(fields), n, init)
	}
	ints := parseI32Initializer(strings.Join(fields[:n], ","))
	if ints == nil {
		return nil, fmt.Errorf("give each field a constant value: %s", init)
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
		return nil, nil, fmt.Errorf("%s holds %d pointers, not %d", backing.Name, len(words), n)
	}
	return words[:n], backing, nil
}

// pointeeSize returns the size in bytes of the type that ref, a pointer's debug type, points to, or 0 if its debug
// information gives none.
func pointeeSize(ref string, metaByID map[int]*ir.MetadataNode) int {
	ptr := metaByID[parseMetaID(ref)]
	if ptr == nil {
		return 0
	}
	t := resolveTypedefs(metaByID[parseMetaID(ptr.Fields["baseType"])], metaByID)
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

// emitValuesMap appends the BTF map definition of vm, whose values member is an array of pointers to function
// prototypes for a prog array, or to the definition of the maps a map of maps holds, points vm's variable at it, and
// gives the variable vm's programs or maps after its members. defs holds each map's definition, by the map's name. It
// returns the next free metadata ID.
func emitValuesMap(m *ir.Module, next, intTypeID int, vm valuesMap, defs map[string]mapDefinition,
	metaByID map[int]*ir.MetadataNode) (int, error) {
	var target string
	if vm.programs {
		// int (void *), as C's __array(values, int(void *)) declares.
		appendMetaEntryToModule(m, fmt.Sprintf("!%d = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)", next))
		appendMetaEntryToModule(m, fmt.Sprintf("!%d = !DISubroutineType(types: !{!%d, !%d})", next+1, intTypeID, next))
		target = fmt.Sprintf("!%d", next+1)
		next += 2
	} else {
		inner, err := innerDefinition(vm, defs)
		if err != nil {
			return next, err
		}
		var innerID int
		innerID, next = emitMapDefStruct(m, next, intTypeID, inner.fields, inner.values, inner.types, "")
		target = fmt.Sprintf("!%d", innerID)
	}
	ptrID, rangeID, arrayID := next, next+1, next+2
	next += 3
	appendMetaEntryToModule(m, fmt.Sprintf("!%d = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64)", ptrID, target))
	appendMetaEntryToModule(m, fmt.Sprintf("!%d = !DISubrange(count: -1)", rangeID))
	appendMetaEntryToModule(m, fmt.Sprintf("!%d = !DICompositeType(tag: DW_TAG_array_type, baseType: !%d, elements: !{!%d})",
		arrayID, ptrID, rangeID))
	var structID int
	structID, next = emitMapDefStruct(m, next, intTypeID, vm.fields, vm.values, vm.types, fmt.Sprintf("!%d", arrayID))
	g := m.Entries[vm.entryIdx].Global
	if err := repointMapVarType(g, metaByID, structID); err != nil {
		return next, err
	}
	rewriteValuesMapGlobal(g, len(vm.fields)+len(vm.types), vm.refs)
	return next, nil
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
		def, ok := defs[symbolName(r)]
		if !ok {
			return mapDefinition{}, fmt.Errorf("its Values[%d], %s, is not a map", i, r)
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

// rewriteValuesMapGlobal replaces a map's type and initializer with n pointers, the members of its BTF map definition
// before values, then refs, the program or map at each index, as C's initializer of values gives them.
func rewriteValuesMapGlobal(g *ir.Global, n int, refs []string) {
	members := strings.TrimSuffix(strings.Repeat("ptr, ", n), ", ")
	g.Type, g.Initializer = "{ "+members+" }", "zeroinitializer"
	if len(refs) > 0 {
		array := fmt.Sprintf("[%d x ptr]", len(refs))
		elems := make([]string, len(refs))
		for i, r := range refs {
			elems[i] = "ptr " + r
		}
		g.Type = "{ " + members + ", " + array + " }"
		g.Initializer = "{ " + strings.TrimSuffix(strings.Repeat("ptr null, ", n), ", ") + ", " + array + " [" +
			strings.Join(elems, ", ") + "] }"
	}
	g.Align, g.Modified = 8, true
}

// removeValuesBacking removes the arrays that held the values maps' programs and maps in the Go program, which nothing
// refers to once the maps hold them.
func removeValuesBacking(m *ir.Module, maps []valuesMap) {
	refs := buildModuleIdentRefs(m)
	for _, vm := range maps {
		if vm.backing == nil {
			continue
		}
		for i := range m.Entries {
			if m.Entries[i].Global == vm.backing && !identReferencedElsewhere(refs, "@"+vm.backing.Name, i) {
				m.Entries[i].Removed = true
			}
		}
	}
}
