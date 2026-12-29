package transform

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// --- BTF map field metadata ---

// mapFieldInfo pairs a libbpf field name with its Go-source name.
type mapFieldInfo struct {
	goName string
	cName  string
}

// mapFields lists bpf.MapDef's fields in order.
var mapFields = []mapFieldInfo{
	{"Type", "type"},
	{"KeySize", "key_size"},
	{"ValueSize", "value_size"},
	{"MaxEntries", "max_entries"},
	{"MapFlags", "map_flags"},
	{"Pinning", "pinning"},
}

// i32Values returns the values of fields, a struct initializer's uint32 fields such as "i32 4", or nil if one is not a
// constant. LLVM prints one above 1<<31-1 as a negative number.
func i32Values(fields []string) []int {
	var vals []int
	for _, f := range fields {
		v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(f, "i32 ")), 10, 64)
		if err != nil {
			return nil
		}
		vals = append(vals, int(uint32(v))) //nolint:gosec // the bits of an i32
	}
	return vals
}

// --- Map BTF pass ---

// mapBTFPassModule names each map for its Go name and rewrites each map's definition to libbpf's BTF map definition.
func mapBTFPassModule(m *ir.Module) error {
	if err := stripMapPrefixModule(m); err != nil {
		return err
	}
	return rewriteMapForBTFModule(m)
}

// stripMapPrefixModule names each map global for its Go name, as C names a map for its variable: events for
// main.events, and Counts for example.com/pkg.Counts. It updates every reference, and fails for a map whose Go name
// another symbol has or the kernel rejects.
func stripMapPrefixModule(m *ir.Module) error {
	errs := applyRenames(m, collectMapRenames(m), "map")
	return fail.WrapErrors(diag.StageTransform, errs,
		"a map is named for its Go name in the object, as C names a map for its variable: give it another name")
}

// collectMapRenames returns a rename to its Go name for each map global.
func collectMapRenames(m *ir.Module) []symbolRename {
	var maps []*ir.Global
	for _, e := range m.Entries {
		if e.Kind == ir.TopGlobal && e.Global != nil && e.Global.Section == ".maps" {
			maps = append(maps, e.Global)
		}
	}
	return goNameRenames(maps)
}

// rewriteMapForBTFModule converts map globals, of the bpf package's MapDef, Map, ProgArray and MapOfMaps, to
// pointer-based BTF map definitions, one struct per map, as libbpf reads them.
func rewriteMapForBTFModule(m *ir.Module) error {
	maps, err := collectMapDefs(m)
	if err != nil {
		return err
	}
	typed, errs := collectTypedMaps(m)
	valuesMaps, valuesErrs := collectValuesMaps(m)
	errs = append(errs, valuesErrs...)
	if len(maps) == 0 && len(typed) == 0 && len(valuesMaps) == 0 && len(errs) == 0 {
		return nil
	}

	intType := m.AddMetadata(`!DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)`)

	defs := make(map[string]mapDefinition, len(maps)+len(typed)) // each map's definition, by the map's name
	for _, md := range maps {
		ref := emitMapDefStruct(m, intType, mapFields, md.values, nil, "")
		if err := repointMapVarType(m, md.g, ref); err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w%s", md.name, err, goLine(globalLoc(m, md.g))))
		}
		rewriteMapGlobal(md.g, len(mapFields), nil)
		defs[md.name] = mapDefinition{fields: mapFields, values: md.values}
	}
	for _, tm := range typed {
		def := mapDefinition{fields: typedMapFields, values: tm.values, types: []mapTypeMember{
			{cName: "key", ref: tm.key}, {cName: "value", ref: tm.value},
		}}
		ref := emitMapDefStruct(m, intType, def.fields, def.values, def.types, "")
		if err := repointMapVarType(m, tm.g, ref); err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w%s", tm.name, err, goLine(globalLoc(m, tm.g))))
		}
		rewriteMapGlobal(tm.g, len(typedMapFields)+2, nil)
		defs[tm.name] = def
	}
	for _, vm := range valuesMaps {
		if err := emitValuesMap(m, intType, vm, defs); err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w%s", vm.name, err, goLine(globalLoc(m, vm.g))))
		}
	}

	return fail.WrapErrors(diag.StageTransform, errs,
		"declare each map as a package-level variable of a bpf package map type with constant fields, as "+
			"docs/writing-go-for-ebpf.md#maps shows")
}

// typedMapFields are the libbpf names of a bpf.Map's integer fields, in their order in the struct.
var typedMapFields = []mapFieldInfo{
	{"Type", "type"},
	{"MaxEntries", "max_entries"},
	{"MapFlags", "map_flags"},
	{"Pinning", "pinning"},
}

// typedMap is a bpf.Map global: its integer fields' values, and its key and value types, as references to the debug
// types of pointers to them.
type typedMap struct {
	g          *ir.Global
	name       string
	values     []int
	key, value string
}

// mapTypeMember is a member of a BTF map definition that gives a type, as C's __type does: its name, and a reference
// to the debug type of a pointer to the type.
type mapTypeMember struct {
	cName, ref string
}

// collectTypedMaps returns the module's bpf.Map globals, and an error for each it cannot read.
func collectTypedMaps(m *ir.Module) ([]typedMap, []error) {
	var maps []typedMap
	var errs []error
	for _, e := range m.Entries {
		if e.Kind != ir.TopGlobal || e.Global == nil ||
			!isGenericInstance(globalTypeName(m, e.Global), bpfPackageMapPrefix) {
			continue
		}
		g := e.Global
		fields, ok := initializerFields(g.Initializer)
		if !ok {
			errs = append(errs, fmt.Errorf("map %q: give each field a constant value%s", g.Name, goLine(globalLoc(m, g))))
			continue
		}
		tm, err := readTypedMap(m, g, fields)
		if err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w%s", g.Name, err, goLine(globalLoc(m, g))))
			continue
		}
		tm.g, tm.name = g, g.Name
		maps = append(maps, tm)
	}
	return maps, errs
}

// initializerFields returns the fields of init, a struct's initializer such as "{ i32 1, i32 4 }", or none for a
// zeroinitializer, and whether init is either.
func initializerFields(init string) ([]string, bool) {
	if init == "zeroinitializer" {
		return nil, true
	}
	inner, ok := strings.CutPrefix(init, "{")
	if !ok {
		return nil, false
	}
	if inner, ok = strings.CutSuffix(inner, "}"); !ok {
		return nil, false
	}
	return ir.SplitOperands(inner), true
}

// readTypedMap reads the integer fields of g, a bpf.Map global of m, from fields, its initializer's fields, and its
// key and value types from its debug type, whose key and value members are pointers to them.
func readTypedMap(m *ir.Module, g *ir.Global, fields []string) (typedMap, error) {
	var tm typedMap
	tm.values = make([]int, len(typedMapFields))
	if len(fields) > 0 {
		if len(fields) != len(typedMapFields)+2 {
			return tm, fmt.Errorf("its initializer has %d fields, want %d", len(fields), len(typedMapFields)+2)
		}
		tm.values = i32Values(fields[:len(typedMapFields)])
		if tm.values == nil {
			return tm, errors.New("give each field a constant value")
		}
	}
	gv, err := globalVar(m, g)
	if err != nil {
		return tm, err
	}
	if gv == nil {
		return tm, errors.New("it has no debug information, which TinyGo emits unless -no-debug turns it off")
	}
	members := compositeMembers(m, gv.Fields["type"])
	tm.key, tm.value = members["key"], members["value"]
	if tm.key == "" || tm.value == "" {
		return tm, errors.New("its debug type has no key and value members")
	}
	return tm, nil
}

// compositeMembers returns the debug types of the members of the struct type of m that ref refers to, through
// typedefs, by member name.
func compositeMembers(m *ir.Module, ref string) map[string]string {
	members := map[string]string{}
	if comp := resolveTypedefs(m, m.Meta(ref)); comp != nil {
		for _, mn := range elements(m, comp) {
			members[mn.Fields["name"]] = mn.Fields["baseType"]
		}
	}
	return members
}

// rewriteMapGlobal replaces a map's type and initializer with n pointers, the members of its BTF map definition before
// any values, then refs, the program or map at each index of a map whose definition ends in values, as C's
// initializer of values gives them.
func rewriteMapGlobal(g *ir.Global, n int, refs []string) {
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
	g.Align = 8
}

// emitMapDefStruct adds a libbpf-style map definition struct to m, with a member for each field, its value as the size
// of the array a pointer points to, then a member for each of types, then, unless valuesType is empty, a values member
// of that type, an array of no size, as C's __array(values, ...) declares, and returns a reference to it. intType is a
// reference to the debug type of a C int.
func emitMapDefStruct(m *ir.Module, intType string, fields []mapFieldInfo, values []int, types []mapTypeMember,
	valuesType string) string {
	memberRefs := make([]string, len(fields), len(fields)+len(types)+1)
	for fi, f := range fields {
		subrange := m.AddMetadata(fmt.Sprintf("!DISubrange(count: %d)", values[fi]))
		array := m.AddMetadata(fmt.Sprintf("!DICompositeType(tag: DW_TAG_array_type, baseType: %s, elements: !{%s})",
			intType, subrange))
		ptr := m.AddMetadata(fmt.Sprintf("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64)", array))
		memberRefs[fi] = m.AddMetadata(fmt.Sprintf(
			"!DIDerivedType(tag: DW_TAG_member, name: \"%s\", baseType: %s, size: 64, offset: %d)", f.cName, ptr, fi*64))
	}
	for _, t := range types {
		memberRefs = append(memberRefs, m.AddMetadata(fmt.Sprintf(
			"!DIDerivedType(tag: DW_TAG_member, name: \"%s\", baseType: %s, size: 64, offset: %d)",
			t.cName, t.ref, len(memberRefs)*64)))
	}
	size := len(memberRefs) * 64
	if valuesType != "" {
		memberRefs = append(memberRefs, m.AddMetadata(fmt.Sprintf(
			"!DIDerivedType(tag: DW_TAG_member, name: \"values\", baseType: %s, offset: %d)", valuesType, size)))
	}
	elems := m.AddMetadata("!{" + strings.Join(memberRefs, ", ") + "}")
	return m.AddMetadata(fmt.Sprintf("!DICompositeType(tag: DW_TAG_structure_type, size: %d, elements: %s)", size, elems))
}

// repointMapVarType sets the type of the DIGlobalVariable of g, a map global of m, to ref, a reference to its map
// definition struct.
func repointMapVarType(m *ir.Module, g *ir.Global, ref string) error {
	gv, err := globalVar(m, g)
	if err != nil || gv == nil {
		return err
	}
	gv.SetValue("type", ref)
	return nil
}

// mapDef is a map declared by a bpf.MapDef: its global and name, and its fields' values.
type mapDef struct {
	g      *ir.Global
	name   string
	values []int
}

// collectMapDefs returns the module's bpf.MapDef globals, each with its fields' values.
func collectMapDefs(m *ir.Module) ([]mapDef, error) {
	typeDefs := m.TypeDefsByName()
	var maps []mapDef
	var errs []error
	for _, e := range m.Entries {
		if e.Kind != ir.TopGlobal || e.Global == nil || globalTypeName(m, e.Global) != bpfPackageMapDef {
			continue
		}
		n := 0 // the fields bpf.MapDef has in the bpf package the program was built with
		if td := typeDefs[e.Global.Type]; td != nil && td.Type != nil {
			n = len(td.Type.Fields)
		}
		md, err := readMapDef(e.Global, n)
		if err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w%s", e.Global.Name, err, goLine(globalLoc(m, e.Global))))
			continue
		}
		maps = append(maps, md)
	}
	if err := fail.WrapErrors(diag.StageTransform, errs,
		"give each map's fields constant values, as in bpf.MapDef{Type: bpf.MapTypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 1024}"); err != nil {
		return nil, err
	}
	return maps, nil
}

// readMapDef reads g, a bpf.MapDef global whose type has n fields, the fields' values from its initializer. n is
// other than mapFields' count when the program was built with a bpf package of another version.
func readMapDef(g *ir.Global, n int) (mapDef, error) {
	if n != len(mapFields) {
		return mapDef{}, fmt.Errorf("its type bpf.MapDef has %d fields, want %d", n, len(mapFields))
	}
	values := make([]int, n)
	fields, ok := initializerFields(g.Initializer)
	if ok && len(fields) > 0 {
		values = i32Values(fields)
	}
	switch {
	case !ok || values == nil:
		return mapDef{}, errors.New("give each field a constant value")
	case len(values) != n:
		return mapDef{}, fmt.Errorf("its initializer has %d fields, want %d", len(values), n)
	}
	return mapDef{g: g, name: g.Name, values: values}, nil
}
