package transform

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// --- BTF map field metadata (formerly btfmap.go) ---

// mapFieldInfo pairs a libbpf field name with its Go-source name.
type mapFieldInfo struct {
	goName string
	cName  string
}

// mapFields lists all bpfMapDef fields in order.
var mapFields = []mapFieldInfo{
	{"Type", "type"},
	{"KeySize", "key_size"},
	{"ValueSize", "value_size"},
	{"MaxEntries", "max_entries"},
	{"MapFlags", "map_flags"},
	{"Pinning", "pinning"},
	{"InnerMapFd", "inner_map_fd"},
}

// mapDefTypePattern matches a map definition type in IR: a program's bpfMapDef or the bpf package's MapDef.
var mapDefTypePattern = `(?:%[\w.]*bpfMapDef|` + regexp.QuoteMeta(bpfPackageMapDef) + `)`

// reMapGlobal matches map definition globals with inline initializers.
var reMapGlobal = regexp.MustCompile(
	`^@([\w.]+)\s*=\s*(global|internal global)\s+` + mapDefTypePattern + `\s*\{\s*(.*?)\}`)

// reMapGlobalZero matches zeroinitializer map globals (all fields default to 0).
var reMapGlobalZero = regexp.MustCompile(
	`^@([\w.]+)\s*=\s*(global|internal global)\s+` + mapDefTypePattern + `\s+zeroinitializer`)

// parseI32Initializer extracts integer values from an LLVM IR struct initializer.
func parseI32Initializer(s string) []int {
	parts := strings.Split(s, ",")
	var vals []int
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "i32 ")
		p = strings.TrimSpace(p)
		v, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		vals = append(vals, v)
	}
	return vals
}

// --- Map BTF pass ---

// mapBTFPassModule strips map name prefixes, rewrites map definitions for BTF, and sanitizes DI names.
func mapBTFPassModule(m *ir.Module) error {
	if err := stripMapPrefixModule(m); err != nil {
		return err
	}
	if err := rewriteMapForBTFModule(m); err != nil {
		return err
	}
	stripStringDebugInfoModule(m)
	funcBTFModule(m)
	kernelStructsModule(m)
	sanitizeBTFNamesModule(m)
	return nil
}

// stripMapPrefixModule names each map global for its Go name, as C names a map for its variable: events for
// main.events, and Counts for example.com/pkg.Counts. It updates every reference, and fails for a map whose Go name
// another symbol has.
func stripMapPrefixModule(m *ir.Module) error {
	renames, errs := collectMapRenames(m)
	applyRenames(m, renames)
	return diag.WrapErrors(diag.StageTransform, "map-btf", errs,
		"a map is named for its Go name in the object, as C names a map for its variable: rename one of them")
}

type mapRename struct {
	oldRef string
	newRef string
}

// collectMapRenames returns a rename to its Go name for each map global with a package prefix, and an error for each
// whose Go name another map or a global, function, or declaration has.
func collectMapRenames(m *ir.Module) ([]mapRename, []error) {
	taken := symbolNames(m) // and each renamed map's new name, mapped to its old one
	var renames []mapRename
	var errs []error
	for _, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopGlobal || e.Global == nil || e.Global.Section != ".maps" {
			continue
		}
		name := e.Global.Name
		short := goName(name)
		if short == name || short == "" {
			continue
		}
		if other, ok := taken[short]; ok {
			errs = append(errs, fmt.Errorf("map %s and %s would both be named %s in the object", name, other, short))
			continue
		}
		taken[short] = name
		renames = append(renames, mapRename{oldRef: "@" + ir.QuoteIdent(name), newRef: "@" + ir.QuoteIdent(short)})
	}
	return renames, errs
}

// symbolNames returns the names of m's globals, functions, and declarations, each mapped to itself.
func symbolNames(m *ir.Module) map[string]string {
	names := make(map[string]string)
	for _, e := range m.Entries {
		switch {
		case e.Removed:
		case e.Kind == ir.TopGlobal && e.Global != nil:
			names[e.Global.Name] = e.Global.Name
		case e.Kind == ir.TopFunction && e.Function != nil && !e.Function.Removed:
			names[e.Function.Name] = e.Function.Name
		case e.Kind == ir.TopDeclare && e.Declare != nil && !e.Declare.Removed:
			names[e.Declare.Name] = e.Declare.Name
		}
	}
	return names
}

// goName returns the Go name of sym, the symbol of a package-level variable or function: count for main.count and for
// example.com/pkg.count.
func goName(sym string) string {
	sym = sym[strings.LastIndexByte(sym, '/')+1:]
	return sym[strings.IndexByte(sym, '.')+1:]
}

// applyRenames replaces all occurrences of old references with new ones across all entries.
func applyRenames(m *ir.Module, renames []mapRename) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed {
			continue
		}
		for _, r := range renames {
			e.Raw = replaceSymbol(e.Raw, r.oldRef, r.newRef)
			if e.Kind == ir.TopGlobal && e.Global != nil {
				// A modified global is written from its fields, so its initializer's references are renamed too.
				e.Global.Initializer = replaceSymbol(e.Global.Initializer, r.oldRef, r.newRef)
				if e.Global.Name == symbolName(r.oldRef) {
					e.Global.Name = symbolName(r.newRef)
				}
			}
		}
		if e.Kind == ir.TopFunction && e.Function != nil {
			applyRenamesToFunction(e.Function, renames)
		}
	}
}

// applyRenamesToFunction replaces old references with new ones in a function's instructions.
func applyRenamesToFunction(fn *ir.Function, renames []mapRename) {
	ir.EnsureBlocks(fn)
	fn.Modified = true
	for _, r := range renames {
		renameInFunction(fn, r.oldRef, r.newRef)
	}
}

// rewriteMapForBTFModule converts map definitions, bpfMapDef and MapDef globals and Map globals, to pointer-based BTF
// map definitions, one struct per map, as libbpf reads them.
func rewriteMapForBTFModule(m *ir.Module) error {
	fieldCount, err := detectMapFieldCount(m)
	if err != nil {
		return err
	}
	maps, err := collectMapDefs(m, fieldCount)
	if err != nil {
		return err
	}
	metaByID := metadataByID(m)
	typed, errs := collectTypedMaps(m, metaByID)
	valuesMaps, valuesErrs := collectValuesMaps(m, metaByID)
	errs = append(errs, valuesErrs...)
	if len(maps) == 0 && len(typed) == 0 && len(valuesMaps) == 0 && len(errs) == 0 {
		return nil
	}

	nextID := findMaxMetaIDFromModule(m) + 1
	intTypeID := nextID
	nextID++
	appendMetaEntryToModule(m,
		fmt.Sprintf("!%d = !DIBasicType(name: \"int\", size: 32, encoding: DW_ATE_signed)", intTypeID))

	fields := mapFields[:fieldCount]
	ptrFields := strings.TrimSuffix(strings.Repeat("ptr, ", fieldCount), ", ")
	defs := make(map[string]mapDefinition, len(maps)+len(typed)) // each map's definition, by the map's name
	for _, md := range maps {
		var structID int
		structID, nextID = emitMapDefStruct(m, nextID, intTypeID, fields, md.values, nil, "")
		if err := repointMapVarType(m.Entries[md.entryIdx].Global, metaByID, structID); err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w", md.name, err))
		}
		rewriteMapGlobalInModule(m, md.entryIdx, md.name, ptrFields)
		defs[md.name] = mapDefinition{fields: fields, values: md.values}
	}
	for _, tm := range typed {
		def := mapDefinition{fields: typedMapFields, values: tm.values, types: []mapTypeMember{
			{cName: "key", ref: tm.key}, {cName: "value", ref: tm.value},
		}}
		var structID int
		structID, nextID = emitMapDefStruct(m, nextID, intTypeID, def.fields, def.values, def.types, "")
		if err := repointMapVarType(m.Entries[tm.entryIdx].Global, metaByID, structID); err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w", tm.name, err))
		}
		rewriteTypedMapGlobal(&m.Entries[tm.entryIdx], len(typedMapFields)+2)
		defs[tm.name] = def
	}
	for _, vm := range valuesMaps {
		var err error
		if nextID, err = emitValuesMap(m, nextID, intTypeID, vm, defs, metaByID); err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w", vm.name, err))
		}
	}
	removeValuesBacking(m, valuesMaps)

	return diag.WrapErrors(diag.StageTransform, "map-btf", errs,
		"a map needs the debug information TinyGo emits; build the IR with TinyGo, without -no-debug")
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
	entryIdx   int
	name       string
	values     []int
	key, value string
}

// mapTypeMember is a member of a BTF map definition that gives a type, as C's __type does: its name, and a reference
// to the debug type of a pointer to the type.
type mapTypeMember struct {
	cName, ref string
}

// reTypedMapGlobal matches a bpf.Map global, with its name and its initializer's fields, which are empty for a
// zeroinitializer.
var reTypedMapGlobal = regexp.MustCompile(`^@([\w.]+)\s*=\s*(?:global|internal global)\s+` +
	regexp.QuoteMeta(bpfPackageMapPrefix) + `[^"]*"\s*(?:\{\s*(.*?)\}|zeroinitializer)`)

// collectTypedMaps returns the module's bpf.Map globals, and an error for each it cannot read.
func collectTypedMaps(m *ir.Module, metaByID map[int]*ir.MetadataNode) ([]typedMap, []error) {
	var maps []typedMap
	var errs []error
	for i, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		mat := reTypedMapGlobal.FindStringSubmatch(strings.TrimSpace(e.Raw))
		if mat == nil {
			continue
		}
		tm, err := readTypedMap(e.Global, mat[2], metaByID)
		if err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w", mat[1], err))
			continue
		}
		tm.entryIdx, tm.name = i, mat[1]
		maps = append(maps, tm)
	}
	return maps, errs
}

// readTypedMap reads a bpf.Map global's integer fields from init, its initializer's fields, and its key and value
// types from its debug type, whose key and value members are pointers to them.
func readTypedMap(g *ir.Global, init string, metaByID map[int]*ir.MetadataNode) (typedMap, error) {
	var tm typedMap
	tm.values = make([]int, len(typedMapFields))
	if init != "" {
		parts := strings.Split(init, ",")
		if len(parts) != len(typedMapFields)+2 {
			return tm, fmt.Errorf("initializer has %d fields, want %d: %s", len(parts), len(typedMapFields)+2, init)
		}
		tm.values = parseI32Initializer(strings.Join(parts[:len(typedMapFields)], ","))
		if tm.values == nil {
			return tm, fmt.Errorf("give each field a constant value: %s", init)
		}
	}
	gv, err := globalVarDI(g, metaByID)
	if err != nil {
		return tm, err
	}
	if gv == nil {
		return tm, errors.New("it has no debug information")
	}
	members := compositeMembers(gv.Fields["type"], metaByID)
	tm.key, tm.value = members["key"], members["value"]
	if tm.key == "" || tm.value == "" {
		return tm, errors.New("its debug type has no key and value members")
	}
	return tm, nil
}

// compositeMembers returns the debug types of the members of the struct type ref refers to, through typedefs, by
// member name.
func compositeMembers(ref string, metaByID map[int]*ir.MetadataNode) map[string]string {
	members := map[string]string{}
	if comp := resolveTypedefs(metaByID[parseMetaID(ref)], metaByID); comp != nil {
		for _, id := range resolveMetaRefsFromAST(comp.Fields["elements"], metaByID) {
			if mn := metaByID[id]; mn != nil {
				members[mn.Fields["name"]] = mn.Fields["baseType"]
			}
		}
	}
	return members
}

// rewriteTypedMapGlobal replaces a bpf.Map global's type and initializer with a zeroinitializer of n pointers, the
// members of its BTF map definition.
func rewriteTypedMapGlobal(e *ir.TopLevelEntry, n int) {
	ptrs := "{ " + strings.TrimSuffix(strings.Repeat("ptr, ", n), ", ") + " }"
	g := e.Global
	g.Type, g.Initializer, g.Align, g.Modified = ptrs, "zeroinitializer", 8, true
	e.Raw = reTypedMapGlobal.ReplaceAllString(strings.TrimSpace(e.Raw), "@"+g.Name+" = global "+ptrs+" zeroinitializer")
}

// emitMapDefStruct appends a libbpf-style map definition struct, with a member for each field, its value as the size of
// the array a pointer points to, then a member for each of types, then, unless valuesType is empty, a values member of
// that type, an array of no size, as C's __array(values, ...) declares, and returns its ID and the next free ID.
func emitMapDefStruct(m *ir.Module, next, intTypeID int, fields []mapFieldInfo, values []int,
	types []mapTypeMember, valuesType string) (structID, nextOut int) {
	memberRefs := make([]string, len(fields), len(fields)+len(types))
	for fi, f := range fields {
		subrangeID, arrayID, ptrID, memberID := next, next+1, next+2, next+3
		next += 4
		appendMetaEntryToModule(m,
			fmt.Sprintf("!%d = !DISubrange(count: %d)", subrangeID, values[fi]))
		appendMetaEntryToModule(m,
			fmt.Sprintf("!%d = !DICompositeType(tag: DW_TAG_array_type, baseType: !%d, elements: !{!%d})",
				arrayID, intTypeID, subrangeID))
		appendMetaEntryToModule(m,
			fmt.Sprintf("!%d = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !%d, size: 64)",
				ptrID, arrayID))
		appendMetaEntryToModule(m,
			fmt.Sprintf("!%d = !DIDerivedType(tag: DW_TAG_member, name: \"%s\", baseType: !%d, size: 64, offset: %d)",
				memberID, f.cName, ptrID, fi*64))
		memberRefs[fi] = fmt.Sprintf("!%d", memberID)
	}
	for _, t := range types {
		appendMetaEntryToModule(m,
			fmt.Sprintf("!%d = !DIDerivedType(tag: DW_TAG_member, name: \"%s\", baseType: %s, size: 64, offset: %d)",
				next, t.cName, t.ref, len(memberRefs)*64))
		memberRefs = append(memberRefs, fmt.Sprintf("!%d", next))
		next++
	}
	size := len(memberRefs) * 64
	if valuesType != "" {
		appendMetaEntryToModule(m,
			fmt.Sprintf("!%d = !DIDerivedType(tag: DW_TAG_member, name: \"values\", baseType: %s, offset: %d)",
				next, valuesType, size))
		memberRefs = append(memberRefs, fmt.Sprintf("!%d", next))
		next++
	}
	elemsID, structID := next, next+1
	next += 2
	appendMetaEntryToModule(m, fmt.Sprintf("!%d = !{%s}", elemsID, strings.Join(memberRefs, ", ")))
	appendMetaEntryToModule(m,
		fmt.Sprintf("!%d = !DICompositeType(tag: DW_TAG_structure_type, size: %d, elements: !%d)",
			structID, size, elemsID))
	return structID, next
}

// repointMapVarType sets the type of a map global's DIGlobalVariable to structID.
func repointMapVarType(g *ir.Global, metaByID map[int]*ir.MetadataNode, structID int) error {
	gv, err := globalVarDI(g, metaByID)
	if err != nil || gv == nil {
		return err
	}
	gv.SetValue("type", fmt.Sprintf("!%d", structID))
	return nil
}

// globalVarDI returns the DIGlobalVariable a global's !dbg attachment describes, or nil without debug info.
func globalVarDI(g *ir.Global, metaByID map[int]*ir.MetadataNode) (*ir.MetadataNode, error) {
	if g == nil {
		return nil, nil
	}
	dbg := ""
	for _, ma := range g.Metadata {
		if ma.Key == "dbg" {
			dbg = ma.Value
			break
		}
	}
	if dbg == "" {
		return nil, nil
	}
	gve := metaByID[parseMetaID(dbg)]
	if gve == nil || gve.Kind != "DIGlobalVariableExpression" {
		return nil, fmt.Errorf("!dbg %s is not a DIGlobalVariableExpression", dbg)
	}
	gv := metaByID[parseMetaID(gve.Fields["var"])]
	if gv == nil || gv.Kind != "DIGlobalVariable" {
		return nil, fmt.Errorf("%s var %q is not a DIGlobalVariable", dbg, gve.Fields["var"])
	}
	return gv, nil
}

// metadataByID indexes the module's parsed metadata nodes by numeric ID.
func metadataByID(m *ir.Module) map[int]*ir.MetadataNode {
	byID := make(map[int]*ir.MetadataNode, len(m.MetadataNodes))
	for _, mn := range m.MetadataNodes {
		byID[mn.ID] = mn
	}
	return byID
}

// detectMapFieldCount returns the field count from a bpfMapDef type, defaulting to 5.
func detectMapFieldCount(m *ir.Module) (int, error) {
	for _, td := range m.TypeDefs {
		if isMapDefType(td.Name) {
			fc := len(td.Fields)
			if fc < 5 || fc > 7 {
				return 0, fmt.Errorf("bpfMapDef type has %d fields (expected 5-7): %s", fc, td.Raw)
			}
			return fc, nil
		}
	}
	return 5, nil
}

type astMapDef struct {
	entryIdx int
	name     string
	values   []int
}

// collectMapDefs scans module entries for bpfMapDef globals and parses their initializers.
func collectMapDefs(m *ir.Module, fieldCount int) ([]astMapDef, error) {
	var maps []astMapDef
	var errs []error
	for i, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		trimmed := strings.TrimSpace(e.Raw)
		if mat := reMapGlobal.FindStringSubmatch(trimmed); mat != nil {
			vals := parseI32Initializer(mat[3])
			if vals == nil {
				errs = append(errs, fmt.Errorf("bpfMapDef global %q initializer could not be parsed: %s", mat[1], trimmed))
				continue
			}
			if len(vals) != fieldCount {
				errs = append(errs, fmt.Errorf("bpfMapDef global %q has %d fields but type has %d", mat[1], len(vals), fieldCount))
				continue
			}
			maps = append(maps, astMapDef{entryIdx: i, name: mat[1], values: vals})
			continue
		}
		if mz := reMapGlobalZero.FindStringSubmatch(trimmed); mz != nil {
			maps = append(maps, astMapDef{entryIdx: i, name: mz[1], values: make([]int, fieldCount)})
		}
	}
	if err := diag.WrapErrors(diag.StageTransform, "map-btf", errs,
		"give each map's fields constant values, as in bpf.MapDef{Type: bpf.MapTypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 1024}"); err != nil {
		return nil, err
	}
	return maps, nil
}

// rewriteMapGlobalInModule replaces a bpfMapDef global initializer with a zeroinitializer of pointer fields.
func rewriteMapGlobalInModule(m *ir.Module, entryIdx int, name, ptrFields string) {
	e := &m.Entries[entryIdx]
	replacement := fmt.Sprintf("@%s = global { %s } zeroinitializer", name, ptrFields)

	trimmed := strings.TrimSpace(e.Raw)
	newGlobal := reMapGlobal.ReplaceAllStringFunc(trimmed, func(string) string { return replacement })
	if newGlobal == trimmed {
		newGlobal = reMapGlobalZero.ReplaceAllStringFunc(trimmed, func(string) string { return replacement })
	}
	newGlobal = strings.Replace(newGlobal, "align 4", "align 8", 1)
	e.Raw = newGlobal

	if e.Global != nil && e.Global.Modified {
		e.Global.Type = "{ " + ptrFields + " }"
		e.Global.Initializer = "zeroinitializer"
		if e.Global.Align == 4 {
			e.Global.Align = 8
		}
	}
}

// reStringConstant matches a TinyGo string constant: @"main$string.1" = internal unnamed_addr constant [N x i8] c"...".
var reStringConstant = regexp.MustCompile(`^@"[^"]*\$string(\.\d+)?" = .*unnamed_addr constant `)

// reTrailingDbg matches a trailing !dbg attachment.
var reTrailingDbg = regexp.MustCompile(`, !dbg !\d+$`)

// stripStringDebugInfoModule drops the debug info of TinyGo string constants so they get no BTF variable, as C
// string literals get none.
func stripStringDebugInfoModule(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if !e.Removed && reStringConstant.MatchString(e.Raw) {
			e.Raw = reTrailingDbg.ReplaceAllString(e.Raw, "")
		}
	}
}

// sanitizeBTFNamesModule makes DI metadata names valid BTF identifiers and strips pointer names. It names a type as
// package main's source does, as C names a struct: stat for main.stat, and shared_Event for
// example.com/shared.Event.
func sanitizeBTFNamesModule(m *ir.Module) {
	for _, mn := range m.MetadataNodes {
		isType := false
		switch mn.Kind {
		case "DIBasicType", "DIDerivedType", "DICompositeType":
			isType = true
		case "DIGlobalVariable", "DISubprogram":
		default:
			continue
		}
		if mn.Kind == "DIDerivedType" && mn.Fields["tag"] == "DW_TAG_pointer_type" {
			mn.DeleteField("name")
			continue
		}
		for _, field := range []string{"name", "linkageName"} {
			if v, ok := mn.Fields[field]; ok {
				id := v
				if isType {
					id = sourceTypeName(id)
				}
				if id = btfIdentifier(id); id != v {
					mn.SetString(field, id)
				}
			}
		}
	}
}

// reTypeNameToken matches a token of a Go type's name between its brackets, commas, spaces, and parentheses, such as
// uint32 or github.com/x/shared.Event.
var reTypeNameToken = regexp.MustCompile(`[\w./~-]+`)

// sourceTypeName returns name, a Go type's name as TinyGo's debug information spells it, which qualifies each
// identifier with its package's import path, with each identifier qualified as package main's source does: stat for
// main.stat, shared.Event for github.com/x/shared.Event, and bpf.Map[uint32, stat] for
// github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stat].
func sourceTypeName(name string) string {
	return reTypeNameToken.ReplaceAllStringFunc(name, func(tok string) string {
		dot := strings.LastIndexByte(tok, '.')
		if dot < 0 {
			return tok
		}
		path, ident := tok[:dot], tok[dot+1:]
		if pkg := path[strings.LastIndexByte(path, '/')+1:]; pkg != "main" {
			return pkg + "." + ident
		}
		return ident
	})
}

// btfIdentifier replaces each character the kernel rejects in a BTF type, function, or variable name with an
// underscore, such as the dots, slashes, and parentheses in Go names.
func btfIdentifier(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, name)
}
