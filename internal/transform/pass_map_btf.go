package transform

import (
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
	stripMapPrefixModule(m)
	if err := rewriteMapForBTFModule(m); err != nil {
		return err
	}
	stripStringDebugInfoModule(m)
	funcBTFModule(m)
	sanitizeBTFNamesModule(m)
	return nil
}

// stripMapPrefixModule removes the "main." prefix from map global names and updates all references.
func stripMapPrefixModule(m *ir.Module) {
	renames := collectMapRenames(m)
	if len(renames) == 0 {
		return
	}
	applyRenames(m, renames)
}

type mapRename struct {
	oldRef string
	newRef string
}

// collectMapRenames builds rename pairs for map globals that have a package prefix.
func collectMapRenames(m *ir.Module) []mapRename {
	var renames []mapRename
	for _, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		if e.Global.Section != ".maps" {
			continue
		}
		name := e.Global.Name
		dot := strings.IndexByte(name, '.')
		if dot < 0 {
			continue
		}
		stripped := name[dot+1:]
		if stripped == "" {
			continue
		}
		renames = append(renames, mapRename{
			oldRef: "@" + name,
			newRef: "@" + stripped,
		})
	}
	return renames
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
			if e.Kind == ir.TopGlobal && e.Global != nil && "@"+e.Global.Name == r.oldRef {
				e.Global.Name = r.newRef[1:] // strip leading "@"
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

// rewriteMapForBTFModule converts bpfMapDef globals to pointer-based BTF map definitions, one struct per map.
func rewriteMapForBTFModule(m *ir.Module) error {
	fieldCount, err := detectMapFieldCount(m)
	if err != nil {
		return err
	}

	maps, err := collectMapDefs(m, fieldCount)
	if err != nil {
		return err
	}
	if len(maps) == 0 {
		return nil
	}

	fields := mapFields[:fieldCount]
	ptrFields := strings.TrimSuffix(strings.Repeat("ptr, ", fieldCount), ", ")
	metaByID := metadataByID(m)
	nextID := findMaxMetaIDFromModule(m) + 1

	intTypeID := nextID
	nextID++
	appendMetaEntryToModule(m,
		fmt.Sprintf("!%d = !DIBasicType(name: \"int\", size: 32, encoding: DW_ATE_signed)", intTypeID))

	var errs []error
	for _, md := range maps {
		var structID int
		structID, nextID = emitMapDefStruct(m, nextID, intTypeID, fields, md.values)
		if err := repointMapVarType(m.Entries[md.entryIdx].Global, metaByID, structID); err != nil {
			errs = append(errs, fmt.Errorf("map %q: %w", md.name, err))
		}
		rewriteMapGlobalInModule(m, md.entryIdx, md.name, ptrFields)
	}

	return diag.WrapErrors(diag.StageTransform, "map-btf", errs,
		"a map needs the debug information TinyGo emits; build the IR with TinyGo, without -no-debug")
}

// emitMapDefStruct appends a libbpf-style map definition struct and returns its ID and the next free ID.
func emitMapDefStruct(m *ir.Module, next, intTypeID int, fields []mapFieldInfo, values []int) (structID, nextOut int) {
	memberRefs := make([]string, len(fields))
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
	elemsID, structID := next, next+1
	next += 2
	appendMetaEntryToModule(m, fmt.Sprintf("!%d = !{%s}", elemsID, strings.Join(memberRefs, ", ")))
	appendMetaEntryToModule(m,
		fmt.Sprintf("!%d = !DICompositeType(tag: DW_TAG_structure_type, size: %d, elements: !%d)",
			structID, len(fields)*64, elemsID))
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
		if isMapDefRef(td.Name) {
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

// sanitizeBTFNamesModule makes DI metadata names valid BTF identifiers and strips pointer names.
func sanitizeBTFNamesModule(m *ir.Module) {
	for _, mn := range m.MetadataNodes {
		switch mn.Kind {
		case "DIBasicType", "DIDerivedType", "DICompositeType", "DIGlobalVariable", "DISubprogram":
		default:
			continue
		}
		if mn.Kind == "DIDerivedType" && mn.Fields["tag"] == "DW_TAG_pointer_type" {
			mn.DeleteField("name")
			continue
		}
		for _, field := range []string{"name", "linkageName"} {
			if v, ok := mn.Fields[field]; ok {
				if id := btfIdentifier(v); id != v {
					mn.SetString(field, id)
				}
			}
		}
	}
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
