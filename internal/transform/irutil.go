package transform

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// isRuntimeFunc reports whether name belongs to TinyGo's runtime.
func isRuntimeFunc(name string) bool {
	if name == "main" || name == "__dynamic_loader" {
		return true
	}
	for _, prefix := range []string{"tinygo_", "runtime.", "internal/"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// isRuntimeFuncInModule reports whether fn is a TinyGo runtime function by symbol name or DISubprogram name.
func isRuntimeFuncInModule(fn *ir.Function, metaByID map[int]*ir.MetadataNode) bool {
	if isRuntimeFunc(fn.Name) {
		return true
	}
	for _, ma := range fn.Metadata {
		if ma.Key != "dbg" {
			continue
		}
		if sp := metaByID[parseMetaID(ma.Value)]; sp != nil && sp.Kind == "DISubprogram" {
			return isRuntimeFunc(sp.Fields["name"])
		}
	}
	return false
}

// isRuntimeGlobal reports whether a global name belongs to the TinyGo runtime or standard library.
func isRuntimeGlobal(name string) bool {
	for _, prefix := range []string{"runtime.", "internal/", "reflect.", ".string", "llvm."} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// bpfPackage is the import path of the bpf package, whose helper declarations and MapDef type tinybpf recognizes
// alongside the bpfXxx functions and bpfMapDef type a program declares itself.
const bpfPackage = "github.com/kyleseneker/tinybpf/bpf"

// bpfPackageMapDef is the bpf package's MapDef type as LLVM IR names it.
const bpfPackageMapDef = `%"` + bpfPackage + `.MapDef"`

// bpfPackageMapPrefix starts the name LLVM IR gives an instance of the bpf package's generic Map type, such as
// %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]".
const bpfPackageMapPrefix = `%"` + bpfPackage + `.Map[`

// bpfPackageProgArray is the bpf package's ProgArray type as LLVM IR names it.
const bpfPackageProgArray = `%"` + bpfPackage + `.ProgArray"`

// bpfPackageMapOfMapsPrefix starts the name LLVM IR gives an instance of the bpf package's generic MapOfMaps type, such
// as %"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]]".
const bpfPackageMapOfMapsPrefix = `%"` + bpfPackage + `.MapOfMaps[`

// isMapType reports whether t, an LLVM type, is a map's: the bpf package's MapDef or ProgArray, an instance of its Map
// or MapOfMaps, or a program's bpfMapDef. A type that only holds maps, such as an array of them, is not.
func isMapType(t string) bool {
	return isMapDefType(t) || t == bpfPackageProgArray || isGenericInstance(t, bpfPackageMapPrefix) ||
		isGenericInstance(t, bpfPackageMapOfMapsPrefix)
}

// isMapDefType reports whether t, an LLVM type, is that of a map definition of fields alone: the bpf package's MapDef,
// or a program's bpfMapDef, such as %main.bpfMapDef.
func isMapDefType(t string) bool {
	return t == bpfPackageMapDef || reProgramMapDefType.MatchString(t)
}

// reProgramMapDefType matches the LLVM type of a program's own bpfMapDef.
var reProgramMapDefType = regexp.MustCompile(`^%(?:[\w.]*\.)?bpfMapDef$`)

// isGenericInstance reports whether t, an LLVM type, is an instance of the generic type whose name starts with
// prefix, such as %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]" for bpfPackageMapPrefix.
func isGenericInstance(t, prefix string) bool {
	return strings.HasPrefix(t, prefix) && strings.HasSuffix(t, `]"`)
}

const (
	memsetIntrinsicName = "llvm.memset.p0.i64"
	memsetDecl          = "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)"
)

// parseMetaID extracts the numeric ID from a metadata reference like "!42" or a full definition line, returning -1 on failure.
func parseMetaID(s string) int {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '!' || s[1] < '0' || s[1] > '9' {
		return -1
	}
	n := int(s[1] - '0')
	for i := 2; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// isIdentCharByte reports whether c is valid in an LLVM identifier.
func isIdentCharByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '.'
}

// firstCommaArg returns the first comma-delimited argument, trimmed.
func firstCommaArg(args string) string {
	return strings.TrimSpace(strings.SplitN(args, ",", 2)[0])
}

// findSSADef returns the instruction in blocks that defines ssaName, or nil.
func findSSADef(blocks []*ir.BasicBlock, ssaName string) *ir.Instruction {
	for _, block := range blocks {
		for _, inst := range block.Instructions {
			if inst.SSAName == ssaName {
				return inst
			}
		}
	}
	return nil
}

// renameInFunction replaces all occurrences of old with new in a function's
// define line and all instructions, handling both AST-modified and raw instructions.
func renameInFunction(fn *ir.Function, old, new string) {
	fn.Raw = replaceSymbol(fn.Raw, old, new)
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			renameInInstruction(inst, old, new)
		}
	}
}

// renameInInstruction replaces all occurrences of old with new in an instruction, in its Raw text and its parsed
// fields alike, so a pass that reads the fields after a rename sees the new name whether or not the instruction was
// modified.
func renameInInstruction(inst *ir.Instruction, old, new string) {
	if !strings.Contains(inst.Raw, old) && !inst.Modified {
		return
	}
	inst.Raw = replaceSymbol(inst.Raw, old, new)
	switch inst.Kind {
	case ir.InstCall:
		if inst.Call != nil {
			inst.Call.Callee = replaceSymbol(inst.Call.Callee, old, new)
			inst.Call.Args = replaceSymbol(inst.Call.Args, old, new)
		}
	case ir.InstGEP:
		if inst.GEP != nil {
			inst.GEP.Base = replaceSymbol(inst.GEP.Base, old, new)
			for j, idx := range inst.GEP.Indices {
				inst.GEP.Indices[j] = replaceSymbol(idx, old, new)
			}
		}
	}
}

// replaceSymbol replaces each whole-symbol occurrence of old (e.g. "@main.x") in s, leaving longer symbols such as "@main.xy" alone.
func replaceSymbol(s, old, new string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, old)
		if i < 0 {
			if b.Len() == 0 {
				return s
			}
			b.WriteString(s)
			return b.String()
		}
		end := i + len(old)
		b.WriteString(s[:i])
		if end < len(s) && (isIdentCharByte(s[end]) || s[end] == '$' || s[end] == '-') {
			b.WriteString(old)
		} else {
			b.WriteString(new)
		}
		s = s[end:]
	}
}

// findFirstFuncEntry returns the index of the first non-removed declare or function entry, or -1.
func findFirstFuncEntry(m *ir.Module) int {
	for i, e := range m.Entries {
		if !e.Removed && (e.Kind == ir.TopDeclare || e.Kind == ir.TopFunction) {
			return i
		}
	}
	return -1
}

// entryTextLines returns the raw text lines that should be scanned for references in the given entry.
func entryTextLines(e ir.TopLevelEntry) []string {
	if e.Kind == ir.TopFunction && e.Function != nil {
		fn := e.Function
		if fn.Modified && len(fn.Blocks) > 0 {
			lines := make([]string, 0, 1+len(fn.Blocks)*4)
			lines = append(lines, fn.Raw)
			for _, block := range fn.Blocks {
				for _, inst := range block.Instructions {
					if inst.Modified {
						lines = append(lines, ir.SerializeInstruction(inst))
					} else {
						lines = append(lines, inst.Raw)
					}
				}
			}
			return lines
		}
		lines := make([]string, 0, 1+len(fn.BodyRaw))
		lines = append(lines, fn.Raw)
		lines = append(lines, fn.BodyRaw...)
		return lines
	}
	if e.Kind == ir.TopGlobal && e.Global != nil && e.Global.Modified {
		// A modified global is written from its fields, which its raw text may no longer match.
		return []string{ir.SerializeGlobal(e.Global)}
	}
	return []string{e.Raw}
}

// unquotedCallee returns the name of the function inst calls, without its @ or quotes, or "" if inst is not a call.
func unquotedCallee(inst *ir.Instruction) string {
	if inst.Call == nil {
		return ""
	}
	return strings.Trim(strings.TrimPrefix(inst.Call.Callee, "@"), `"`)
}

// resolveMetaRefsFromAST follows a metadata elements reference to collect the contained member IDs.
func resolveMetaRefsFromAST(elementsRef string, metaByID map[int]*ir.MetadataNode) []int {
	elemID := parseMetaID(elementsRef)
	if elemID < 0 {
		return nil
	}
	node, ok := metaByID[elemID]
	if !ok {
		return nil
	}
	if len(node.Tuple) == 0 {
		return nil
	}
	var result []int
	seen := make(map[int]bool)
	for _, ref := range node.Tuple {
		id := parseMetaID(ref)
		if id < 0 || seen[id] {
			continue
		}
		seen[id] = true
		if inner, ok := metaByID[id]; ok && inner.Kind == "" && len(inner.Tuple) > 0 {
			for _, innerRef := range inner.Tuple {
				iid := parseMetaID(innerRef)
				if iid >= 0 && !seen[iid] {
					seen[iid] = true
					result = append(result, iid)
				}
			}
		} else {
			result = append(result, id)
		}
	}
	return result
}

// findMaxMetaIDFromModule returns the highest metadata ID used in the module.
func findMaxMetaIDFromModule(m *ir.Module) int {
	maxID := -1
	for _, mn := range m.MetadataNodes {
		if mn.ID > maxID {
			maxID = mn.ID
		}
	}
	for _, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopMetadata {
			continue
		}
		id := parseMetaID(strings.TrimSpace(e.Raw))
		if id > maxID {
			maxID = id
		}
	}
	return maxID
}

// appendMetaEntryToModule appends a raw metadata entry to the module's entry list.
func appendMetaEntryToModule(m *ir.Module, raw string) {
	m.Entries = append(m.Entries, ir.TopLevelEntry{Kind: ir.TopMetadata, Raw: raw})
}

// symbolName returns the name of the symbol ref refers to, such as main$alloc for @"main$alloc", without its sigil and
// quotes.
func symbolName(ref string) string {
	return strings.Trim(strings.TrimPrefix(strings.TrimSpace(ref), "@"), `"`)
}

// sliceBacking returns the global that backs the slice in field i of g's struct initializer, and the slice's length,
// or nil and 0 for a nil slice. globals holds the module's globals by name.
func sliceBacking(g *ir.Global, i int, globals map[string]*ir.Global) (*ir.Global, int, error) {
	init := strings.TrimSpace(g.Initializer)
	if isZeroInitializer(init) {
		return nil, 0, nil
	}
	if !strings.HasPrefix(init, "{") || !strings.HasSuffix(init, "}") {
		return nil, 0, fmt.Errorf("its initializer %q is not a struct", init)
	}
	fields := splitAggregate(init[1 : len(init)-1])
	if i >= len(fields) {
		return nil, 0, fmt.Errorf("its initializer has %d fields, not %d", len(fields), i+1)
	}
	_, val := splitTypedValue(fields[i])
	if isZeroInitializer(val) {
		return nil, 0, nil
	}
	parts := splitAggregate(strings.TrimSuffix(strings.TrimPrefix(val, "{"), "}"))
	if len(parts) != 3 {
		return nil, 0, fmt.Errorf("field %d, %q, is not a slice", i, val)
	}
	ref := strings.TrimSpace(strings.TrimPrefix(parts[0], "ptr"))
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(parts[1], "i64")))
	if err != nil {
		return nil, 0, fmt.Errorf("field %d, %q, has no constant length", i, val)
	}
	if n == 0 {
		return nil, 0, nil
	}
	backing := globals[symbolName(ref)]
	if backing == nil {
		return nil, 0, fmt.Errorf("field %d's elements, %s, are not a global", i, ref)
	}
	return backing, n, nil
}

// pointerWords returns the pointers that val, a constant of type typ made of pointers, holds in order: the symbol each
// points to, such as @f, or null.
func pointerWords(typ, val string) ([]string, error) {
	typ, val = strings.TrimSpace(typ), strings.TrimSpace(val)
	zero := isZeroInitializer(val)
	switch {
	case typ == "ptr":
		if zero {
			return []string{"null"}, nil
		}
		if strings.HasPrefix(val, "@") {
			return []string{val}, nil
		}
		return nil, fmt.Errorf("%q is not a pointer to a symbol", val)
	case strings.HasPrefix(typ, "[") && strings.HasSuffix(typ, "]"):
		count, elemType, ok := strings.Cut(typ[1:len(typ)-1], " x ")
		n, err := strconv.Atoi(strings.TrimSpace(count))
		if !ok || err != nil {
			return nil, fmt.Errorf("%s is not an array type", typ)
		}
		if zero {
			return repeatPointerWords(elemType, n)
		}
		return aggregatePointerWords(val, "[", "]")
	case strings.HasPrefix(typ, "{") && strings.HasSuffix(typ, "}"):
		if !zero {
			return aggregatePointerWords(val, "{", "}")
		}
		var words []string
		for _, t := range splitAggregate(typ[1 : len(typ)-1]) {
			w, err := pointerWords(t, "zeroinitializer")
			if err != nil {
				return nil, err
			}
			words = append(words, w...)
		}
		return words, nil
	default:
		return nil, fmt.Errorf("%s is not a pointer", typ)
	}
}

// repeatPointerWords returns the pointers of n zero values of type typ.
func repeatPointerWords(typ string, n int) ([]string, error) {
	one, err := pointerWords(typ, "zeroinitializer")
	if err != nil {
		return nil, err
	}
	words := make([]string, 0, n*len(one))
	for range n {
		words = append(words, one...)
	}
	return words, nil
}

// aggregatePointerWords returns the pointers of val, an array or struct constant between open and closing, whose
// elements are typed values.
func aggregatePointerWords(val, open, closing string) ([]string, error) {
	if !strings.HasPrefix(val, open) || !strings.HasSuffix(val, closing) {
		return nil, fmt.Errorf("%q is not an aggregate constant", val)
	}
	var words []string
	for _, elem := range splitAggregate(val[len(open) : len(val)-len(closing)]) {
		w, err := pointerWords(splitTypedValue(elem))
		if err != nil {
			return nil, err
		}
		words = append(words, w...)
	}
	return words, nil
}
