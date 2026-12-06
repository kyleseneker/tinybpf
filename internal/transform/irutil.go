package transform

import (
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

// isMapDefRef reports whether s refers to a map definition type: a program's bpfMapDef, or the bpf package's MapDef
// or Map.
func isMapDefRef(s string) bool {
	return strings.Contains(s, "bpfMapDef") || strings.Contains(s, bpfPackageMapDef) || isTypedMapRef(s)
}

// isTypedMapRef reports whether s refers to an instance of the bpf package's Map type.
func isTypedMapRef(s string) bool {
	return strings.Contains(s, bpfPackageMapPrefix)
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

// renameInInstruction replaces all occurrences of old with new in an instruction,
// updating both the Raw text and AST fields if the instruction was modified.
func renameInInstruction(inst *ir.Instruction, old, new string) {
	if !strings.Contains(inst.Raw, old) && !inst.Modified {
		return
	}
	inst.Raw = replaceSymbol(inst.Raw, old, new)
	if inst.Modified {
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
