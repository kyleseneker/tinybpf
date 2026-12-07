package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// symbolRename renames a symbol: each reference oldRef, such as @main.events, becomes newRef.
type symbolRename struct {
	oldRef string
	newRef string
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
func applyRenames(m *ir.Module, renames []symbolRename) {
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
func applyRenamesToFunction(fn *ir.Function, renames []symbolRename) {
	ir.EnsureBlocks(fn)
	fn.Modified = true
	for _, r := range renames {
		renameInFunction(fn, r.oldRef, r.newRef)
	}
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
