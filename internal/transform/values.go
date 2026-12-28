package transform

import (
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// ssaDefs returns the instructions of fn that define its local values, by name, such as %4.
func ssaDefs(fn *ir.Function) map[string]*ir.Instruction {
	defs := make(map[string]*ir.Instruction)
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.SSAName != "" {
				defs[inst.SSAName] = inst
			}
		}
	}
	return defs
}

// use is an instruction that uses a value, and its block.
type use struct {
	block *ir.BasicBlock
	inst  *ir.Instruction
}

// usesOf returns the uses in fn of the local value named name, without the debug records that name it.
func usesOf(fn *ir.Function, name string) []use {
	var uses []use
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if !inst.DebugRecord() && slices.Contains(inst.Values(), name) {
				uses = append(uses, use{block, inst})
			}
		}
	}
	return uses
}

// valueSources returns the values that v, a value of the function whose local values defs defines, may be or point
// into: it follows phis, selects, and getelementptrs to the values they choose between or offset.
func valueSources(v string, defs map[string]*ir.Instruction) []string {
	var sources []string
	seen := make(map[string]bool)
	var follow func(v string)
	follow = func(v string) {
		v = valueRef(v)
		if seen[v] {
			return
		}
		seen[v] = true
		def := defs[v]
		switch {
		case def != nil && def.Op == "getelementptr":
			follow(def.Operands[0].Value)
		case def != nil && len(chosenValues(def)) > 0:
			for _, chosen := range chosenValues(def) {
				follow(chosen)
			}
		default:
			sources = append(sources, v)
		}
	}
	follow(v)
	return sources
}

// elementValue returns v, a value of the function whose local values defs defines, or, if it is an element of a struct
// that the function builds, such as the length of p[:4], the value the function gives the element.
func elementValue(v string, defs map[string]*ir.Instruction) string {
	def := defs[v]
	if def == nil || def.Op != "extractvalue" {
		return v
	}
	if given, ok := insertedValue(def.Operands[0].Value, def.Indices, defs); ok {
		return elementValue(given, defs)
	}
	return v
}

// elementValues returns the values that def, an extractvalue, may be: what the function gives the element of each struct
// that it builds and chooses between, and each struct there that it doesn't build, such as one it loads.
func elementValues(def *ir.Instruction, defs map[string]*ir.Instruction) []string {
	var values []string
	seen := make(map[string]bool)
	var follow func(agg string)
	follow = func(agg string) {
		v, ok := insertedValue(agg, def.Indices, defs)
		switch from := defs[v]; {
		case seen[v]:
		case !ok && from != nil && len(chosenValues(from)) > 0:
			seen[v] = true
			for _, chosen := range chosenValues(from) {
				follow(chosen)
			}
		default:
			seen[v] = true
			values = append(values, v)
		}
	}
	follow(def.Operands[0].Value)
	return values
}

// insertedValue returns the value that the insertvalues that build agg, a struct, give its element at indices, and true,
// or, if none does, the struct that has the element before them, and false.
func insertedValue(agg string, indices []string, defs map[string]*ir.Instruction) (string, bool) {
	for def := defs[agg]; def != nil && def.Op == "insertvalue"; def = defs[agg] {
		switch {
		case slices.Equal(def.Indices, indices):
			return def.Operands[1].Value, true
		case def.Indices[0] == indices[0]: // a part of the element, or a struct that it is part of
			return agg, false
		}
		agg = def.Operands[0].Value
	}
	return agg, false
}

// valueRef returns v, a value such as @counts or %3, or, if v is a constant expression such as
// getelementptr (i8, ptr @counts, i64 8), the first global it refers to.
func valueRef(v string) string {
	if strings.HasSuffix(v, ")") {
		if refs := ir.GlobalRefs(v); len(refs) > 0 {
			return ir.Ref(refs[0])
		}
	}
	return v
}

// chosenValues returns the values inst, a phi or select, chooses between, or nil for another instruction.
func chosenValues(inst *ir.Instruction) []string {
	var values []string
	switch inst.Op {
	case "phi":
		for _, op := range inst.Operands {
			values = append(values, valueRef(op.Value))
		}
	case "select":
		values = []string{valueRef(inst.Operands[1].Value), valueRef(inst.Operands[2].Value)}
	}
	return values
}

// describeSource describes src, one of valueSources' values, for an error about a value that is not what a helper
// takes: "variable total" for a variable, "a local variable" for one on the stack, "nil" for a null pointer, and "an
// undefined value" for one that is. It returns "" for a value it cannot tell about, such as a parameter or a load.
func describeSource(src string, defs map[string]*ir.Instruction, globals map[string]*ir.Global) string {
	if g := globals[ir.RefName(src)]; g != nil {
		return "variable " + g.Name
	}
	switch def := defs[src]; {
	case src == "null":
		return "nil"
	case isUndefined(src):
		return "an undefined value"
	case def != nil && def.Op == "alloca":
		return "a local variable"
	}
	return ""
}

// isUndefined reports whether v is one of LLVM's undefined values, for which llc sets no register.
func isUndefined(v string) bool {
	return v == "undef" || v == "poison"
}
