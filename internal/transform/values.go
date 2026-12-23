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
	for agg := defs[def.Operands[0].Value]; agg != nil && agg.Op == "insertvalue"; agg = defs[agg.Operands[0].Value] {
		switch {
		case slices.Equal(agg.Indices, def.Indices):
			return elementValue(agg.Operands[1].Value, defs)
		case agg.Indices[0] == def.Indices[0]: // a part of the element, or a struct that it is part of
			return v
		}
	}
	return v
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
