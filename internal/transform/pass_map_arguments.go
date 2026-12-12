package transform

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// mapArgumentHint is the hint for helper calls given something other than a map.
const mapArgumentHint = "give a helper the map variable itself, as counts.Lookup or unsafe.Pointer(&counts) do; a " +
	"copy of a map, such as m := counts makes, and other variables are not maps"

// mapArgumentsModule fails the build for each call of a helper that takes a map, such as bpf_map_lookup_elem, whose
// map argument is a local variable or a variable outside .maps, as when a program copies a map, which the verifier
// rejects at load. It runs after opt, which inlines the map's methods into their callers, so the argument is the map
// a program names. A map from elsewhere, such as a callback's parameter or a map of maps' lookup, is the verifier's
// to check.
func mapArgumentsModule(m *ir.Module) error {
	globals := m.GlobalsByName()
	var errs []error
	for _, fn := range m.Functions {
		defs := make(map[string]*ir.Instruction)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.SSAName != "" {
					defs[inst.SSAName] = inst
				}
			}
		}
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				id, arg, ok := mapArgument(inst)
				if !ok {
					continue
				}
				if what := notMap(arg, defs, globals, make(map[string]bool)); what != "" {
					errs = append(errs, fmt.Errorf("bpf_%s is given %s, not a map%s", bpfHelperNames[id], what,
						inParens(sourceLoc(m, inst))))
				}
			}
		}
	}
	return diag.WrapErrors(diag.StageOpt, "map-arguments", errs, mapArgumentHint)
}

// reHelperCallee matches the callee of a helper call, as rewrite-helpers writes it, capturing the helper's ID.
var reHelperCallee = regexp.MustCompile(`^inttoptr \(i64 (\d+) to ptr\)$`)

// mapArgument returns the helper ID and map argument of inst if it calls a helper that takes a map.
func mapArgument(inst *ir.Instruction) (int64, string, bool) {
	if inst.Call == nil {
		return 0, "", false
	}
	mat := reHelperCallee.FindStringSubmatch(inst.Call.Callee)
	if mat == nil {
		return 0, "", false
	}
	id, err := strconv.ParseInt(mat[1], 10, 64)
	if err != nil {
		return 0, "", false
	}
	i, ok := bpfHelperMapArgs[id]
	arg := inst.Call.Arg(i)
	if !ok || arg == "" {
		return 0, "", false
	}
	return id, operandValue(arg), true
}

// operandValue returns the value of arg, a typed operand such as "ptr nonnull @counts", as valueRef reads it.
func operandValue(arg string) string {
	_, v := ir.SplitTypedValue(arg)
	return valueRef(v)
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

// notMap describes v, a value of the function whose instructions by SSA name are defs, if it is certainly not a map:
// "variable total" for a variable outside .maps, "a local variable" for one on the stack, and "nil" for a null pointer.
// It returns "" for a map and for a value it cannot tell about, such as a parameter or a load. It follows phis,
// selects, and getelementptrs to the values they choose between or offset; seen holds those already followed.
func notMap(v string, defs map[string]*ir.Instruction, globals map[string]*ir.Global, seen map[string]bool) string {
	switch {
	case v == "null":
		return "nil"
	case strings.HasPrefix(v, "@"):
		if g := globals[ir.RefName(v)]; g != nil && g.Section != ".maps" {
			return "variable " + g.Name
		}
		return ""
	case !strings.HasPrefix(v, "%") || seen[v]:
		return ""
	}
	seen[v] = true
	def := defs[v]
	switch {
	case def == nil:
		return ""
	case def.Alloca != nil:
		return "a local variable"
	case def.GEP != nil:
		return notMap(def.GEP.Base, defs, globals, seen)
	}
	for _, chosen := range chosenValues(def) {
		if what := notMap(chosen, defs, globals, seen); what != "" {
			return what
		}
	}
	return ""
}

// chosenValues returns the values inst, a phi or select, chooses between, or nil for another instruction.
func chosenValues(inst *ir.Instruction) []string {
	switch inst.Op {
	case "phi":
		_, values, _ := phiIncoming(inst.Operands)
		for i, v := range values {
			values[i] = valueRef(v)
		}
		return values
	case "select":
		if ops := ir.SplitOperands(inst.Operands); len(ops) == 3 {
			return []string{operandValue(ops[1]), operandValue(ops[2])}
		}
	}
	return nil
}
