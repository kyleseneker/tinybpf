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
	globals := make(map[string]*ir.Global, len(m.Globals))
	for _, g := range m.Globals {
		globals[g.Name] = g
	}
	metaByID := metadataByID(m)
	var errs []error
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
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
						inParens(sourceLoc(metaByID, inst.Raw))))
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
	if inst.Kind != ir.InstCall || inst.Call == nil {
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
	args := splitAggregate(inst.Call.Args)
	if !ok || i >= len(args) {
		return 0, "", false
	}
	return id, operandValue(args[i]), true
}

// operandValue returns the value of arg, a typed operand such as "ptr nonnull @counts": the last field, or the first
// global a constant expression, such as getelementptr (i8, ptr @counts, i64 8), refers to.
func operandValue(arg string) string {
	fields := strings.Fields(arg)
	if len(fields) == 0 {
		return ""
	}
	if last := fields[len(fields)-1]; !strings.HasSuffix(last, ")") {
		return last
	}
	if ref := reGlobalRef.FindString(arg); ref != "" {
		return ref
	}
	return fields[len(fields)-1]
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
		if g := globals[symbolName(v)]; g != nil && g.Section != ".maps" {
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
	case def.Kind == ir.InstAlloca:
		return "a local variable"
	case def.Kind == ir.InstGEP && def.GEP != nil:
		return notMap(def.GEP.Base, defs, globals, seen)
	}
	for _, chosen := range chosenValues(def.Raw) {
		if what := notMap(chosen, defs, globals, seen); what != "" {
			return what
		}
	}
	return ""
}

// rePhiIncoming matches an incoming value of a phi instruction, such as "[ @counts, %entry ]".
var rePhiIncoming = regexp.MustCompile(`\[\s*([^,\s]+),\s*%[^\]]+\]`)

// chosenValues returns the values raw, a phi or select instruction, chooses between, or nil for another instruction.
func chosenValues(raw string) []string {
	_, rhs, ok := strings.Cut(raw, "=")
	if !ok {
		return nil
	}
	rhs = strings.TrimSpace(rhs)
	switch {
	case strings.HasPrefix(rhs, "phi "):
		var values []string
		for _, mat := range rePhiIncoming.FindAllStringSubmatch(rhs, -1) {
			values = append(values, mat[1])
		}
		return values
	case strings.HasPrefix(rhs, "select "):
		ops := splitAggregate(strings.TrimPrefix(rhs, "select "))
		if len(ops) < 3 {
			return nil
		}
		return []string{operandValue(ops[1]), operandValue(ops[2])}
	}
	return nil
}
