package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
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
	eachHelperCall(m, func(id int64, inst *ir.Instruction, defs map[string]*ir.Instruction) {
		arg, ok := mapArgument(id, inst.Call)
		if !ok {
			return
		}
		if what := notMap(arg, defs, globals); what != "" {
			errs = append(errs, fmt.Errorf("bpf_%s is given %s, not a map%s", bpfHelperNames[id], what,
				goLine(sourceLoc(m, inst))))
		}
	})
	return fail.WrapErrors(diag.StageOpt, errs, mapArgumentHint)
}

// mapArgument returns the map argument of call, a call of the helper whose ID is id, if the helper takes a map.
func mapArgument(id int64, call *ir.CallInst) (string, bool) {
	i, ok := bpfHelperMapArgs[id]
	arg := call.Arg(i)
	if !ok || arg.Value == "" {
		return "", false
	}
	return arg.Value, true
}

// notMap describes v, a value of the function whose local values defs defines, as describeSource does, if one of the
// values it may be is certainly not a map. It returns "" for a map and for a value it cannot tell about, such as a
// parameter or a load.
func notMap(v string, defs map[string]*ir.Instruction, globals map[string]*ir.Global) string {
	for _, src := range valueSources(v, defs) {
		if g := globals[ir.RefName(src)]; g != nil && g.Section == ".maps" {
			continue
		}
		if what := describeSource(src, defs, globals); what != "" {
			return what
		}
	}
	return ""
}
