package transform

//go:generate go run gen.go

import (
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// helperIDs maps the helperKey of each helper's Go name, such as bpfMapLookupElem, to its kernel ID.
var helperIDs = make(map[string]int64, len(bpfHelperNames))

// init fills helperIDs.
func init() {
	for id, name := range bpfHelperNames {
		if name != "" {
			helperIDs[helperKey(helperGoName(id))] = int64(id)
		}
	}
}

// helperGoName returns the Go name of the helper whose ID is id: bpf plus its name in camel case, such as
// bpfMapLookupElem for bpf_map_lookup_elem.
func helperGoName(id int) string {
	return snakeToCamel("bpf_" + bpfHelperNames[id])
}

// helperKey normalizes a helper's Go name for lookup, ignoring case and underscores, so bpfGetCurrentUIDGID,
// bpfGetCurrentUidGid, and bpf_get_current_uid_gid all name bpf_get_current_uid_gid.
func helperKey(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", ""))
}

// snakeToCamel converts "bpf_map_lookup_elem" to "bpfMapLookupElem".
func snakeToCamel(s string) string {
	parts := strings.Split(s, "_")
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(parts[0])
	for _, p := range parts[1:] {
		if p == "" {
			continue
		}
		b.WriteByte(p[0] - 'a' + 'A')
		b.WriteString(p[1:])
	}
	return b.String()
}

// helperCallee returns the callee of a call of the helper whose ID is id, as the kernel calls it: inttoptr (i64 1 to
// ptr).
func helperCallee(id int64) string {
	return "inttoptr (i64 " + strconv.FormatInt(id, 10) + " to ptr)"
}

// calleeHelperID returns the ID of the helper that callee, a call's callee, calls, and reports whether helperCallee
// wrote it.
func calleeHelperID(callee string) (int64, bool) {
	s, ok := strings.CutPrefix(callee, "inttoptr (i64 ")
	s, closed := strings.CutSuffix(s, " to ptr)")
	id, err := strconv.ParseUint(s, 10, 63)
	return int64(id), ok && closed && err == nil
}

// eachHelperCall calls f with each call of a helper in m, as rewrite-helpers writes them: the helper's ID, the call,
// and the definitions of the local values of the function that makes it.
func eachHelperCall(m *ir.Module, f func(id int64, inst *ir.Instruction, defs map[string]*ir.Instruction)) {
	eachCall(m, func(inst *ir.Instruction, defs map[string]*ir.Instruction) {
		if id, ok := calleeHelperID(inst.Call.Callee); ok {
			f(id, inst, defs)
		}
	})
}

// eachCall calls f with each call in m, and the definitions of the local values of the function that makes it.
func eachCall(m *ir.Module, f func(inst *ir.Instruction, defs map[string]*ir.Instruction)) {
	for _, fn := range m.Functions {
		defs := ssaDefs(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Call != nil {
					f(inst, defs)
				}
			}
		}
	}
}
