package transform

//go:generate go run gen.go

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// helperIDs maps TinyGo-style BPF helper names (e.g. "main.bpfMapLookupElem") to kernel helper IDs.
var helperIDs map[string]int64

// helperIDsByKey maps helperKey of each helper name to its kernel helper ID.
var helperIDsByKey map[string]int64

// init populates helperIDs by converting kernel snake_case names to Go camelCase.
func init() {
	helperIDs = make(map[string]int64, len(bpfHelperNames))
	helperIDsByKey = make(map[string]int64, len(bpfHelperNames))
	for id, name := range bpfHelperNames {
		if name == "" {
			continue
		}
		goName := "main." + snakeToCamel("bpf_"+name)
		helperIDs[goName] = int64(id)
		helperIDsByKey[helperKey(goName)] = int64(id)
	}
}

// helperKey normalizes a helper's Go name for lookup, ignoring case and underscores, so "main.bpfGetCurrentUIDGID",
// "main.bpfGetCurrentUidGid", and "main.bpf_get_current_uid_gid" all name bpf_get_current_uid_gid.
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

// stripTrailingUndef removes the TinyGo context pointer, a last argument ptr undef, from args, a call's arguments.
func stripTrailingUndef(args string) string {
	ops := ir.SplitOperands(args)
	if n := len(ops); n > 0 && ops[n-1] == "ptr undef" {
		return strings.Join(ops[:n-1], ", ")
	}
	return args
}
