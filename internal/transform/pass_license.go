package transform

import (
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// addLicenseModule inserts a GPL license global if one is not already present.
func addLicenseModule(m *ir.Module) {
	for _, g := range m.Globals {
		if g.Section == "license" {
			return
		}
	}
	for _, e := range m.Entries {
		if e.Global != nil && strings.Contains(e.Raw, `section "license"`) {
			return
		}
	}
	newGlobal := &ir.Global{
		Name:        "_license",
		Linkage:     "global",
		Type:        "[4 x i8]",
		Initializer: `c"GPL\00"`,
		Section:     "license",
		Align:       1,
		Modified:    true,
	}
	m.Globals = append(m.Globals, newGlobal)

	insertIdx := findFirstFuncEntry(m)
	entry := ir.TopLevelEntry{
		Kind:   ir.TopGlobal,
		Global: newGlobal,
	}

	if insertIdx >= 0 {
		m.Entries = slices.Insert(m.Entries, insertIdx, entry, ir.TopLevelEntry{Kind: ir.TopBlank, Raw: ""})
	} else {
		m.Entries = append(m.Entries, entry)
	}
}
