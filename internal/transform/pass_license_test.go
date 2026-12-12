package transform

import (
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestAddLicenseModule(t *testing.T) {
	tests := []struct {
		name        string
		globals     []*ir.Global
		entries     []ir.TopLevelEntry
		functions   []*ir.Function
		wantAdded   bool
		wantGlobals int
	}{
		{
			name: "adds license when missing with func entry",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Raw: "@g = global i32 0"},
				{Kind: ir.TopBlank, Raw: ""},
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "my_func", Raw: "define i32 @my_func() {"}},
				{Kind: ir.TopBlank, Raw: ""},
			},
			functions:   []*ir.Function{{Name: "my_func", Raw: "define i32 @my_func() {"}},
			wantAdded:   true,
			wantGlobals: 1,
		},
		{
			// The slice has no room beyond the function, which used to be sliced past.
			name: "adds license before a function that is the last entry",
			entries: slices.Clip([]ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Raw: "@g = global i32 0"},
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "my_func", Raw: "define i32 @my_func() {"}},
			}),
			functions:   []*ir.Function{{Name: "my_func", Raw: "define i32 @my_func() {"}},
			wantAdded:   true,
			wantGlobals: 1,
		},
		{
			name:        "adds license when no func entry (appends)",
			entries:     []ir.TopLevelEntry{{Kind: ir.TopGlobal, Raw: "@g = global i32 0"}},
			wantAdded:   true,
			wantGlobals: 1,
		},
		{
			name:        "skips when license global exists",
			globals:     []*ir.Global{{Name: "_license", Section: "license"}},
			wantGlobals: 1,
		},
		{
			name: "skips when license in entry Raw",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Global: &ir.Global{Name: "_license"}, Raw: `@_license = global [4 x i8] c"GPL\00", section "license"`},
			},
			wantGlobals: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{
				Globals:   tt.globals,
				Entries:   tt.entries,
				Functions: tt.functions,
			}
			before := len(m.Globals)
			if err := addLicenseModule(m); err != nil {
				t.Fatal(err)
			}
			if tt.wantAdded {
				found := false
				for _, g := range m.Globals {
					if g.Section == "license" {
						found = true
					}
				}
				if !found {
					t.Error("expected license global to be added")
				}
			} else if tt.wantGlobals > 0 {
				if len(m.Globals) != before {
					t.Error("should not add duplicate license")
				}
			}
		})
	}
}
