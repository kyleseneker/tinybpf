package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestPlaceMapsModule(t *testing.T) {
	const mapDef = `%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }` + "\n"
	tests := []struct {
		name        string
		global      string
		wantSection string
		wantLinkage string
		wantErr     string
	}{
		{
			name:        "map",
			global:      `@main.events = internal global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer, align 4`,
			wantSection: ".maps",
			wantLinkage: "global",
		},
		{
			name:        "map in .maps",
			global:      `@main.events = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer, section ".maps", align 4`,
			wantSection: ".maps",
			wantLinkage: "global",
		},
		{
			name:        "variable of a program's own map definition type",
			global:      "%main.bpfMapDef = type { i32, i32, i32, i32, i32 }\n" + `@main.x = internal global %main.bpfMapDef zeroinitializer, section ".data", align 4`,
			wantSection: ".data",
			wantLinkage: "internal global",
		},
		{
			name:    "map in another section",
			global:  `@main.x = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer, section ".data", align 4, !dbg !7`,
			wantErr: "map main.x is in section .data, but a map goes in .maps (prog.go:12)",
		},
		{
			name:    "variable in .maps that is not a map",
			global:  `@main.x = global i32 0, section ".maps", align 4, !dbg !7`,
			wantErr: "variable main.x is in section .maps, but is not a map (prog.go:12)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(mapDef + tt.global + "\n" + closedWorldMeta)
			if err != nil {
				t.Fatal(err)
			}
			err = placeMapsModule(m)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("placeMapsModule() = %v, want %q", err, tt.wantErr)
			}
			if tt.wantErr != "" {
				return
			}
			g := m.Globals[0]
			if g.Section != tt.wantSection || g.Linkage != tt.wantLinkage || g.Modified != (tt.wantSection == ".maps") {
				t.Errorf("global = section %q, linkage %q, modified %v, want %q, %q", g.Section, g.Linkage, g.Modified,
					tt.wantSection, tt.wantLinkage)
			}
		})
	}
}
