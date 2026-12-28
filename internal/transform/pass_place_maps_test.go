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
			name:        "variable that LLVM's linker names a map's type for",
			global:      `@main.x = internal global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer, align 4, !dbg !7`,
			wantLinkage: "internal global",
		},
		{
			name:        "map that LLVM's linker names another type for",
			global:      "%main.flow = type { i32, i32, i32, i32, i32, i32 }\n@main.x = internal global %main.flow zeroinitializer, align 4, !dbg !10",
			wantSection: ".maps",
			wantLinkage: "global",
		},
		{
			name:    "map in another section",
			global:  `@main.x = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer, section ".data", align 4, !dbg !10`,
			wantErr: "map main.x is in section .data, but a map goes in .maps (prog.go:12)",
		},
		{
			name:    "variable in .maps that is not a map",
			global:  `@main.x = global i32 0, section ".maps", align 4, !dbg !7`,
			wantErr: "variable main.x is in section .maps, but is not a map (prog.go:12)\nhint: a map goes in section .maps",
		},
		{
			name:    "array of maps",
			global:  `@main.x = global [2 x %"github.com/kyleseneker/tinybpf/bpf.MapDef"] zeroinitializer, align 4, !dbg !14`,
			wantErr: "variable main.x holds maps, but is not a map (prog.go:12)\nhint: each map must be a package-level variable",
		},
		{
			name: "array of maps and a map in another section",
			global: `@main.x = global [2 x %"github.com/kyleseneker/tinybpf/bpf.MapDef"] zeroinitializer, align 4` + "\n" +
				`@main.y = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer, section ".data", align 4`,
			wantErr: "2 problems:\n  map main.y is in section .data, but a map goes in .maps\n" +
				"  variable main.x holds maps, but is not a map\nhint: a map goes in section .maps",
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
			if g.Section != tt.wantSection || g.Linkage != tt.wantLinkage {
				t.Errorf("global = section %q, linkage %q, want %q, %q", g.Section, g.Linkage, tt.wantSection,
					tt.wantLinkage)
			}
		})
	}
}

func TestGlobalHoldsMap(t *testing.T) {
	const mapDef = `%"github.com/kyleseneker/tinybpf/bpf.MapDef"`
	tests := []struct {
		name   string
		global string
		want   bool
	}{
		{"array of maps", "[2 x " + mapDef + "] zeroinitializer, align 4, !dbg !14", true},
		{"struct holding a map", "%main.pair zeroinitializer, align 4, !dbg !18", true},
		{"variable that LLVM's linker names a map's type for", mapDef + " zeroinitializer, align 4, !dbg !7", false},
		{"array of maps without debug information", "[2 x " + mapDef + "] zeroinitializer, align 4", true},
		{"struct holding a map without debug information", "%main.pair zeroinitializer, align 4", true},
		{"data without debug information", "%main.config zeroinitializer, align 8", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, "%main.pair = type { i32, "+mapDef+" }\n%main.config = type { i32, ptr }\n"+
				"@main.x = internal global "+tt.global+"\n"+closedWorldMeta)
			if got := globalHoldsMap(m, m.Globals[0]); got != tt.want {
				t.Errorf("globalHoldsMap() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHoldsMap(t *testing.T) {
	m := mustParse(t, `!1 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !{!3})
!3 = !DIDerivedType(tag: DW_TAG_member, name: "MaxEntries", baseType: !1, size: 32)
!4 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]", baseType: !2)
!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.flow", baseType: !2)
!6 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 384, elements: !{!7})
!7 = !DISubrange(count: 2, lowerBound: 0)
!8 = !DICompositeType(tag: DW_TAG_structure_type, size: 416, elements: !{!3, !9})
!9 = !DIDerivedType(tag: DW_TAG_member, name: "shards", baseType: !6, size: 384, offset: 32)
!10 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.shards", baseType: !8)
!11 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !10, size: 64)
!12 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 384, elements: !{!7})
`)
	tests := []struct {
		name string
		ref  string
		want bool
	}{
		{"map", "!4", true},
		{"struct of a map's layout", "!5", false},
		{"array of maps", "!6", true},
		{"array of structs of a map's layout", "!12", false},
		{"struct with an array of maps", "!10", true},
		{"pointer to one", "!11", false},
		{"integer", "!1", false},
		{"no type", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := holdsMap(m, tt.ref); got != tt.want {
				t.Errorf("holdsMap(%s) = %v, want %v", tt.ref, got, tt.want)
			}
		})
	}
}
