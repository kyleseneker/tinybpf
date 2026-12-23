package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestSanitizeBTFNamesModule(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr string
	}{
		{
			name: "dots in name and linkageName; distinct and flags preserved",
			in: `!5 = distinct !DISubprogram(name: "main.handle", linkageName: "main.handle", ` +
				`spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)`,
			want: `!5 = distinct !DISubprogram(name: "main_handle", linkageName: "main_handle", ` +
				`spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)`,
		},
		{
			name: "no dot left untouched",
			in:   `!5 = !DISubprogram(name: "handle")`,
			want: `!5 = !DISubprogram(name: "handle")`,
		},
		{
			name: "multiple dots and a slash",
			in:   `!5 = !DISubprogram(name: "internal/task.start.func1")`,
			want: `!5 = !DISubprogram(name: "internal_task_start_func1")`,
		},
		{
			name: "method",
			in:   `!5 = distinct !DISubprogram(name: "(*main.ptRegs).parm2", spFlags: DISPFlagDefinition)`,
			want: `!5 = distinct !DISubprogram(name: "__main_ptRegs__parm2", spFlags: DISPFlagDefinition)`,
		},
		{
			name: "TinyGo string constant",
			in:   `!5 = distinct !DIGlobalVariable(name: "main$string.1", isLocal: true, isDefinition: true)`,
			want: `!5 = distinct !DIGlobalVariable(name: "main_string_1", isLocal: true, isDefinition: true)`,
		},
		{
			name: "pointer type loses name",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6)`,
		},
		{
			name: "pointer type without name untouched",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6)`,
		},
		{
			name: "type of package main, named as its source does",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.stat", baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "stat", baseType: !6)`,
		},
		{
			name: "type of another package, qualified by its package's name",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/x/shared.Event", baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "shared_Event", baseType: !6)`,
		},
		{
			name: "instance of a generic type",
			in: `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Map[uint32, ` +
				`main.stat]", baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "bpf_Map_uint32__stat_", baseType: !6)`,
		},
		{
			name: "composite type",
			in:   `!5 = !DICompositeType(tag: DW_TAG_structure_type, name: "[]main.event", size: 192)`,
			want: `!5 = !DICompositeType(tag: DW_TAG_structure_type, name: "__event", size: 192)`,
		},
		{
			name: "basic type",
			in:   `!5 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)`,
			want: `!5 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)`,
		},
		{
			name: "constant of package main",
			in:   `!5 = distinct !DIGlobalVariable(name: "main.count", isLocal: false, isDefinition: true)`,
			want: `!5 = distinct !DIGlobalVariable(name: "count", isLocal: false, isDefinition: true)`,
		},
		{
			name: "variable of another package",
			in: `@"github.com/x/shared.Count" = internal global i32 0, section ".bss", align 4, !dbg !5

define i32 @prog(ptr %ctx) {
entry:
  %v = load i32, ptr @"github.com/x/shared.Count", align 4
  ret i32 %v
}

!5 = distinct !DIGlobalVariable(name: "github.com/x/shared.Count", linkageName: "github.com/x/shared.Count")`,
			want: `@shared_Count = internal global i32 0, section ".bss", align 4, !dbg !5

define i32 @prog(ptr %ctx) {
entry:
  %v = load i32, ptr @shared_Count, align 4
  ret i32 %v
}

!5 = distinct !DIGlobalVariable(name: "shared_Count", linkageName: "shared_Count")`,
		},
		{
			name: "variables of packages with one name",
			in: `@"x/shared.Count" = internal global i32 0, section ".bss", align 4
@"y/shared.Count" = internal global i32 0, section ".bss", align 4`,
			wantErr: "variable y/shared.Count and x/shared.Count would both be named shared_Count in the object",
		},
		{
			name: "non-type metadata ignored",
			in:   `!5 = !DIFile(filename: "a.b.go", directory: "x.y")`,
			want: `!5 = !DIFile(filename: "a.b.go", directory: "x.y")`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.in + "\n")
			if err != nil {
				t.Fatal(err)
			}
			if err := sanitizeBTFNamesModule(m); tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if got := strings.TrimSpace(ir.Serialize(m)); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestDescribeSymbols(t *testing.T) {
	const local, global = "DISPFlagLocalToUnit | DISPFlagDefinition", "DISPFlagDefinition"
	tests := []struct {
		name      string
		define    string // a function's definition, up to the !dbg !5 attachment, of a subprogram named main.f
		flags     string // the subprogram's
		wantName  string
		wantFlags string
	}{
		{"program", `define i32 @prog(ptr %ctx) section "xdp"`, local, "prog", global},
		{"struct_ops program", `define i32 @countRunning(ptr %ctx) section "struct_ops/countRunning"`, local, "countRunning", global},
		{"program not described as local", `define i32 @prog(ptr %ctx) section "xdp"`, global, "prog", global},
		{"global function", `define weak i32 @hook() section ".text"`, local, "hook", global},
		{"function in .text", `define internal i32 @main.helper() section ".text"`, local, "main.f", local},
		{"function without a section", `define internal i32 @main.helper()`, local, "main.f", local},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.define + " !dbg !5 {\nentry:\n  ret i32 0\n}\n\n" +
				`!5 = distinct !DISubprogram(name: "main.f", linkageName: "main.f", spFlags: ` + tt.flags + ")\n")
			if err != nil {
				t.Fatal(err)
			}
			describeSymbols(m)
			got := m.MetadataNodes[0].Fields
			if got["name"] != tt.wantName || got["linkageName"] != tt.wantName || got["spFlags"] != tt.wantFlags {
				t.Errorf("subprogram named %q, linkage name %q, flags %q, want %q, flags %q", got["name"], got["linkageName"],
					got["spFlags"], tt.wantName, tt.wantFlags)
			}
		})
	}
}

func TestSourceName(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"main.stat", "stat"},
		{"github.com/x/shared.Event", "shared.Event"},
		{"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stat]", "bpf.Map[uint32, stat]"},
		{"func(unsafe.Pointer) int32", "func(unsafe.Pointer) int32"},
		{"map[string]*main.event", "map[string]*event"},
		{"[5]uint32", "[5]uint32"},
		{"internal/task.Task", "task.Task"},
		{"gopkg.in/yaml.v3.Node", "yaml.v3.Node"},
		{"func(...int)", "func(...int)"},
		{"uint32", "uint32"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sourceName(tt.name); got != tt.want {
				t.Errorf("sourceName(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}
