package transform

import (
	"errors"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestSectionsPassModule(t *testing.T) {
	tests := []struct {
		name           string
		funcName       string
		funcRaw        string
		globalName     string
		globalLinkage  string
		globalInit     string
		globalRaw      string
		sections       map[string]string
		wantGlobalSect string
		wantFuncSect   string
	}{
		{
			name:           "assigns sections to globals and functions",
			funcName:       "probe_connect",
			funcRaw:        "define i32 @probe_connect() {",
			globalName:     "counter",
			globalLinkage:  "global",
			globalInit:     "0",
			globalRaw:      "@counter = global i32 0",
			sections:       map[string]string{"probe_connect": "tracepoint/tcp/tcp_connect"},
			wantGlobalSect: ".bss",
			wantFuncSect:   "tracepoint/tcp/tcp_connect",
		},
		{
			name:           "a global with a value goes in .data",
			funcName:       "probe_connect",
			funcRaw:        "define i32 @probe_connect() {",
			globalName:     "limit",
			globalLinkage:  "global",
			globalInit:     "20",
			globalRaw:      "@limit = global i32 20",
			sections:       map[string]string{"probe_connect": "tracepoint/tcp/tcp_connect"},
			wantGlobalSect: ".data",
			wantFuncSect:   "tracepoint/tcp/tcp_connect",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{Name: tt.funcName, Raw: tt.funcRaw}
			g := &ir.Global{Name: tt.globalName, Linkage: tt.globalLinkage, Initializer: tt.globalInit, Raw: tt.globalRaw}
			m := &ir.Module{
				Globals:   []*ir.Global{g},
				Functions: []*ir.Function{fn},
				Entries: []ir.TopLevelEntry{
					{Kind: ir.TopGlobal, Global: g, Raw: g.Raw},
					{Kind: ir.TopFunction, Function: fn, Raw: fn.Raw},
				},
			}
			if err := sectionsPassModule(m, tt.sections); err != nil {
				t.Fatal(err)
			}
			if g.Section != tt.wantGlobalSect {
				t.Errorf("global section = %q, want %q", g.Section, tt.wantGlobalSect)
			}
			if fn.Section != tt.wantFuncSect {
				t.Errorf("function section = %q, want %q", fn.Section, tt.wantFuncSect)
			}
			if !fn.Modified {
				t.Error("function Modified should be true after sectionsPassModule")
			}
		})
	}
}

func TestAssignProgramSectionsModule(t *testing.T) {
	tests := []struct {
		name         string
		fn           *ir.Function
		sections     map[string]string
		wantSection  string
		wantModified bool
		wantErr      string
	}{
		{
			name:         "section from map",
			fn:           &ir.Function{Name: "kprobe_connect", Raw: "define i32 @kprobe_connect(ptr %ctx) #0 {"},
			sections:     map[string]string{"kprobe_connect": "kprobe/sys_connect"},
			wantSection:  "kprobe/sys_connect",
			wantModified: true,
		},
		{
			name:    "program without a section",
			fn:      &ir.Function{Name: "xdp_prog", Raw: "define i32 @xdp_prog(ptr %ctx) {"},
			wantErr: "program xdp_prog has no section",
		},
		{
			name:        "struct_ops program keeps its section",
			fn:          &ir.Function{Name: "sched_init", Section: "struct_ops/sched_init", Raw: `define i32 @sched_init(ptr %ctx) section "struct_ops/sched_init" {`},
			wantSection: "struct_ops/sched_init",
		},
		{
			name:        "mapped to the section it has",
			fn:          &ir.Function{Name: "xdp_prog", Section: "xdp", Raw: `define i32 @xdp_prog(ptr %ctx) section "xdp" {`},
			sections:    map[string]string{"xdp_prog": "xdp"},
			wantSection: "xdp",
		},
		{
			name:        "mapped to a section other than the one it has",
			fn:          &ir.Function{Name: "xdp_prog", Section: "xdp", Raw: `define i32 @xdp_prog(ptr %ctx) section "xdp" {`},
			sections:    map[string]string{"xdp_prog": "xdp/other"},
			wantSection: "xdp",
			wantErr:     "program xdp_prog is in section xdp, so it cannot be mapped to xdp/other",
		},
		{
			name:        "struct_ops program mapped to another section",
			fn:          &ir.Function{Name: "sched_init", Section: "struct_ops/sched_init", Raw: `define i32 @sched_init(ptr %ctx) section "struct_ops/sched_init" {`},
			sections:    map[string]string{"sched_init": "kprobe/sched_init"},
			wantSection: "struct_ops/sched_init",
			wantErr:     "program sched_init is in section struct_ops/sched_init, so it cannot be mapped to kprobe/sched_init",
		},
		{
			name:        "subprogram is not a program",
			fn:          &ir.Function{Name: "main.helper", Section: ".text", Raw: `define internal i32 @main.helper(ptr %context) section ".text" {`},
			wantSection: ".text",
		},
		{
			name:     "program left out by Programs",
			fn:       &ir.Function{Name: "tc_prog", Removed: true, Raw: "define i32 @tc_prog(ptr %ctx) {"},
			sections: map[string]string{"tc_prog": "tc"},
		},
		{
			name:     "section for a function the module lacks",
			fn:       &ir.Function{Name: "xdp_prog", Removed: true, Raw: "define i32 @xdp_prog(ptr %ctx) {"},
			sections: map[string]string{"xdp_porg": "xdp"},
			wantErr:  "section xdp is mapped to xdp_porg, which is not a function of the program's package",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{
				Functions: []*ir.Function{tt.fn},
				Entries:   []ir.TopLevelEntry{{Kind: ir.TopFunction, Function: tt.fn, Removed: tt.fn.Removed}},
			}
			err := assignProgramSectionsModule(m, tt.sections)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("assignProgramSectionsModule error = %v, want %q", err, tt.wantErr)
			}
			if tt.fn.Section != tt.wantSection {
				t.Errorf("Section = %q, want %q", tt.fn.Section, tt.wantSection)
			}
			if tt.fn.Modified != tt.wantModified {
				t.Errorf("Modified = %v, want %v", tt.fn.Modified, tt.wantModified)
			}
		})
	}
}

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
			name:        "variable of a type whose name only ends in bpfMapDef",
			global:      "%main.MybpfMapDef = type { i32, i32, i32, i32, i32 }\n" + `@main.x = internal global %main.MybpfMapDef zeroinitializer, section ".data", align 4`,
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
			errs := placeMapsModule(m)
			if tt.wantErr != "" {
				if len(errs) != 1 || errs[0].Error() != tt.wantErr {
					t.Fatalf("placeMapsModule() = %v, want %q", errs, tt.wantErr)
				}
				return
			}
			if len(errs) != 0 {
				t.Fatalf("placeMapsModule() = %v", errs)
			}
			g := m.Globals[0]
			if g.Section != tt.wantSection || g.Linkage != tt.wantLinkage || g.Modified != (tt.wantSection == ".maps") {
				t.Errorf("global = section %q, linkage %q, modified %v, want %q, %q", g.Section, g.Linkage, g.Modified,
					tt.wantSection, tt.wantLinkage)
			}
		})
	}
}

func TestAssignDataSectionsModule(t *testing.T) {
	tests := []struct {
		name        string
		ir          string
		wantSection string
		wantErr     string
	}{
		{"variable without a section", "@main.n = internal global i32 3, align 4", ".data", ""},
		{"custom data section", `@main.n = internal global i32 3, section ".data.custom", align 4`, ".data.custom", ""},
		{"custom rodata section", `@main.n = internal global i32 3, section ".rodata.cfg", align 4`, ".rodata.cfg", ""},
		{"license section", `@main._license = internal global [4 x i8] c"GPL\00", section "license"`, "license", ""},
		{
			"custom bss section", `@main.n = internal global i32 0, section ".bss.extra", align 4`, ".bss.extra",
			"variable main.n is in section .bss.extra; cilium/ebpf reads variables from .bss, but not from .bss.<name>",
		},
		{
			"section loaders do not read", `@main.n = internal global i32 0, section "mydata", align 4`, "mydata",
			"variable main.n is in section mydata, which loaders do not read variables from",
		},
		{
			"extern variable a program uses", "@KVER = external global i64, align 8\n" + useKVER, "",
			"variable KVER is extern (//go:extern), which is not supported",
		},
		{"extern variable no program uses", "@KVER = external global i64, align 8", "", ""},
		{"string TinyGo generates", `@"main$string" = internal unnamed_addr constant [2 x i8] c"hi", align 1`, "", ""},
		{"slice elements TinyGo generates", `@"main$alloc.1" = internal global [1 x ptr] [ptr null], align 8`, "", ""},
		{"map", `@main.m = internal global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer, align 4`, "", ""},
		{"type named like a map definition", "@main.d = internal global %main.bpfMapDefaults { i32 64, i32 1 }, align 4", ".data", ""},
		{
			"array of maps",
			`@main.shards = internal global [2 x %"github.com/kyleseneker/tinybpf/bpf.MapDef"] zeroinitializer, align 4`,
			".bss", "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir)
			if err != nil {
				t.Fatal(err)
			}
			errs := assignDataSectionsModule(m)
			if got := errors.Join(errs...); tt.wantErr == "" && got != nil || tt.wantErr != "" && (got == nil || got.Error() != tt.wantErr) {
				t.Fatalf("assignDataSectionsModule errors = %v, want %q", got, tt.wantErr)
			}
			if got := m.Globals[0].Section; got != tt.wantSection {
				t.Errorf("Section = %q, want %q", got, tt.wantSection)
			}
		})
	}
}

func TestIsTinyGoData(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"main$string", true},
		{"main$string.3", true},
		{"main$alloc.1", true},
		{"runtime$pack.46", true},
		{"main.count", false},
		{"count", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isTinyGoData(tt.name); got != tt.want {
				t.Errorf("isTinyGoData(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

// useKVER is a program that reads the extern variable KVER.
const useKVER = `define i64 @prog(ptr %ctx) section "xdp" {
entry:
  %0 = load i64, ptr @KVER, align 8
  ret i64 %0
}`

func TestClassifyGlobalSectionFromAST(t *testing.T) {
	tests := []struct {
		name   string
		global ir.Global
		want   string
	}{
		{"zeroinitializer -> .bss", ir.Global{Initializer: "zeroinitializer"}, ".bss"},
		{"integer zero -> .bss", ir.Global{Linkage: "internal global", Initializer: "0"}, ".bss"},
		{"null pointer -> .bss", ir.Global{Linkage: "global", Initializer: "null"}, ".bss"},
		{"false -> .bss", ir.Global{Linkage: "global", Initializer: "false"}, ".bss"},
		{"float zero -> .bss", ir.Global{Linkage: "global", Initializer: "0.000000e+00"}, ".bss"},
		{"constant -> .rodata", ir.Global{Linkage: "constant"}, ".rodata"},
		{"zero constant -> .rodata", ir.Global{Linkage: "constant", Initializer: "zeroinitializer"}, ".rodata"},
		{"global with init -> .data", ir.Global{Linkage: "global", Initializer: "42"}, ".data"},
		{"global no init -> .data", ir.Global{Linkage: "global"}, ".data"},
		{"empty linkage with init -> .data", ir.Global{Initializer: "42"}, ".data"},
		{"empty -> empty", ir.Global{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyGlobalSectionFromAST(&tt.global); got != tt.want {
				t.Errorf("classifyGlobalSectionFromAST() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExportUserGlobalsModule(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		want    []string // substrings of the serialized module
		wantErr string
	}{
		{
			name: "variables of package main",
			src: `@main.targUID = internal global i32 -1, align 4, !dbg !0
@main.count = internal global i64 zeroinitializer, align 8
@main.minimalSched = internal global [128 x i8] c"minimal", section ".struct_ops.link", align 1
@main.customArr = internal global [16 x i64] zeroinitializer, section ".data.custom", align 8
@main.cfgVal = internal global i32 7, section ".rodata.cfg", align 4
@"main$string" = internal unnamed_addr constant [3 x i8] c"hi\00", align 1
@"other/pkg.var" = internal global i32 0, align 4

define i32 @prog(ptr %ctx) {
entry:
  %v = load i32, ptr @main.targUID, align 4
  %h = call i32 @main.targUIDHelper(ptr undef)
  ret i32 %v
}

define internal i32 @main.targUIDHelper(ptr %context) section ".text" {
entry:
  ret i32 0
}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "main.targUID", linkageName: "main.targUID", scope: !2, file: !2, isLocal: false, isDefinition: true)
!2 = !DIFile(filename: "x.go", directory: "/")
`,
			want: []string{
				`@targUID = global i32 -1, section ".data"`,
				`@count = global i64 zeroinitializer, section ".bss"`,
				`@minimalSched = global [128 x i8] c"minimal", section ".struct_ops.link"`,
				`@customArr = global [16 x i64] zeroinitializer, section ".data.custom"`,
				`@cfgVal = global i32 7, section ".rodata.cfg"`,
				`load i32, ptr @targUID`,
				`call i32 @main.targUIDHelper(ptr undef)`,
				`name: "targUID", linkageName: "targUID"`,
				`@"main$string" = internal unnamed_addr constant`,
				`@"other/pkg.var" = internal global`,
			},
		},
		{
			name: "variable whose name needs quotes",
			src: `@"main.caf\C3\A9" = internal global i32 1, align 4

define i32 @prog(ptr %ctx) {
entry:
  %v = load i32, ptr @"main.caf\C3\A9", align 4
  ret i32 %v
}
`,
			want: []string{`@"caf\C3\A9" = global i32 1, section ".data"`, `load i32, ptr @"caf\C3\A9"`},
		},
		{
			name: "variable with a program's name",
			src: `@main.prog = internal global i32 1, align 4

define i32 @prog(ptr %ctx) {
entry:
  %v = load i32, ptr @main.prog, align 4
  ret i32 %v
}
`,
			wantErr: "variable main.prog and prog would both be named prog in the object",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			err = sectionsPassModule(m, map[string]string{"prog": "xdp"})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("sectionsPassModule() error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in:\n%s", want, out)
				}
			}
		})
	}
}
