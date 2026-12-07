package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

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
		{"type named like the bpf package's MapDef", "@main.d = internal global %main.MapDef { i32 64, i32 1 }, align 4", ".data", ""},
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
			err = assignDataSectionsModule(m)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("assignDataSectionsModule() = %v, want %q", err, tt.wantErr)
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

// useKVER is a program that reads the extern variable KVER.
const useKVER = `define i64 @prog(ptr %ctx) section "xdp" {
entry:
  %0 = load i64, ptr @KVER, align 8
  ret i64 %0
}`
