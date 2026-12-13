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
		{"kconfig variable a program uses", "@LINUX_KERNEL_VERSION = external global i32\n" + useExtern("LINUX_KERNEL_VERSION"), ".kconfig", ""},
		{"kernel symbol a program uses", "@bpf_prog_active = external global i8\n" + useExtern("bpf_prog_active"), ".ksyms", ""},
		{
			"kconfig variable of a type loaders do not set", "@CONFIG_X = external global %main.s\n" + useExtern("CONFIG_X"), "",
			"kconfig variable CONFIG_X is a %main.s, which loaders do not set",
		},
		{"extern variable no program uses", "@LINUX_KERNEL_VERSION = external global i32", "", ""},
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

func TestDataSection(t *testing.T) {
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
			if got := dataSection(&tt.global); got != tt.want {
				t.Errorf("dataSection() = %q, want %q", got, tt.want)
			}
		})
	}
}

// useExtern returns a program that uses the address of the extern variable name.
func useExtern(name string) string {
	return "define ptr @prog(ptr %ctx) section \"xdp\" {\nentry:\n  ret ptr @" + name + "\n}"
}

func TestPlaceExtern(t *testing.T) {
	const cu = "!llvm.dbg.cu = !{!0}\n!0 = distinct !DICompileUnit(language: DW_LANG_Go, file: !1, emissionKind: FullDebug)\n" +
		"!1 = !DIFile(filename: \"prog.go\", directory: \"/src\")"
	tests := []struct {
		name        string
		global      string
		wantSection string
		wantType    string // in the variable's debug type; void, none, when empty
		wantErr     string
	}{
		{"version", "@LINUX_KERNEL_VERSION = external global i32", ".kconfig", `name: "uint32", size: 32, encoding: DW_ATE_unsigned`, ""},
		{"bool option", "@CONFIG_BPF_JIT = external global i1", ".kconfig", "encoding: DW_ATE_boolean", ""},
		{"string option", "@CONFIG_DEFAULT_HOSTNAME = external global [8 x i8]", ".kconfig", "DW_TAG_array_type", ""},
		{"kernel symbol", "@bpf_prog_active = external global i8", ".ksyms", "", ""},
		{"kconfig variable of another type", "@CONFIG_X = external global double", "", "", "kconfig variable CONFIG_X is a double"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.global + "\n" + cu)
			if err != nil {
				t.Fatal(err)
			}
			g := m.Globals[0]
			err = placeExtern(m, g)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || g.Section != "" {
					t.Fatalf("placeExtern() = %v, section %q; want %q and no section", err, g.Section, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if g.Section != tt.wantSection {
				t.Errorf("Section = %q, want %q", g.Section, tt.wantSection)
			}
			requireExternVar(t, m, g, tt.wantType)
		})
	}
}

// requireExternVar fails unless g, a //go:extern variable of m, has the debug info of a declaration in m's compile
// unit, of a type with wantType, or of void if wantType is empty.
func requireExternVar(t *testing.T, m *ir.Module, g *ir.Global, wantType string) {
	t.Helper()
	gv, err := globalVar(m, g)
	if err != nil || gv == nil {
		t.Fatalf("globalVar() = %v, %v; want the variable's debug info", gv, err)
	}
	if gv.Fields["name"] != g.Name || gv.Fields["isDefinition"] != "false" || gv.Fields["scope"] != "!0" {
		t.Errorf("debug variable = %v, want %s declared in the compile unit", gv.Fields, g.Name)
	}
	switch ref := gv.Fields["type"]; {
	case wantType == "" && ref != "":
		t.Errorf("debug type %s, want void", ref)
	case wantType != "" && (m.Meta(ref) == nil || !strings.Contains(ir.Serialize(m), wantType)):
		t.Errorf("debug type %s, want one with %q:\n%s", ref, wantType, ir.Serialize(m))
	}
}

func TestIsKconfigName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"CONFIG_HZ", true},
		{"LINUX_KERNEL_VERSION", true},
		{"bpf_prog_active", false},
		{"config_hz", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isKconfigName(tt.name); got != tt.want {
				t.Errorf("isKconfigName(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestKconfigType(t *testing.T) {
	tests := []struct {
		typ  string
		want string // in the type; "" for none
	}{
		{"i1", "DW_ATE_boolean"},
		{"i8", `name: "uint8", size: 8`},
		{"i64", `name: "uint64", size: 64`},
		{"[16 x i8]", "DW_TAG_array_type, baseType: !0, size: 128"},
		{"[0 x i8]", ""},
		{"[4 x i32]", ""},
		{"i128", ""},
		{"%main.s", ""},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			m, err := ir.Parse("")
			if err != nil {
				t.Fatal(err)
			}
			got, ok := kconfigType(m, tt.typ)
			if ok != (tt.want != "") || !strings.Contains(got, tt.want) {
				t.Errorf("kconfigType(%q) = %q, %v; want one with %q", tt.typ, got, ok, tt.want)
			}
		})
	}
}
