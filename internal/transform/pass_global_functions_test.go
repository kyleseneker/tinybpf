package transform

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// globalFuncIR has an XDP program that reaches the global function hook through a function of its own, as
// extract-programs leaves them, with what TinyGo infers of each: that none of them touches memory.
const globalFuncIR = `define i32 @prog(ptr %ctx) #0 section "xdp" {
entry:
  %v = call i32 @main.through(ptr %ctx, ptr undef)
  ret i32 %v
}

define internal range(i32 0, 9) i32 @main.through(ptr readnone captures(none) %ctx, ptr readnone %context) #1 section ".text" {
entry:
  %v = call i32 @hook(ptr %ctx)
  ret i32 %v
}

define internal i32 @main.other(ptr readnone %context) #0 section ".text" {
entry:
  ret i32 1
}

define weak i32 @hook(ptr readnone captures(none) %ctx) #0 section ".text" !dbg !1 {
entry:
  ret i32 0
}

attributes #0 = { nounwind memory(none) }
attributes #1 = { noinline nounwind memory(none) }

!1 = distinct !DISubprogram(name: "main.hook", linkageName: "main.hook", scope: !5, file: !5, line: 7, type: !2, retainedNodes: !{!3})
!2 = !DISubroutineType(types: !{!4, !6})
!3 = !DILocalVariable(name: "ctx", arg: 1, scope: !1, file: !5, type: !6)
!4 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!5 = !DIFile(filename: "probe.go", directory: "/src")
!6 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: null, size: 64)
`

func TestGlobalFunctionsModule(t *testing.T) {
	const other = `define internal i32 @main.other(ptr readnone %context) #0 section ".text" {`
	tests := []struct {
		name    string
		replace []string // pairs of text of globalFuncIR and what replaces it
		want    []string
		wantErr string
	}{
		{
			name: "global function, and those that reach it",
			want: []string{
				`define weak i32 @hook(ptr %ctx) nounwind section ".text" !dbg !1 {`,
				`define internal i32 @main.through(ptr %ctx, ptr %context) nounwind noinline section ".text" {`,
				`define i32 @prog(ptr %ctx) nounwind section "xdp" {`,
				other,
				`!DICompositeType(tag: DW_TAG_structure_type, name: "xdp_md", elements: !{})`,
			},
		},
		{
			name:    "programs whose contexts differ",
			replace: []string{"define internal i32 @main.other(ptr readnone %context) #0 section \".text\" {\nentry:\n", "define i32 @other(ptr %ctx) #0 section \"tc\" {\nentry:\n  %v = call i32 @hook(ptr %ctx)\n"},
			want:    []string{`!{!"btf_decl_tag", !"arg:ctx"}`},
		},
		{
			name:    "no global function",
			replace: []string{"define weak", "define internal"},
			want:    []string{other, `define internal i32 @hook(ptr readnone captures(none) %ctx) #0 section ".text" !dbg !1 {`},
		},
		{
			name:    "function the kernel would refuse",
			replace: []string{"define weak i32", "define weak ptr"},
			wantErr: "function hook cannot be global: it returns a pointer (probe.go:7)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(strings.NewReplacer(tt.replace...).Replace(globalFuncIR))
			if err != nil {
				t.Fatal(err)
			}
			err = globalFunctionsModule(m)
			if tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("globalFunctionsModule error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			requireText(t, ir.Serialize(m), tt.want, nil)
		})
	}
}

func TestReachingFunctions(t *testing.T) {
	tests := []struct {
		name string
		body string // the instructions of the programs and the functions, beside the global functions'
		want map[string][]string
	}{
		{
			name: "caller, and its callers",
			body: `define i32 @prog(ptr %ctx) section "xdp" {
entry:
  %v = call i32 @main.through()
  ret i32 %v
}

define internal i32 @main.through() section ".text" {
entry:
  %v = call i32 @hook()
  ret i32 %v
}
`,
			want: map[string][]string{"hook": {"main.through", "prog"}, "outer": nil},
		},
		{
			name: "function given to a helper, and one that calls itself",
			body: `define i32 @prog(ptr %ctx) section "xdp" {
entry:
  %v = call i64 inttoptr (i64 181 to ptr)(i32 3, ptr @main.each, ptr %ctx, i64 0)
  ret i32 0
}

define internal i32 @main.each() section ".text" {
entry:
  %v = call i32 @hook()
  %w = call i32 @main.each()
  ret i32 %v
}
`,
			want: map[string][]string{"hook": {"main.each", "prog"}, "outer": nil},
		},
		{
			name: "global function that calls another",
			body: `define i32 @prog(ptr %ctx) section "xdp" {
entry:
  %v = call i32 @outer()
  %w = call i32 @hook()
  ret i32 %v
}
`,
			want: map[string][]string{"hook": {"prog"}, "outer": {"prog"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.body + `
define weak i32 @hook() section ".text" {
entry:
  ret i32 0
}

define weak i32 @outer() section ".text" {
entry:
  ret i32 0
}
`)
			if err != nil {
				t.Fatal(err)
			}
			got := reachingFunctions(m)
			if len(got) != len(tt.want) {
				t.Errorf("reachingFunctions() has %d functions, want %d", len(got), len(tt.want))
			}
			for name, want := range tt.want {
				var names []string
				for _, fn := range got[name] {
					names = append(names, fn.Name)
				}
				if !slices.Equal(names, want) {
					t.Errorf("reachingFunctions()[%q] = %q, want %q", name, names, want)
				}
			}
		})
	}
}

func TestContextParams(t *testing.T) {
	tests := []struct {
		name string
		body string // the instructions of the program, @prog(ptr %ctx)
		want map[string][]int
	}{
		{"given to a function, which gives it to another", "%v = call i32 @main.through(i32 1, ptr %ctx)",
			map[string][]int{"prog": {0}, "main.through": {1}, "hook": {0}}},
		{"given to one through a choice", "%p = select i1 true, ptr %ctx, ptr null\n  %v = call i32 @hook(ptr %p, ptr null)",
			map[string][]int{"prog": {0}, "hook": {0}}},
		{"given twice", "%v = call i32 @hook(ptr %ctx, ptr %ctx)", map[string][]int{"prog": {0}, "hook": {0, 1}}},
		{"read, and what it holds given", "%p = load ptr, ptr %ctx, align 8\n  %v = call i32 @hook(ptr %p, ptr null)",
			map[string][]int{"prog": {0}}},
		{"given to a function that calls itself", "%v = call i32 @main.again(ptr %ctx)",
			map[string][]int{"prog": {0}, "main.again": {0}}},
		{"given to a helper", "%v = call i32 inttoptr (i64 25 to ptr)(ptr %ctx)", map[string][]int{"prog": {0}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(`define i32 @prog(ptr %ctx) section "xdp" {
entry:
  ` + tt.body + `
  ret i32 0
}

define internal i32 @main.through(i32 %n, ptr %p) section ".text" {
entry:
  %v = call i32 @hook(ptr %p, ptr null)
  ret i32 %v
}

define internal i32 @main.again(ptr %p) section ".text" {
entry:
  %v = call i32 @main.again(ptr %p)
  ret i32 %v
}

define weak i32 @hook(ptr %p, ptr %q) section ".text" {
entry:
  ret i32 0
}

define i32 @bare() section "syscall" {
entry:
  ret i32 0
}
`)
			if err != nil {
				t.Fatal(err)
			}
			got := contextParams(m)
			for _, fn := range m.Functions {
				if params := slices.Sorted(maps.Keys(got[fn])); !slices.Equal(params, tt.want[fn.Name]) {
					t.Errorf("contextParams()[%s] = %v, want %v", fn.Name, params, tt.want[fn.Name])
				}
			}
		})
	}
}

func TestContextStruct(t *testing.T) {
	tests := []struct {
		name     string
		sections []string
		want     string
	}{
		{"no function", nil, ""},
		{"no program", []string{".text"}, ""},
		{"program and its function", []string{".text", "xdp"}, "xdp_md"},
		{"programs of two types with one context", []string{"tc", "cgroup_skb/egress"}, "__sk_buff"},
		{"programs with different contexts", []string{"tc", "xdp"}, ""},
		{"program whose context has no struct", []string{"tracepoint/syscalls/sys_enter_write"}, ""},
		{"one with a struct and one without", []string{"xdp", "fentry/do_unlinkat"}, ""},
		{"one without a struct and one with", []string{"fentry/do_unlinkat", "xdp"}, ""},
		{"struct_ops program", []string{"struct_ops/running"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fns []*ir.Function
			for _, section := range tt.sections {
				fns = append(fns, &ir.Function{Section: section})
			}
			if got := contextStruct(fns); got != tt.want {
				t.Errorf("contextStruct(%q) = %q, want %q", tt.sections, got, tt.want)
			}
		})
	}
}

func TestContextType(t *testing.T) {
	const added = `!DICompositeType(tag: DW_TAG_structure_type, name: "xdp_md", elements: !{})`
	tests := []struct {
		name    string
		typedef string // the name of the Go type the module describes
		want    string // the struct's debug type
	}{
		{"the package's bpfCore struct", "main.bpfCoreXdpMd",
			`!DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !3, name: "main.bpfCoreXdpMd")`},
		{"none, for a flavor of it", "main.bpfCoreXdpMd___new", added},
		{"none, for another struct", "main.xdpMd", added},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(`!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "` + tt.typedef + `", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !3)
!3 = !{}
`)
			if err != nil {
				t.Fatal(err)
			}
			got := contextType(m, "xdp_md")
			requireText(t, ir.Serialize(m), []string{got + " = " + tt.want}, nil)
			if again := contextType(m, "xdp_md"); again != got {
				t.Errorf("contextType(xdp_md) = %s, then %s, want one struct", got, again)
			}
		})
	}
}

// globalFuncTypes are the types of TestDescribeGlobalFunc's parameters, as TinyGo describes them.
const globalFuncTypes = `!10 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!11 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.port", baseType: !10)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: null, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.stat", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, elements: !{})
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "*main.stat", baseType: !13, size: 64)
!16 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !14)
!17 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "*main.bpfCoreTaskStruct", baseType: !16, size: 64)
!20 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Map[uint32,main.stat]", baseType: !14)
!21 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "*bpf.Map[uint32,main.stat]", baseType: !20, size: 64)
!22 = !DICompositeType(tag: DW_TAG_array_type, baseType: !10, size: 128, elements: !{})
!23 = !DISubroutineType(types: !{!10})
`

func TestDescribeGlobalFunc(t *testing.T) {
	// In a row whose context has a struct, !24 is the copy of !14 that bpfCoreTaskStruct gets as its own.
	const (
		variable = "!DILocalVariable(name: \"a\", arg: 1, scope: !1, type: "
		xdpMD    = `!25 = !DICompositeType(tag: DW_TAG_structure_type, name: "xdp_md", elements: !{})`
		toXDPMD  = "!26 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !25, size: 64)"
		ctxTag   = `!24 = !{!"btf_decl_tag", !"arg:ctx"}`
		toVoid   = "!26 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)"
	)
	tests := []struct {
		name    string
		ret     string   // the result's type in the IR, i32 if empty
		types   []string // the parameters' types
		noDebug bool
		context string
		// contexts holds the indexes of the parameters given the programs' context.
		contexts map[int]bool
		want     []string
		absent   []string
		wantErr  string
	}{
		{name: "no parameter", want: []string{"types: !{!10})"}, absent: []string{"btf_decl_tag"}},
		{name: "integers", types: []string{"!10", "!11"}, context: "xdp_md", want: []string{"types: !{!10, !10, !11})"},
			absent: []string{"btf_decl_tag", "xdp_md"}},
		{name: "context of programs of one type", types: []string{"!12"}, context: "xdp_md",
			want: []string{xdpMD, toXDPMD, "types: !{!10, !26})"}, absent: []string{"btf_decl_tag"}},
		{name: "context of programs of several", types: []string{"!12"},
			want: []string{ctxTag, "!25 = !{!24}", variable + "!12, annotations: !25)", toVoid, "types: !{!10, !26})"}},
		{name: "context taken as a Go struct", types: []string{"!15"}, context: "xdp_md", contexts: map[int]bool{0: true},
			want: []string{xdpMD, toXDPMD, "types: !{!10, !26})"}, absent: []string{"btf_decl_tag"}},
		{name: "context of programs of several taken as a Go struct", types: []string{"!15"}, contexts: map[int]bool{0: true},
			want: []string{ctxTag, variable + "!15, annotations: !25)", toVoid, "types: !{!10, !26})"}},
		{name: "context taken as a bpfCore struct", types: []string{"!17"}, context: "xdp_md", contexts: map[int]bool{0: true},
			want: []string{xdpMD, toXDPMD, "types: !{!10, !26})"}, absent: []string{"btf_decl_tag"}},
		{name: "pointer to the caller's memory", types: []string{"!15"}, context: "xdp_md", want: []string{"types: !{!10, !15})"},
			absent: []string{"btf_decl_tag", "xdp_md"}},
		{name: "pointer to kernel memory", types: []string{"!17"}, context: "xdp_md",
			want: []string{`!24 = !{!"btf_decl_tag", !"arg:trusted"}`, variable + "!17, annotations: !25)", "types: !{!10, !17})"}},
		{name: "five parameters", types: []string{"!10", "!10", "!10", "!10", "!10"},
			want: []string{"types: !{!10, !10, !10, !10, !10, !10})"}},
		{name: "six parameters", types: []string{"!10", "!10", "!10", "!10", "!10", "!10"}, wantErr: "it has 6 parameters"},
		{name: "struct", types: []string{"!10", "!13"}, wantErr: "its parameter b is a stat, not an integer or a pointer"},
		{name: "array", types: []string{"!22"}, wantErr: "its parameter a is an array, not an integer or a pointer"},
		{name: "map", types: []string{"!21"}, wantErr: "its parameter a is a map"},
		{name: "no result", ret: "void", wantErr: "it returns nothing"},
		{name: "pointer result", ret: "ptr", wantErr: "it returns a pointer"},
		{name: "several results", ret: "{ i32, i1 }", wantErr: "it returns a struct or several values"},
		{name: "no debug information", noDebug: true, wantErr: "it has no debug information"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ret, dbg := tt.ret, " !dbg !1"
			if ret == "" {
				ret = "i32"
			}
			if tt.noDebug {
				dbg = ""
			}
			var vars []string
			src := "define weak " + ret + ` @hook() section ".text"` + dbg + " {\nentry:\n  unreachable\n}\n\n"
			for i, typ := range tt.types {
				ref := "!" + string(rune('3'+i))
				vars = append(vars, ref)
				src += ref + ` = !DILocalVariable(name: "` + string(rune('a'+i)) + `", arg: ` + string(rune('1'+i)) +
					", scope: !1, type: " + typ + ")\n"
			}
			src += `!1 = distinct !DISubprogram(name: "main.hook", type: !2, retainedNodes: !{` + strings.Join(vars, ", ") + "})\n" +
				"!2 = !DISubroutineType(types: !{" + strings.Join(append([]string{"!10"}, tt.types...), ", ") + "})\n" + globalFuncTypes
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			err = describeGlobalFunc(m, m.Functions[0], tt.context, tt.contexts)
			got := ""
			if err != nil {
				got = err.Error()
			}
			if got != tt.wantErr {
				t.Fatalf("describeGlobalFunc error = %q, want %q", got, tt.wantErr)
			}
			requireText(t, ir.Serialize(m), tt.want, tt.absent)
		})
	}
}

func TestParamVariables(t *testing.T) {
	m, err := ir.Parse(`!1 = distinct !DISubprogram(name: "main.hook", retainedNodes: !{!5, !4, !3, !2})
!2 = !DILocalVariable(name: "ctx", arg: 1, scope: !1)
!3 = !DILocalVariable(name: "n", arg: 2, scope: !1)
!4 = !DILocalVariable(name: "sum", scope: !1)
!5 = !DILabel(scope: !1, name: "retry", line: 9)
!6 = distinct !DISubprogram(name: "main.none")
`)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		sp   string
		want map[int]string
	}{
		{"parameters beside a local variable and a label", "!1", map[int]string{1: "ctx", 2: "n"}},
		{"no parameter", "!6", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := paramVariables(m, m.Meta(tt.sp))
			if len(got) != len(tt.want) {
				t.Errorf("paramVariables() has %d variables, want %d", len(got), len(tt.want))
			}
			for arg, want := range tt.want {
				if v := got[arg]; v == nil || v.Fields["name"] != want {
					t.Errorf("paramVariables()[%d] = %v, want %s", arg, v, want)
				}
			}
		})
	}
}

func TestDescribeType(t *testing.T) {
	m, err := ir.Parse(globalFuncTypes)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		ref  string
		want string
	}{
		{"struct", "!13", "a stat"},
		{"array", "!22", "an array"},
		{"function", "!23", "a function"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describeType(m, tt.ref); got != tt.want {
				t.Errorf("describeType(%s) = %q, want %q", tt.ref, got, tt.want)
			}
		})
	}
}

func TestTagParam(t *testing.T) {
	m, err := ir.Parse(`!1 = !DILocalVariable(name: "ctx", arg: 1)` + "\n")
	if err != nil {
		t.Fatal(err)
	}
	tagParam(m, m.Meta("!1"), "ctx")
	requireText(t, ir.Serialize(m), []string{
		`!1 = !DILocalVariable(name: "ctx", arg: 1, annotations: !3)`, `!2 = !{!"btf_decl_tag", !"arg:ctx"}`, "!3 = !{!2}",
	}, nil)
}

func TestForgetInferred(t *testing.T) {
	tests := []struct {
		name   string
		define string
		want   string
	}{
		{
			name:   "attributes of the function, its result, and its parameters",
			define: `define weak range(i32 0, 9) i32 @hook(ptr readnone captures(none) %p, i32 noundef %n) #0 section ".text"`,
			want:   `define weak i32 @hook(ptr %p, i32 %n) nounwind section ".text"`,
		},
		{
			name:   "function whose group holds noinline",
			define: `define internal i32 @main.f(ptr readonly dereferenceable_or_null(16) %p) #1 section ".text"`,
			want:   `define internal i32 @main.f(ptr %p) nounwind noinline section ".text"`,
		},
		{
			name:   "function that itself holds noinline",
			define: "define internal i32 @main.f() noinline willreturn memory(none)",
			want:   "define internal i32 @main.f() nounwind noinline",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.define + " {\nentry:\n  ret i32 0\n}\n\nattributes #0 = { nounwind willreturn memory(none) }\n" +
				"attributes #1 = { noinline nounwind }\n")
			if err != nil {
				t.Fatal(err)
			}
			forgetInferred(m.Functions[0], noInlineAttrRefs(m))
			requireText(t, ir.Serialize(m), []string{tt.want + " {"}, nil)
		})
	}
}
