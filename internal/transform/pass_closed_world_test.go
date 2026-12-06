package transform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// closedWorldMeta is the debug information of the calls and variables in the closed-world tests: !5 is line 9 of
// prog.go, !6 line 11, and !7 the variable declared on line 12.
const closedWorldMeta = `
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}

!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, emissionKind: FullDebug)
!1 = !DIFile(filename: "prog.go", directory: "/src")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DISubroutineType(types: !{})
!4 = distinct !DISubprogram(name: "main.probe", scope: !1, file: !1, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!5 = !DILocation(line: 9, column: 5, scope: !4)
!6 = !DILocation(line: 11, column: 5, scope: !4)
!7 = !DIGlobalVariableExpression(var: !8, expr: !DIExpression())
!8 = distinct !DIGlobalVariable(name: "main.x", scope: !1, file: !1, line: 12, type: !9, isLocal: true, isDefinition: true)
!9 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
`

func TestClosedWorldModule(t *testing.T) {
	const unclaimedCall = "declare i1 @main.bpfCoreFieldExist(ptr)\n\n" +
		"define i32 @probe(ptr %ctx) {\nentry:\n  %0 = call i1 @main.bpfCoreFieldExist(ptr %ctx)\n  ret i32 0\n}\n"
	const arrayOfMaps = "@shards = global [2 x %\"github.com/kyleseneker/tinybpf/bpf.MapDef\"] zeroinitializer, align 4\n\n"
	tests := []struct {
		name     string
		ir       string
		wantErrs int
		wantHint []string
	}{
		{
			name: "every call claimed",
			ir: "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\n\n" +
				"define i32 @probe(ptr %ctx) {\nentry:\n" +
				"  call void @llvm.memset.p0.i64(ptr %ctx, i8 0, i64 8, i1 false)\n  ret i32 0\n}\n",
		},
		{
			name:     "unclaimed call",
			ir:       unclaimedCall,
			wantErrs: 1,
			wantHint: []string{"bpfKfuncBpfTaskFromPid"},
		},
		{
			name:     "array of maps",
			ir:       arrayOfMaps + "define i32 @probe(ptr %ctx) {\nentry:\n  ret i32 0\n}\n",
			wantErrs: 1,
			wantHint: []string{"use a bpf.MapOfMaps"},
		},
		{
			name:     "unclaimed call and array of maps",
			ir:       arrayOfMaps + unclaimedCall,
			wantErrs: 2,
			wantHint: []string{"bpfKfuncBpfTaskFromPid", "use a bpf.MapOfMaps"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir)
			if err != nil {
				t.Fatal(err)
			}
			err = closedWorldModule(m)
			if tt.wantErrs == 0 {
				if err != nil {
					t.Fatalf("closedWorldModule() = %v, want nil", err)
				}
				return
			}
			var errs *diag.Errors
			if !errors.As(err, &errs) {
				t.Fatalf("closedWorldModule() = %v, want diag.Errors", err)
			}
			if errs.Stage != diag.StageTransform || errs.PassName != "closed-world" || len(errs.Errs) != tt.wantErrs {
				t.Errorf("stage, pass, errors = %v, %q, %d, want transform, closed-world, %d", errs.Stage, errs.PassName,
					len(errs.Errs), tt.wantErrs)
			}
			for _, want := range tt.wantHint {
				if !strings.Contains(errs.Hint, want) {
					t.Errorf("hint = %q, want it to contain %q", errs.Hint, want)
				}
			}
		})
	}
}

func TestUnclaimedCalls(t *testing.T) {
	tests := []struct {
		name    string
		ir      string
		removed string // a function earlier passes removed
		want    []string
	}{
		{
			name: "defined function",
			ir: "define i32 @probe(ptr %ctx) {\nentry:\n  %0 = call i32 @main.count(ptr undef)\n  ret i32 %0\n}\n\n" +
				"define internal i32 @main.count(ptr %context) {\nentry:\n  ret i32 1\n}\n",
		},
		{
			name: "helper by number",
			ir:   "define i32 @probe(ptr %ctx) {\nentry:\n  %0 = call i64 inttoptr (i64 14 to ptr)()\n  ret i32 0\n}\n",
		},
		{
			name: "LLVM intrinsic, panic, and kfunc",
			ir: "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\ndeclare void @tinybpf.panic()\n" +
				"declare ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)\n\n" +
				"define i32 @probe(ptr %ctx) {\nentry:\n" +
				"  call void @llvm.memset.p0.i64(ptr %ctx, i8 0, i64 8, i1 false)\n" +
				"  %0 = call ptr @main.bpfKfuncBpfTaskFromPid(i32 1, ptr undef)\n" +
				"  call void @tinybpf.panic()\n  ret i32 0\n}\n",
		},
		{
			name: "misspelled CO-RE intrinsic, reported once at its first call",
			ir: "declare i1 @main.bpfCoreFieldExist(ptr)\n\n" +
				"define i32 @probe(ptr %ctx) !dbg !4 {\nentry:\n" +
				"  %0 = call i1 @main.bpfCoreFieldExist(ptr %ctx), !dbg !5\n" +
				"  %1 = call i1 @main.bpfCoreFieldExist(ptr %ctx), !dbg !6\n  ret i32 0\n}\n",
			want: []string{"bpfCoreFieldExist has no body, and is not a BPF helper, a kfunc, or an LLVM intrinsic (prog.go:9)"},
		},
		{
			name: "helper of a forked bpf package",
			ir: "declare i64 @\"example.com/fork/bpf.GetCurrentPidTgid\"(ptr)\n\n" +
				"define i32 @probe(ptr %ctx) {\nentry:\n" +
				"  %0 = call i64 @\"example.com/fork/bpf.GetCurrentPidTgid\"(ptr undef)\n  ret i32 0\n}\n",
			want: []string{"example.com/fork/bpf.GetCurrentPidTgid has no body, and is not a BPF helper, a kfunc, or an " +
				"LLVM intrinsic"},
		},
		{
			name: "call in a removed function",
			ir: "declare void @main.missing()\n\n" +
				"define internal void @main.unused() {\nentry:\n  call void @main.missing()\n  ret void\n}\n",
			removed: "main.unused",
		},
		{
			name: "call of a removed function",
			ir: "define i32 @probe(ptr %ctx) {\nentry:\n  call void @main.unused()\n  ret i32 0\n}\n\n" +
				"define internal void @main.unused() {\nentry:\n  ret void\n}\n",
			removed: "main.unused",
			want:    []string{"unused has no body, and is not a BPF helper, a kfunc, or an LLVM intrinsic"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + closedWorldMeta)
			if err != nil {
				t.Fatal(err)
			}
			for _, fn := range m.Functions {
				fn.Removed = fn.Name == tt.removed
			}
			var got []string
			for _, e := range unclaimedCalls(m) {
				got = append(got, e.Error())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("unclaimedCalls() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCalleeName(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		want   string
		wantOK bool
	}{
		{"direct", "  call void @main.f()", "main.f", true},
		{"quoted", "  call void @\"example.com/pkg.f\"(ptr undef)", "example.com/pkg.f", true},
		{"indirect", "  call void %fp()", "", false},
		{"helper by number", "  %0 = call i64 inttoptr (i64 14 to ptr)()", "", false},
		{"not a call", "  %0 = load i32, ptr @main.x, align 4", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @g(ptr %fp) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			ir.EnsureBlocks(m.Functions[0])
			got, ok := calleeName(m.Functions[0].Blocks[0].Instructions[0])
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("calleeName() = %q, %v, want %q, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestIsClaimedDeclaration(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"llvm.memcpy.p0.p0.i64", true},
		{"tinybpf.panic", true},
		{"main.bpfKfuncBpfTaskFromPid", true},
		{"main.bpfCoreFieldExist", false},
		{"main.helper", false},
		{"example.com/fork/bpf.GetCurrentPidTgid", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isClaimedDeclaration(tt.name); got != tt.want {
				t.Errorf("isClaimedDeclaration(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestUnconsumedMaps(t *testing.T) {
	const mapType = `%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]"`
	tests := []struct {
		name string
		ir   string
		want []string
	}{
		{
			name: "map definition",
			ir:   `@counts = global { ptr, ptr, ptr, ptr, ptr, ptr } zeroinitializer, section ".maps", align 8`,
		},
		{
			name: "map of programs",
			ir: `@progs = global { ptr, ptr, ptr, ptr, [1 x ptr] } { ptr null, ptr null, ptr null, ptr null, ` +
				`[1 x ptr] [ptr @f] }, section ".maps", align 8`,
		},
		{
			name: "variable in .maps that is not a map",
			ir:   `@x = global i32 0, section ".maps", align 4, !dbg !7`,
			want: []string{"variable x is in section .maps, but is not a map (prog.go:12)"},
		},
		{
			name: "array of maps",
			ir:   "@shards = global [2 x " + mapType + "] zeroinitializer, align 8, !dbg !7",
			want: []string{"variable shards holds maps, but is not a map (prog.go:12)"},
		},
		{
			name: "struct holding a map",
			ir: "%main.pair = type { " + mapType + ", " + mapType + " }\n" +
				`@"example.com/pkg.stats" = internal global %main.pair zeroinitializer, align 8`,
			want: []string{"variable example.com/pkg.stats holds maps, but is not a map"},
		},
		{
			name: "data",
			ir:   "%main.config = type { i32, ptr }\n@cfg = global %main.config zeroinitializer, align 8",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + "\n\ndefine void @f() {\nentry:\n  ret void\n}\n" + closedWorldMeta)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range unconsumedMaps(m) {
				got = append(got, e.Error())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("unconsumedMaps() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHoldsMap(t *testing.T) {
	const mapType = `%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]"`
	typeDefs := map[string]*ir.TypeDef{
		"%main.pair":   {Name: "%main.pair", Fields: []string{mapType, "i32"}},
		"%main.nested": {Name: "%main.nested", Fields: []string{"i64", "%main.pair"}},
		"%main.list":   {Name: "%main.list", Fields: []string{"i32", "%main.list"}},
		"%main.config": {Name: "%main.config", Fields: []string{"i32", "ptr"}},
	}
	tests := []struct {
		t    string
		want bool
	}{
		{mapType, true},
		{"[2 x " + mapType + "]", true},
		{"[2 x [3 x " + mapType + "]]", true},
		{"{ i32, " + mapType + " }", true},
		{"<{ i32, " + mapType + " }>", true},
		{"%main.pair", true},
		{"%main.nested", true},
		{"%main.list", false},
		{"%main.config", false},
		{"%main.undefined", false},
		{"[4 x i32]", false},
		{"<4 x i32>", false},
		{"i64", false},
		{"ptr", false},
	}
	for _, tt := range tests {
		t.Run(tt.t, func(t *testing.T) {
			if got := holdsMap(tt.t, typeDefs, make(map[string]bool)); got != tt.want {
				t.Errorf("holdsMap(%q) = %v, want %v", tt.t, got, tt.want)
			}
		})
	}
}

func TestIsMapDefinitionType(t *testing.T) {
	tests := []struct {
		t    string
		want bool
	}{
		{"{ ptr, ptr, ptr, ptr, ptr, ptr }", true},
		{"{ ptr, ptr, ptr, ptr, [4 x ptr] }", true},
		{"{ ptr }", true},
		{"{ [4 x ptr] }", false},
		{"{ ptr, [4 x ptr], ptr }", false},
		{"{ ptr, i32 }", false},
		{"{ ptr, [4 x i32] }", false},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapDef"`, false},
		{"i32", false},
		{"{}", false},
	}
	for _, tt := range tests {
		t.Run(tt.t, func(t *testing.T) {
			if got := isMapDefinitionType(tt.t); got != tt.want {
				t.Errorf("isMapDefinitionType(%q) = %v, want %v", tt.t, got, tt.want)
			}
		})
	}
}

func TestGlobalLoc(t *testing.T) {
	tests := []struct {
		name string
		ir   string
		want string
	}{
		{"with debug information", "@x = global i32 0, align 4, !dbg !7", "prog.go:12"},
		{"without debug information", "@x = global i32 0, align 4", ""},
		{"debug attachment that is not a variable's", "@x = global i32 0, align 4, !dbg !5", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + "\n" + closedWorldMeta)
			if err != nil {
				t.Fatal(err)
			}
			if got := globalLoc(m.Globals[0], metadataByID(m)); got != tt.want {
				t.Errorf("globalLoc() = %q, want %q", got, tt.want)
			}
		})
	}
}
