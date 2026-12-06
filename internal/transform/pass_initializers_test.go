package transform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// initializersMeta is the debug information of the stores in TestInitializersModule's cases: !5 is line 13 of
// prog.go, and !6 line 15.
const initializersMeta = `
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}

!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, emissionKind: FullDebug)
!1 = !DIFile(filename: "prog.go", directory: "/src")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DISubroutineType(types: !{})
!4 = distinct !DISubprogram(name: "main.init", scope: !1, file: !1, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!5 = !DILocation(line: 13, column: 5, scope: !4)
!6 = !DILocation(line: 15, column: 5, scope: !4)
`

func TestInitializersModule(t *testing.T) {
	const globals = "@main.shift = internal global i32 0, align 4\n" +
		"@main.table = internal global [4 x i32] zeroinitializer, align 4\n" +
		"@runtime.state = internal global i64 0, align 8\n\n"
	const initAllCallingMainInit = "define internal void @runtime.initAll(ptr %context) {\nentry:\n" +
		"  call void @main.init(ptr undef)\n  ret void\n}\n\n"
	tests := []struct {
		name    string
		ir      string
		wantErr []string
	}{
		{
			name: "no runtime.initAll",
			ir:   globals + "define void @f() {\nentry:\n  ret void\n}\n",
		},
		{
			name: "runtime.initAll runs nothing",
			ir:   globals + "define internal void @runtime.initAll(ptr %context) {\nentry:\n  ret void\n}\n",
		},
		{
			name: "deferred initializers",
			ir: globals + initAllCallingMainInit + `define internal void @main.init(ptr %context) !dbg !4 {
entry:
  %0 = call i32 @main.pureShift(i32 3, ptr undef)
  store i32 %0, ptr @main.shift, align 4, !dbg !5
  %1 = call [4 x i32] @main.buildTable(ptr undef)
  store [4 x i32] %1, ptr @main.table, align 4, !dbg !6
  ret void
}

define internal i32 @main.pureShift(i32 %n, ptr %context) {
entry:
  %0 = shl i32 1, %n
  ret i32 %0
}

define internal [4 x i32] @main.buildTable(ptr %context) {
entry:
  %t = alloca [4 x i32], align 4
  store [4 x i32] zeroinitializer, ptr %t, align 4
  %0 = load [4 x i32], ptr %t, align 4
  ret [4 x i32] %0
}
`,
			wantErr: []string{
				"setting shift when the program starts is not supported in BPF programs (prog.go:13)",
				"setting table when the program starts is not supported in BPF programs (prog.go:15)",
			},
		},
		{
			name: "store through a getelementptr in a called function",
			ir: globals + initAllCallingMainInit + `define internal void @main.init(ptr %context) {
entry:
  call void @main.fill(ptr undef)
  ret void
}

define internal void @main.fill(ptr %context) {
entry:
  %0 = getelementptr inbounds [4 x i32], ptr @main.table, i32 0, i64 2
  store i32 4, ptr %0, align 4, !dbg !6
  ret void
}
`,
			wantErr: []string{"setting table when the program starts is not supported in BPF programs (prog.go:15)"},
		},
		{
			name: "one error per variable",
			ir: globals + initAllCallingMainInit + `define internal void @main.init(ptr %context) {
entry:
  store i32 1, ptr @main.shift, align 4, !dbg !5
  store i32 2, ptr @main.shift, align 4, !dbg !6
  ret void
}
`,
			wantErr: []string{"setting shift when the program starts is not supported in BPF programs (prog.go:13)"},
		},
		{
			name: "initializer that sets no package variable",
			ir: globals + initAllCallingMainInit + `define internal void @main.init(ptr %context) {
entry:
  store i64 1, ptr @runtime.state, align 8
  ret void
}
`,
			wantErr: []string{"package main's initializers, which run when the program starts, are not supported in BPF programs"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + initializersMeta)
			if err != nil {
				t.Fatal(err)
			}
			err = initializersModule(m)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("initializersModule() = %v, want nil", err)
				}
				return
			}
			var errs *diag.Errors
			if !errors.As(err, &errs) {
				t.Fatalf("initializersModule() = %v, want diag.Errors", err)
			}
			var got []string
			for _, e := range errs.Errs {
				got = append(got, e.Error())
			}
			if !slices.Equal(got, tt.wantErr) {
				t.Errorf("errors = %q, want %q", got, tt.wantErr)
			}
			if !strings.Contains(errs.Hint, "TinyGo computes a package's variables at build time") {
				t.Errorf("hint = %q", errs.Hint)
			}
		})
	}
}

func TestReachableFunctions(t *testing.T) {
	m, err := ir.Parse(`define void @a() {
entry:
  call void @b()
  call void @c()
  ret void
}

define void @b() {
entry:
  call void @c()
  call void @a()
  ret void
}

define void @c() {
entry:
  call void @ext()
  ret void
}

define void @d() {
entry:
  ret void
}

declare void @ext()
`)
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]*ir.Function)
	for _, fn := range m.Functions {
		byName[fn.Name] = fn
	}
	tests := []struct {
		root string
		want []string
	}{
		{"a", []string{"a", "b", "c"}},
		{"c", []string{"c"}},
		{"d", []string{"d"}},
	}
	for _, tt := range tests {
		t.Run(tt.root, func(t *testing.T) {
			var got []string
			for _, fn := range reachableFunctions(byName[tt.root], byName) {
				got = append(got, fn.Name)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("reachableFunctions(%s) = %v, want %v", tt.root, got, tt.want)
			}
		})
	}
}

func TestCallees(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"none", "  ret void", nil},
		{"in order without repeats", "  call void @b()\n  call void @a()\n  call void @b()\n  ret void", []string{"b", "a"}},
		{"quoted", "  call void @\"example.com/pkg.init\"(ptr undef)\n  ret void", []string{"example.com/pkg.init"}},
		{"indirect", "  call void %fp()\n  ret void", nil},
		{"helper by number", "  %0 = call i64 inttoptr (i64 14 to ptr)()\n  ret void", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f(ptr %fp) {\nentry:\n" + tt.body + "\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			if got := callees(m.Functions[0]); !slices.Equal(got, tt.want) {
				t.Errorf("callees() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStoredGlobal(t *testing.T) {
	tests := []struct {
		name string
		body string // the function's instructions; the last store is the one checked
		want string
	}{
		{"global", "  store i32 1, ptr @main.x, align 4", "main.x"},
		{"quoted global", "  store i32 1, ptr @\"example.com/pkg.x\", align 4", "example.com/pkg.x"},
		{"constant getelementptr", "  store i32 1, ptr getelementptr inbounds ([4 x i32], ptr @main.t, i32 0, i64 1), align 4", "main.t"},
		{"getelementptr instruction", "  %0 = getelementptr inbounds [4 x i32], ptr @main.t, i32 0, i64 1\n  store i32 1, ptr %0, align 4", "main.t"},
		{"chained getelementptrs", "  %0 = getelementptr inbounds { [4 x i32] }, ptr @main.s, i32 0, i32 0\n  %1 = getelementptr inbounds [4 x i32], ptr %0, i32 0, i64 1\n  store i32 1, ptr %1, align 4", "main.s"},
		{"atomic", "  store atomic i32 1, ptr @main.x seq_cst, align 4", "main.x"},
		{"local variable", "  %t = alloca i32, align 4\n  store i32 1, ptr %t, align 4", ""},
		{"parameter", "  store i32 1, ptr %p, align 4", ""},
		{"not a store", "  %0 = load i32, ptr @main.x, align 4", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f(ptr %p) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			fn := m.Functions[0]
			ir.EnsureBlocks(fn)
			insts := fn.Blocks[0].Instructions
			if got := storedGlobal(fn, insts[len(insts)-2]); got != tt.want {
				t.Errorf("storedGlobal() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStorePointer(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"store i32 %0, ptr @main.x, align 4, !dbg !5", "@main.x"},
		{"store [4 x i32] [i32 0, i32 1, i32 4, i32 9], ptr @main.t, align 4", "@main.t"},
		{"store { ptr, i64 } { ptr @s, i64 3 }, ptr %0, align 8", "%0"},
		{"store volatile i32 1, ptr %p, align 4", "%p"},
		{"store atomic i32 1, ptr @main.x seq_cst, align 4", "@main.x seq_cst"},
		{"%0 = load i32, ptr @main.x, align 4", ""},
		{"store i32 1", ""},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			if got := storePointer(tt.raw); got != tt.want {
				t.Errorf("storePointer(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestGoVarName(t *testing.T) {
	tests := []struct {
		sym  string
		want string
	}{
		{"main.count", "count"},
		{"example.com/pkg.count", "pkg.count"},
		{"github.com/a/b/c.v", "c.v"},
	}
	for _, tt := range tests {
		t.Run(tt.sym, func(t *testing.T) {
			if got := goVarName(tt.sym); got != tt.want {
				t.Errorf("goVarName(%q) = %q, want %q", tt.sym, got, tt.want)
			}
		})
	}
}
