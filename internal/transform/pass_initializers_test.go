package transform

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// initializersMeta is the debug information of the variables in TestInitializersModule's cases: shift is declared at
// line 13 of prog.go, and table at line 15.
const initializersMeta = `
!3 = !DIGlobalVariableExpression(var: !4, expr: !DIExpression())
!4 = distinct !DIGlobalVariable(name: "main.shift", scope: !102, file: !102, line: 13, type: !7, isLocal: false, isDefinition: true)
!5 = !DIGlobalVariableExpression(var: !6, expr: !DIExpression())
!6 = distinct !DIGlobalVariable(name: "main.table", scope: !102, file: !102, line: 15, type: !7, isLocal: false, isDefinition: true)
!7 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
` + debugUnit

func TestInitializersModule(t *testing.T) {
	const globals = "@main.shift = internal global i32 0, align 4, !dbg !3\n" +
		"@main.table = internal global [4 x i32] zeroinitializer, align 4, !dbg !5\n" +
		"@os.Args = internal global { ptr, i64, i64 } zeroinitializer, align 8\n" +
		"@runtime.state = internal global i64 0, align 8\n\n"
	const initAllCallingMainInit = "define internal void @runtime.initAll(ptr %context) {\nentry:\n" +
		"  call void @main.init(ptr undef)\n  ret void\n}\n\n"
	tests := []struct {
		name    string
		ir      string
		wantErr []string
		startup map[string]bool // the variables recorded as set when the program starts, or, if false, as maybe set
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
			ir: globals + initAllCallingMainInit + `define internal void @main.init(ptr %context) {
entry:
  %0 = call i32 @main.pureShift(i32 3, ptr undef)
  store i32 %0, ptr @main.shift, align 4
  %1 = call [4 x i32] @main.buildTable(ptr undef)
  store [4 x i32] %1, ptr @main.table, align 4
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
			startup: map[string]bool{"main.shift": true, "main.table": true},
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
  store i32 4, ptr %0, align 4
  ret void
}
`,
			wantErr: []string{"setting table when the program starts is not supported in BPF programs (prog.go:15)"},
			startup: map[string]bool{"main.table": true},
		},
		{
			name: "one error per variable",
			ir: globals + initAllCallingMainInit + `define internal void @main.init(ptr %context) {
entry:
  store i32 1, ptr @main.shift, align 4
  store i32 2, ptr @main.shift, align 4
  ret void
}
`,
			wantErr: []string{"setting shift when the program starts is not supported in BPF programs (prog.go:13)"},
			startup: map[string]bool{"main.shift": true},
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
		{
			name: "another package's variable, left to unsupported",
			ir: globals + `define internal void @runtime.initAll(ptr %context) {
entry:
  store { ptr, i64, i64 } { ptr @runtime.state, i64 1, i64 1 }, ptr @os.Args, align 8
  ret void
}
`,
			startup: map[string]bool{"os.Args": true},
		},
		{
			name: "another package's variable whose elements a called function sets",
			ir: globals + `@"crc32$alloc" = internal global [4 x i8] zeroinitializer, align 4
@crc32.IEEETable = internal global ptr @"crc32$alloc", align 8

define internal void @runtime.initAll(ptr %context) {
entry:
  call void @crc32.populate(ptr @"crc32$alloc", ptr undef)
  ret void
}

define internal void @crc32.populate(ptr %t, ptr %context) {
entry:
  store i32 1, ptr %t, align 4
  ret void
}
`,
			startup: map[string]bool{"crc32$alloc": false, "crc32.IEEETable": false},
		},
		{
			name: "init function that sets one of two variables",
			ir: globals + `define internal void @runtime.initAll(ptr %context) {
entry:
  call void @"main.init#1"(ptr undef)
  ret void
}

define internal void @"main.init#1"(ptr %context) {
entry:
  %p = select i1 icmp ugt (ptr @main.table, ptr null), ptr @main.shift, ptr @main.table
  store i32 5, ptr %p, align 4
  ret void
}
`,
			wantErr: []string{"package main's initializers, which run when the program starts, are not supported in BPF programs"},
			startup: map[string]bool{"main.shift": false, "main.table": false},
		},
		{
			name: "variable of main that no store sets",
			ir: globals + `define internal void @runtime.initAll(ptr %context) {
entry:
  %0 = atomicrmw add ptr @main.shift, i32 5 seq_cst, align 4
  ret void
}
`,
			wantErr: []string{"package main's initializers, which run when the program starts, are not supported in BPF programs"},
			startup: map[string]bool{"main.shift": false},
		},
		{
			name: "one error per helper and kfunc called",
			ir: globals + initAllCallingMainInit + `declare i64 @"github.com/kyleseneker/tinybpf/bpf.KtimeGetNs"(ptr)

declare void @main.bpfKfuncBpfRcuReadLock(ptr)

define internal void @main.init(ptr %context) {
entry:
  %0 = call i64 @"github.com/kyleseneker/tinybpf/bpf.KtimeGetNs"(ptr undef)
  %1 = call i64 @"github.com/kyleseneker/tinybpf/bpf.KtimeGetNs"(ptr undef)
  call void @main.bpfKfuncBpfRcuReadLock(ptr undef)
  ret void
}
`,
			wantErr: []string{
				"calling bpf.KtimeGetNs when the program starts is not supported in BPF programs",
				"calling bpfKfuncBpfRcuReadLock when the program starts is not supported in BPF programs",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + initializersMeta)
			if err != nil {
				t.Fatal(err)
			}
			startup := make(map[string]bool)
			err = initializersModule(m, startup)
			if !maps.Equal(startup, tt.startup) {
				t.Errorf("startup = %v, want %v", startup, tt.startup)
			}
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

func TestHelperCalls(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"function of the program's", "  call void @main.g()", nil},
		{"helper, twice, and kfunc", "  %a = call i64 @main.bpfKtimeGetNs()\n  %b = call i64 @main.bpfKtimeGetNs()\n" +
			"  call void @main.bpfKfuncBpfRcuReadLock()", []string{
			"calling bpfKtimeGetNs when the program starts is not supported in BPF programs",
			"calling bpfKfuncBpfRcuReadLock when the program starts is not supported in BPF programs"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f() {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, err := range helperCalls(m.Functions) {
				got = append(got, err.Error())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("helperCalls() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestStartupCode(t *testing.T) {
	m, err := ir.Parse(`@hook = internal global { ptr, ptr } { ptr undef, ptr @hooked }

define void @a() {
entry:
  call void @b()
  call void @c()
  ret void
}

define void @b() {
entry:
  call void @c()
  call void @a()
  call void @b()
  ret void
}

define void @c() {
entry:
  call void @ext()
  ret void
}

define void @stores() {
entry:
  store ptr @c, ptr @hook, align 8
  ret void
}

define void @chooses(i1 %c) {
entry:
    #dbg_value(ptr @b, !1, !DIExpression(), !2)
  %f = select i1 %c, ptr @c, ptr @stores
  call void %f()
  ret void
}

define void @loads() {
entry:
  %f = load { ptr, ptr }, ptr @hook, align 8
  call void @calls({ ptr, ptr } %f)
  ret void
}

define void @calls({ ptr, ptr } %f) {
entry:
  %0 = extractvalue { ptr, ptr } %f, 1
  call void %0()
  ret void
}

define void @hooked() {
entry:
  ret void
}

declare void @ext()
`)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		root string
		want []string
	}{
		{"calls, once each", "a", []string{"a", "b", "c"}},
		{"a call of a declared function", "c", []string{"c"}},
		{"a function that is not called", "stores", []string{"stores"}},
		{"a call of one of two functions, of which one refers to more", "chooses", []string{"chooses", "c", "stores", "hooked"}},
		{"a call of what a variable holds", "loads", []string{"loads", "calls", "hooked"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, fn := range startupCode(m, m.FunctionsByName()[tt.root]) {
				got = append(got, fn.Name)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("startupCode(%s) = %v, want %v", tt.root, got, tt.want)
			}
		})
	}
}

func TestExposedVariables(t *testing.T) {
	const module = `@lib.x = internal global i32 7, align 4
@lib.table = internal global [4 x i32] zeroinitializer, align 4
@lib.ptr = internal global ptr @lib.x, align 8
@lib.holder = internal global { ptr } { ptr @"lib$pack" }, align 8
@"lib$pack" = internal constant { ptr } { ptr @lib.table }
@runtime.state = internal global i32 0, align 4

define i32 @get(ptr %p) {
entry:
  %0 = load i32, ptr %p, align 4
  ret i32 %0
}

declare void @set(ptr)
`
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"loads", "  %a = load i32, ptr @lib.x, align 4\n" +
			"  %b = load i32, ptr getelementptr inbounds ([4 x i32], ptr @lib.table, i32 0, i64 1), align 4", nil},
		{"store", "  store i32 1, ptr @lib.x, align 4", []string{"lib.x"}},
		{"atomic operations", "  %a = atomicrmw add ptr @lib.x, i32 5 seq_cst, align 4\n" +
			"  %b = cmpxchg ptr @lib.table, i32 0, i32 1 seq_cst seq_cst, align 4", []string{"lib.table", "lib.x"}},
		{"argument", "  call void @set(ptr @lib.x)", []string{"lib.x"}},
		{"argument of a function that only reads", "  %a = call i32 @get(ptr @lib.ptr)", nil},
		{"address that is stored", "  store ptr @lib.x, ptr %p, align 8", []string{"lib.x"}},
		{"comparison of a pointer's address", "  %a = icmp eq ptr @lib.ptr, null", nil},
		{"what a loaded pointer points to", "  %a = load ptr, ptr @lib.ptr, align 8\n  store i32 1, ptr %a, align 4", []string{"lib.x"}},
		{"what a loaded pointer leads to", "  %a = load ptr, ptr @lib.holder, align 8", []string{"lib.table"}},
		{"what a constant points to", "  call void @set(ptr @\"lib$pack\")", []string{"lib.table"}},
		{"debug record", "    #dbg_value(ptr @lib.x, !1, !DIExpression(), !2)", nil},
		{"TinyGo's runtime's", "  store i32 1, ptr @runtime.state, align 4", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f(ptr %p) {\nentry:\n" + tt.body + "\n  ret void\n}\n" + module)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Sorted(maps.Keys(exposedVariables(m, m.Functions[:1]))); !slices.Equal(got, tt.want) {
				t.Errorf("exposedVariables() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAddReferrers(t *testing.T) {
	m, err := ir.Parse(`@lib.outer = internal global ptr @lib.names, align 8
@lib.names = internal global { ptr, i64, i64 } { ptr @"lib$alloc", i64 2, i64 2 }, align 8
@"lib$alloc" = internal global [2 x i32] [i32 4, i32 5], align 4
@lib.other = internal global i32 3, align 4
`)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name          string
		startup, want map[string]bool
	}{
		{"none", map[string]bool{}, map[string]bool{}},
		{"a variable that none refers to", map[string]bool{"lib.other": true}, map[string]bool{"lib.other": true}},
		{"a slice's elements", map[string]bool{"lib$alloc": true},
			map[string]bool{"lib$alloc": true, "lib.names": false, "lib.outer": false}},
		{"one that is set itself", map[string]bool{"lib$alloc": false, "lib.names": true},
			map[string]bool{"lib$alloc": false, "lib.names": true, "lib.outer": false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addReferrers(tt.startup, m.Globals)
			if !maps.Equal(tt.startup, tt.want) {
				t.Errorf("addReferrers() leaves %v, want %v", tt.startup, tt.want)
			}
		})
	}
}

func TestIsVariable(t *testing.T) {
	tests := []struct {
		name   string
		global *ir.Global
		want   bool
	}{
		{"none", nil, false},
		{"variable", &ir.Global{Name: "lib.x", Linkage: "internal global"}, true},
		{"slice's elements", &ir.Global{Name: "lib$alloc", Linkage: "internal global"}, true},
		{"string's bytes", &ir.Global{Name: "lib$string", Linkage: "internal unnamed_addr constant"}, false},
		{"TinyGo's runtime's", &ir.Global{Name: "runtime.state", Linkage: "internal global"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isVariable(tt.global); got != tt.want {
				t.Errorf("isVariable() = %v, want %v", got, tt.want)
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
		{"store atomic i32 1, ptr @main.x seq_cst, align 4", "@main.x"},
		{"%0 = load i32, ptr @main.x, align 4", ""},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			if got := storePointer(ir.ParseInstruction(tt.raw)); got != tt.want {
				t.Errorf("storePointer(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}
