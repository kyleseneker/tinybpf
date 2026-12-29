package transform

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestSymbolNames(t *testing.T) {
	m, err := ir.Parse(`@main.x = global i32 0
@"example.com/pkg.y" = internal global i32 0

declare void @main.decl()

define void @prog() {
entry:
  ret void
}
`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"main.x": "main.x", "example.com/pkg.y": "example.com/pkg.y", "main.decl": "main.decl",
		"prog": "prog"}
	if got := symbolNames(m); !maps.Equal(got, want) {
		t.Errorf("symbolNames() = %v, want %v", got, want)
	}
}

func TestGoNameRenames(t *testing.T) {
	m, err := ir.Parse(`@main.x = global i32 0
@main.prog = global i32 0
@"example.com/a.Counts" = global i32 0
@"example.com/b.Counts" = global i32 0
@"main.caf\C3\A9" = global i32 0
@events = global i32 0

define void @prog() {
entry:
  ret void
}
`)
	if err != nil {
		t.Fatal(err)
	}
	globals := m.GlobalsByName()
	tests := []struct {
		name        string
		globals     []string
		wantRenames []symbolRename
	}{
		{name: "to its Go name", globals: []string{"main.x"}, wantRenames: []symbolRename{{"main.x", "x"}}},
		{name: "name that needs quotes", globals: []string{"main.café"},
			wantRenames: []symbolRename{{"main.café", "café"}}},
		{name: "name without a package", globals: []string{"events"}, wantRenames: []symbolRename{{"events", "events"}}},
		{name: "two globals with one Go name", globals: []string{"example.com/a.Counts", "example.com/b.Counts"},
			wantRenames: []symbolRename{{"example.com/a.Counts", "Counts"}, {"example.com/b.Counts", "Counts"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gs []*ir.Global
			for _, name := range tt.globals {
				gs = append(gs, globals[name])
			}
			if renames := goNameRenames(gs); !slices.Equal(renames, tt.wantRenames) {
				t.Errorf("goNameRenames() = %v, want %v", renames, tt.wantRenames)
			}
		})
	}
}

func TestApplyRenames(t *testing.T) {
	tests := []struct {
		name        string
		global      string
		funcRaw     string
		body        string
		renames     []symbolRename
		wantInEntry string
		wantInit    string
		wantName    string
		wantFunc    string
		wantAbsent  string
	}{
		{
			name:        "renames refs in entries and a function body",
			global:      `@main.events = global i32 0`,
			funcRaw:     "define i32 @f(ptr %p) {",
			body:        "  store ptr @main.events, ptr %0",
			renames:     []symbolRename{{old: "main.events", new: "events"}},
			wantInEntry: "@events",
			wantInit:    "0",
			wantName:    "events",
			wantAbsent:  "@main.events",
		},
		{
			name:        "leaves a string constant that spells a reference",
			global:      `@main.events = global [12 x i8] c"@main.events"`,
			funcRaw:     "define i32 @f() {",
			body:        "  ret i32 0",
			renames:     []symbolRename{{old: "main.events", new: "events"}},
			wantInEntry: `@events = global [12 x i8] c"@main.events"`,
			wantInit:    `c"@main.events"`,
			wantName:    "events",
		},
		{
			name:        "renames refs in a global's initializer",
			global:      `@"main$alloc" = internal global [2 x ptr] [ptr null, ptr @main.inner], section ".data"`,
			funcRaw:     "define i32 @f() {",
			body:        "  ret i32 0",
			renames:     []symbolRename{{old: "main.inner", new: "inner"}},
			wantInEntry: "ptr @inner]",
			wantInit:    "[ptr null, ptr @inner]",
			wantName:    "main$alloc",
			wantAbsent:  "@main.inner",
		},
		{
			name:        "renames a quoted global and its references",
			global:      `@"example.com/sub/counts.Counts" = global i32 0, section ".maps"`,
			funcRaw:     "define i32 @f() {",
			body:        `  %0 = load i32, ptr @"example.com/sub/counts.Counts", align 4`,
			renames:     []symbolRename{{old: "example.com/sub/counts.Counts", new: "Counts"}},
			wantInEntry: "@Counts = global",
			wantInit:    "0",
			wantName:    "Counts",
			wantAbsent:  "example.com/sub/counts.Counts",
		},
		{
			name:        "renames a function and its calls, once for a rename given twice",
			global:      `@main.x = global i32 0`,
			funcRaw:     "define i32 @main.parse(ptr %ctx) {",
			body:        "  %0 = call i32 @main.parse(ptr %ctx)\n  ret i32 %0",
			renames:     []symbolRename{{old: "main.parse", new: "parse"}, {old: "main.parse", new: "parse"}},
			wantInEntry: "@main.x",
			wantInit:    "0",
			wantName:    "main.x",
			wantFunc:    "parse",
			wantAbsent:  "@main.parse",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.global + "\n\n" + tt.funcRaw + "\n" + tt.body + "\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			g := m.Globals[0]
			if errs := applyRenames(m, tt.renames, "variable"); errs != nil {
				t.Fatalf("applyRenames() = %v", errs)
			}
			if fn := m.Functions[0]; tt.wantFunc != "" && fn.Name != tt.wantFunc {
				t.Errorf("function %s, want %s", fn.Name, tt.wantFunc)
			}

			if entry := m.EntryText(0); !strings.Contains(entry, tt.wantInEntry) {
				t.Errorf("entry %q does not contain %q", entry, tt.wantInEntry)
			}
			if g.Initializer != tt.wantInit || g.Name != tt.wantName {
				t.Errorf("global %s = %q, want %s = %q", g.Name, g.Initializer, tt.wantName, tt.wantInit)
			}
			if out := ir.Serialize(m); tt.wantAbsent != "" && strings.Contains(out, tt.wantAbsent) {
				t.Errorf("module still contains %q:\n%s", tt.wantAbsent, out)
			}
		})
	}
}

func TestRenameInFunction(t *testing.T) {
	tests := []struct {
		name     string
		line     string // the function's one instruction
		wantInst string
	}{
		{"a callee", "  call void @old_func()", "call void @new_func()"},
		{"the function itself", "  call void @caller()", "call void @new_caller()"},
		{"a getelementptr's base", "  %1 = getelementptr inbounds i8, ptr @old_func, i32 0",
			"%1 = getelementptr inbounds i8, ptr @new_func, i32 0"},
		{"a call's attributes", `  call void @f() [ "x"(ptr @old_func) ]`, `call void @f() [ "x"(ptr @new_func) ]`},
		{"an operand", "  %v = load i32, ptr @old_func, align 4", "%v = load i32, ptr @new_func, align 4"},
		{"no reference", "  ret void", "ret void"},
		{"a callee and an argument", "  call void @old_func(ptr @old_func)", "call void @new_func(ptr @new_func)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{Name: "caller", RetType: "void",
				Blocks: []*ir.BasicBlock{{Label: "entry", Instructions: []*ir.Instruction{ir.ParseInstruction(tt.line)}}}}
			inst := fn.Blocks[0].Instructions[0]
			renameInFunction(fn, map[string]string{"old_func": "new_func", "caller": "new_caller"})
			if got := inst.String(); got != tt.wantInst || fn.Blocks[0].Instructions[0] != inst {
				t.Errorf("instruction = %q, want %q, renamed in place", got, tt.wantInst)
			}
			if fn.Name != "new_caller" {
				t.Errorf("function %s, want new_caller", fn.Name)
			}
		})
	}
}

func TestCheckRenames(t *testing.T) {
	m, err := ir.Parse(`@main.prog = global i32 0
@"example.com/a.Counts" = global i32 0

declare void @main.decl()

define void @prog() {
entry:
  ret void
}
`)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		renames  []symbolRename
		want     []symbolRename
		wantErrs []string
	}{
		{name: "to a free name", renames: []symbolRename{{"main.decl", "decl"}}, want: []symbolRename{{"main.decl", "decl"}}},
		{name: "given twice", renames: []symbolRename{{"main.decl", "decl"}, {"main.decl", "decl"}},
			want: []symbolRename{{"main.decl", "decl"}}},
		{name: "to the name it has", renames: []symbolRename{{"prog", "prog"}}},
		{name: "to a name another symbol has", renames: []symbolRename{{"main.prog", "prog"}},
			wantErrs: []string{"variable main.prog and prog would both be named prog in the object"}},
		{name: "to a name the kernel rejects", renames: []symbolRename{{"main.größe", "größe"}},
			wantErrs: []string{"variable größe has a name the kernel rejects: it takes up to 127 of the letters a to z and " +
				"A to Z, digits, and underscores"}},
		{name: "to the name it has, which the kernel rejects, twice", renames: []symbolRename{{"café", "café"}, {"café", "café"}},
			wantErrs: []string{"variable café has a name the kernel rejects: it takes up to 127 of the letters a to z and " +
				"A to Z, digits, and underscores"}},
		{name: "to a name an earlier rename takes",
			renames: []symbolRename{{"example.com/a.Counts", "Counts"}, {"example.com/b.Counts", "Counts"}},
			want:    []symbolRename{{"example.com/a.Counts", "Counts"}},
			wantErrs: []string{"variable example.com/b.Counts and example.com/a.Counts would both be named Counts in the " +
				"object"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, errs := checkRenames(m, tt.renames, "variable")
			var gotErrs []string
			for _, err := range errs {
				gotErrs = append(gotErrs, err.Error())
			}
			if !slices.Equal(got, tt.want) || !slices.Equal(gotErrs, tt.wantErrs) {
				t.Errorf("checkRenames() = %v, %q, want %v, %q", got, gotErrs, tt.want, tt.wantErrs)
			}
		})
	}
}
