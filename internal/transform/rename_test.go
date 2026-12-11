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
		{name: "name that needs quotes", globals: []string{`main.caf\C3\A9`},
			wantRenames: []symbolRename{{`main.caf\C3\A9`, `caf\C3\A9`}}},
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

func TestGoName(t *testing.T) {
	tests := []struct {
		sym  string
		want string
	}{
		{"main.events", "events"},
		{"example.com/sub/counts.Counts", "Counts"},
		{"example.com/sub/v2.Counts", "Counts"},
		{"events", "events"},
		{"main.", ""},
	}
	for _, tt := range tests {
		t.Run(tt.sym, func(t *testing.T) {
			if got := goName(tt.sym); got != tt.want {
				t.Errorf("goName(%q) = %q, want %q", tt.sym, got, tt.want)
			}
		})
	}
}

func TestApplyRenames(t *testing.T) {
	tests := []struct {
		name        string
		global      string
		modified    bool // the global is written from its fields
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
			name:        "renames refs in entries, function, and body",
			global:      `@main.events = global i32 0`,
			funcRaw:     "define i32 @f(ptr @main.events) {",
			body:        "  store ptr @main.events, ptr %0",
			renames:     []symbolRename{{old: "main.events", new: "events"}},
			wantInEntry: "@events",
			wantInit:    "0",
			wantName:    "events",
			wantAbsent:  "@main.events",
		},
		{
			name:        "renames refs in the initializer of a global written from its fields",
			global:      `@"main$alloc" = internal global [2 x ptr] [ptr null, ptr @main.inner], section ".data"`,
			modified:    true,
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
			g.Modified = tt.modified
			if errs := applyRenames(m, tt.renames, "variable"); errs != nil {
				t.Fatalf("applyRenames() = %v", errs)
			}
			if fn := m.Functions[0]; tt.wantFunc != "" && fn.Name != tt.wantFunc {
				t.Errorf("function %s, want %s", fn.Name, tt.wantFunc)
			}

			if !strings.Contains(m.Entries[0].Raw, tt.wantInEntry) {
				t.Errorf("entry %q does not contain %q", m.Entries[0].Raw, tt.wantInEntry)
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

func TestRenameInFunction(t *testing.T) {
	tests := []struct {
		name     string
		fn       *ir.Function
		old      string
		new      string
		wantRaw  string
		wantInst string // expected Raw of first instruction in first block
	}{
		{
			name: "rename in define line",
			fn: &ir.Function{
				Raw:    "define i32 @old_func(ptr %ctx) {",
				Blocks: []*ir.BasicBlock{{Label: "entry", Instructions: []*ir.Instruction{}}},
			},
			old:     "old_func",
			new:     "new_func",
			wantRaw: "define i32 @new_func(ptr %ctx) {",
		},
		{
			name: "rename in instruction Raw",
			fn: &ir.Function{
				Raw: "define void @caller() {",
				Blocks: []*ir.BasicBlock{
					{
						Label: "entry",
						Instructions: []*ir.Instruction{
							{Kind: ir.InstOther, Raw: "  call void @old_func()"},
						},
					},
				},
			},
			old:      "old_func",
			new:      "new_func",
			wantRaw:  "define void @caller() {",
			wantInst: "  call void @new_func()",
		},
		{
			name: "rename in modified instruction AST fields",
			fn: &ir.Function{
				Raw: "define void @caller() {",
				Blocks: []*ir.BasicBlock{
					{
						Label: "entry",
						Instructions: []*ir.Instruction{
							{
								Kind:     ir.InstCall,
								Modified: true,
								Raw:      "  call void @old_func(ptr @old_func)",
								Call: &ir.CallInst{
									RetType: "void",
									Callee:  "old_func",
									Args:    "ptr @old_func",
								},
							},
						},
					},
				},
			},
			old:      "old_func",
			new:      "new_func",
			wantRaw:  "define void @caller() {",
			wantInst: "  call void @new_func(ptr @new_func)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			renameInFunction(tt.fn, symbolRename{tt.old, tt.new})
			if tt.fn.Raw != tt.wantRaw {
				t.Errorf("fn.Raw = %q, want %q", tt.fn.Raw, tt.wantRaw)
			}
			if tt.wantInst != "" {
				inst := tt.fn.Blocks[0].Instructions[0]
				if inst.Raw != tt.wantInst {
					t.Errorf("inst.Raw = %q, want %q", inst.Raw, tt.wantInst)
				}
			}
			// Check AST fields were updated for modified instructions
			if tt.name == "rename in modified instruction AST fields" {
				call := tt.fn.Blocks[0].Instructions[0].Call
				if call.Callee != "new_func" {
					t.Errorf("Call.Callee = %q, want %q", call.Callee, "new_func")
				}
				if call.Args != "ptr @new_func" {
					t.Errorf("Call.Args = %q, want %q", call.Args, "ptr @new_func")
				}
			}
		})
	}
}

func TestRenameInInstruction(t *testing.T) {
	tests := []struct {
		name     string
		inst     *ir.Instruction
		old      string
		new      string
		wantRaw  string
		checkAST func(t *testing.T, inst *ir.Instruction)
	}{
		{
			name:    "unmodified instruction updates Raw",
			inst:    &ir.Instruction{Kind: ir.InstOther, Raw: "  call void @old_fn()"},
			old:     "old_fn",
			new:     "new_fn",
			wantRaw: "  call void @new_fn()",
		},
		{
			name: "modified InstCall updates Callee and Args",
			inst: &ir.Instruction{
				Kind:     ir.InstCall,
				Modified: true,
				Raw:      "  call void @old_fn(ptr @old_fn)",
				Call: &ir.CallInst{
					RetType: "void",
					Callee:  "old_fn",
					Args:    "ptr @old_fn",
				},
			},
			old:     "old_fn",
			new:     "new_fn",
			wantRaw: "  call void @new_fn(ptr @new_fn)",
			checkAST: func(t *testing.T, inst *ir.Instruction) {
				t.Helper()
				if inst.Call.Callee != "new_fn" {
					t.Errorf("Call.Callee = %q, want %q", inst.Call.Callee, "new_fn")
				}
				if inst.Call.Args != "ptr @new_fn" {
					t.Errorf("Call.Args = %q, want %q", inst.Call.Args, "ptr @new_fn")
				}
			},
		},
		{
			name: "modified InstGEP updates Base",
			inst: &ir.Instruction{
				Kind:     ir.InstGEP,
				Modified: true,
				Raw:      "  %1 = getelementptr inbounds i8, ptr @old_global, i32 0",
				GEP: &ir.GEPInst{
					Inbounds: true,
					BaseType: "i8",
					PtrType:  "ptr",
					Base:     "@old_global",
					Indices:  []string{"i32 0"},
				},
			},
			old:     "old_global",
			new:     "new_global",
			wantRaw: "  %1 = getelementptr inbounds i8, ptr @new_global, i32 0",
			checkAST: func(t *testing.T, inst *ir.Instruction) {
				t.Helper()
				if inst.GEP.Base != "@new_global" {
					t.Errorf("GEP.Base = %q, want %q", inst.GEP.Base, "@new_global")
				}
			},
		},
		{
			name: "unmodified InstCall updates Callee and Args",
			inst: &ir.Instruction{
				Kind: ir.InstCall,
				Raw:  "  call void @old_fn(ptr @old_fn, ptr undef)",
				Call: &ir.CallInst{RetType: "void", Callee: "old_fn", Args: "ptr @old_fn, ptr undef"},
			},
			old:     "old_fn",
			new:     "new_fn",
			wantRaw: "  call void @new_fn(ptr @new_fn, ptr undef)",
			checkAST: func(t *testing.T, inst *ir.Instruction) {
				t.Helper()
				if inst.Call.Callee != "new_fn" || inst.Call.Args != "ptr @new_fn, ptr undef" {
					t.Errorf("Call = %q(%q), want new_fn(ptr @new_fn, ptr undef)", inst.Call.Callee, inst.Call.Args)
				}
			},
		},
		{
			name:    "instruction without match no change",
			inst:    &ir.Instruction{Kind: ir.InstOther, Raw: "  ret void"},
			old:     "nonexistent",
			new:     "replacement",
			wantRaw: "  ret void",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			renameInInstruction(tt.inst, symbolRename{tt.old, tt.new})
			if tt.inst.Raw != tt.wantRaw {
				t.Errorf("inst.Raw = %q, want %q", tt.inst.Raw, tt.wantRaw)
			}
			if tt.checkAST != nil {
				tt.checkAST(t, tt.inst)
			}
		})
	}
}

func TestReplaceSymbol(t *testing.T) {
	tests := []struct{ in, want string }{
		{"call void @main.max(ptr undef)", "call void @max(ptr undef)"},
		{"call void @main.maxArgs(ptr undef)", "call void @main.maxArgs(ptr undef)"},
		{"load i32, ptr @main.max, align 4", "load i32, ptr @max, align 4"},
		{"@main.max = global i32 0", "@max = global i32 0"},
		{"store i32 1, ptr @main.max.1", "store i32 1, ptr @main.max.1"},
		{"ptr @main.max, ptr @main.max", "ptr @max, ptr @max"},
		{"no symbol here", "no symbol here"},
	}
	for _, tt := range tests {
		if got := replaceSymbol(tt.in, "@main.max", "@max"); got != tt.want {
			t.Errorf("replaceSymbol(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
