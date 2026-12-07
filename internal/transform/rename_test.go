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

define internal void @main.gone() {
entry:
  ret void
}
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range m.Functions {
		fn.Removed = fn.Name == "main.gone"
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
	globals := make(map[string]*ir.Global, len(m.Globals))
	for _, g := range m.Globals {
		globals[g.Name] = g
	}
	tests := []struct {
		name        string
		globals     []string
		wantRenames []symbolRename
		wantErrs    []string
	}{
		{name: "to its Go name", globals: []string{"main.x"}, wantRenames: []symbolRename{{"@main.x", "@x"}}},
		{name: "name that needs quotes", globals: []string{`main.caf\C3\A9`},
			wantRenames: []symbolRename{{`@"main.caf\C3\A9"`, `@"caf\C3\A9"`}}},
		{name: "name without a package", globals: []string{"events"}},
		{name: "Go name another symbol has", globals: []string{"main.prog"},
			wantErrs: []string{"variable main.prog and prog would both be named prog in the object"}},
		{name: "Go name another of the globals takes first", globals: []string{"example.com/a.Counts", "example.com/b.Counts"},
			wantRenames: []symbolRename{{`@"example.com/a.Counts"`, "@Counts"}},
			wantErrs:    []string{"variable example.com/b.Counts and example.com/a.Counts would both be named Counts in the object"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gs []*ir.Global
			for _, name := range tt.globals {
				gs = append(gs, globals[name])
			}
			renames, errs := goNameRenames(m, gs, "variable")
			var gotErrs []string
			for _, err := range errs {
				gotErrs = append(gotErrs, err.Error())
			}
			if !slices.Equal(renames, tt.wantRenames) || !slices.Equal(gotErrs, tt.wantErrs) {
				t.Errorf("goNameRenames() = %v, %q, want %v, %q", renames, gotErrs, tt.wantRenames, tt.wantErrs)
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
		entryRaw    string
		global      *ir.Global
		funcRaw     string
		bodyRaw     []string
		renames     []symbolRename
		wantInEntry string
		wantInit    string
		wantName    string
		wantAbsent  string
	}{
		{
			name:        "renames refs in entries, function, and body",
			entryRaw:    `@main.events = global i32 0`,
			funcRaw:     "define i32 @f(ptr @main.events) {",
			bodyRaw:     []string{"  store ptr @main.events, ptr %0"},
			renames:     []symbolRename{{oldRef: "@main.events", newRef: "@events"}},
			wantInEntry: "@events",
			wantAbsent:  "@main.events",
		},
		{
			name:     "renames refs in the initializer of a global written from its fields",
			entryRaw: `@"main$alloc" = internal global [2 x ptr] [ptr null, ptr @main.inner], section ".data"`,
			global: &ir.Global{Name: "main$alloc", Linkage: "internal global", Type: "[2 x ptr]",
				Initializer: "[ptr null, ptr @main.inner]", Section: ".data", Modified: true},
			funcRaw:     "define i32 @f() {",
			bodyRaw:     []string{"  ret i32 0"},
			renames:     []symbolRename{{oldRef: "@main.inner", newRef: "@inner"}},
			wantInEntry: "ptr @inner]",
			wantInit:    "[ptr null, ptr @inner]",
			wantName:    "main$alloc",
			wantAbsent:  "@main.inner",
		},
		{
			name:        "renames a quoted global and its references",
			entryRaw:    `@"example.com/sub/counts.Counts" = global i32 0, section ".maps"`,
			global:      &ir.Global{Name: "example.com/sub/counts.Counts", Linkage: "global", Type: "i32", Initializer: "0"},
			funcRaw:     "define i32 @f() {",
			bodyRaw:     []string{`  %0 = load i32, ptr @"example.com/sub/counts.Counts", align 4`},
			renames:     []symbolRename{{oldRef: `@"example.com/sub/counts.Counts"`, newRef: "@Counts"}},
			wantInEntry: "@Counts = global",
			wantInit:    "0",
			wantName:    "Counts",
			wantAbsent:  "example.com/sub/counts.Counts",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{
				Raw:     tt.funcRaw,
				BodyRaw: tt.bodyRaw,
			}
			m := &ir.Module{
				Entries: []ir.TopLevelEntry{
					{Kind: ir.TopGlobal, Raw: tt.entryRaw, Global: tt.global},
					{Kind: ir.TopFunction, Function: fn, Raw: fn.Raw},
				},
			}
			applyRenames(m, tt.renames)

			if !strings.Contains(m.Entries[0].Raw, tt.wantInEntry) {
				t.Error("entry raw not renamed")
			}
			if tt.global != nil && tt.global.Initializer != tt.wantInit {
				t.Errorf("initializer = %q, want %q", tt.global.Initializer, tt.wantInit)
			}
			if tt.global != nil && tt.global.Name != tt.wantName {
				t.Errorf("name = %q, want %q", tt.global.Name, tt.wantName)
			}
			if strings.Contains(fn.Raw, tt.wantAbsent) {
				t.Error("function raw not renamed")
			}
			if len(fn.Blocks) == 0 {
				t.Fatal("expected blocks to be populated")
			}
			for _, block := range fn.Blocks {
				for _, inst := range block.Instructions {
					if strings.Contains(inst.Raw, tt.wantAbsent) {
						t.Error("instruction body not renamed")
					}
				}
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
			old:     "@old_func",
			new:     "@new_func",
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
			old:      "@old_func",
			new:      "@new_func",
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
									Callee:  "@old_func",
									Args:    "ptr @old_func",
								},
							},
						},
					},
				},
			},
			old:      "@old_func",
			new:      "@new_func",
			wantRaw:  "define void @caller() {",
			wantInst: "  call void @new_func(ptr @new_func)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			renameInFunction(tt.fn, tt.old, tt.new)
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
				if call.Callee != "@new_func" {
					t.Errorf("Call.Callee = %q, want %q", call.Callee, "@new_func")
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
			old:     "@old_fn",
			new:     "@new_fn",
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
					Callee:  "@old_fn",
					Args:    "ptr @old_fn",
				},
			},
			old:     "@old_fn",
			new:     "@new_fn",
			wantRaw: "  call void @new_fn(ptr @new_fn)",
			checkAST: func(t *testing.T, inst *ir.Instruction) {
				t.Helper()
				if inst.Call.Callee != "@new_fn" {
					t.Errorf("Call.Callee = %q, want %q", inst.Call.Callee, "@new_fn")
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
			old:     "@old_global",
			new:     "@new_global",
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
				Call: &ir.CallInst{RetType: "void", Callee: "@old_fn", Args: "ptr @old_fn, ptr undef"},
			},
			old:     "@old_fn",
			new:     "@new_fn",
			wantRaw: "  call void @new_fn(ptr @new_fn, ptr undef)",
			checkAST: func(t *testing.T, inst *ir.Instruction) {
				t.Helper()
				if inst.Call.Callee != "@new_fn" || inst.Call.Args != "ptr @new_fn, ptr undef" {
					t.Errorf("Call = %q(%q), want @new_fn(ptr @new_fn, ptr undef)", inst.Call.Callee, inst.Call.Args)
				}
			},
		},
		{
			name:    "instruction without match no change",
			inst:    &ir.Instruction{Kind: ir.InstOther, Raw: "  ret void"},
			old:     "@nonexistent",
			new:     "@replacement",
			wantRaw: "  ret void",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			renameInInstruction(tt.inst, tt.old, tt.new)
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
