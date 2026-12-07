package transform

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/bpf"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestIsRuntimeFunc(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"main", true},
		{"__dynamic_loader", true},
		{"tinygo_signal_handler", true},
		{"runtime.runMain", true},
		{"internal/task.start", true},
		{"my_program", false},
		{"handle_connect", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isRuntimeFunc(tt.name); got != tt.want {
			t.Errorf("isRuntimeFunc(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIsRuntimeGlobal(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"runtime.scheduler", true},
		{"internal/task.state", true},
		{"reflect.typemap", true},
		{".string.1", true},
		{"llvm.used", true},
		{"main.events", false},
		{"my_global", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isRuntimeGlobal(tt.name); got != tt.want {
			t.Errorf("isRuntimeGlobal(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestParseMetaID(t *testing.T) {
	tests := []struct {
		input string
		want  int
	}{
		{"!42", 42},
		{"  !0", 0},
		{"!123 = !DICompositeType(tag: DW_TAG_structure_type)", 123},
		{"!", -1},
		{"!abc", -1},
		{"not meta", -1},
		{"", -1},
	}
	for _, tt := range tests {
		if got := parseMetaID(tt.input); got != tt.want {
			t.Errorf("parseMetaID(%q) = %d, want %d", tt.input, got, tt.want)
		}
	}
}

func TestIsIdentCharByte(t *testing.T) {
	tests := []struct {
		c    byte
		want bool
	}{
		{'a', true},
		{'z', true},
		{'A', true},
		{'Z', true},
		{'0', true},
		{'9', true},
		{'_', true},
		{'.', true},
		{' ', false},
		{'@', false},
		{'%', false},
		{'-', false},
	}
	for _, tt := range tests {
		if got := isIdentCharByte(tt.c); got != tt.want {
			t.Errorf("isIdentCharByte(%q) = %v, want %v", tt.c, got, tt.want)
		}
	}
}

func TestFirstCommaArg(t *testing.T) {
	tests := []struct {
		args string
		want string
	}{
		{"ptr %0, i32 4", "ptr %0"},
		{"i64 42", "i64 42"},
		{" ptr nonnull %sa , i32 16", "ptr nonnull %sa"},
		{"", ""},
	}
	for _, tt := range tests {
		if got := firstCommaArg(tt.args); got != tt.want {
			t.Errorf("firstCommaArg(%q) = %q, want %q", tt.args, got, tt.want)
		}
	}
}

func TestFindFirstFuncEntry(t *testing.T) {
	tests := []struct {
		name    string
		entries []ir.TopLevelEntry
		want    int
	}{
		{
			name: "declare first",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal},
				{Kind: ir.TopDeclare},
				{Kind: ir.TopFunction},
			},
			want: 1,
		},
		{
			name: "skip removed",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopDeclare, Removed: true},
				{Kind: ir.TopFunction},
			},
			want: 1,
		},
		{
			name:    "none found",
			entries: []ir.TopLevelEntry{{Kind: ir.TopGlobal}},
			want:    -1,
		},
		{
			name:    "empty",
			entries: nil,
			want:    -1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: tt.entries}
			if got := findFirstFuncEntry(m); got != tt.want {
				t.Errorf("findFirstFuncEntry() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestEntryTextLines(t *testing.T) {
	tests := []struct {
		name  string
		entry ir.TopLevelEntry
		want  []string
	}{
		{
			name:  "non-function returns Raw",
			entry: ir.TopLevelEntry{Kind: ir.TopGlobal, Raw: "@x = global i32 0"},
			want:  []string{"@x = global i32 0"},
		},
		{
			name: "function returns header plus body",
			entry: ir.TopLevelEntry{
				Kind: ir.TopFunction,
				Function: &ir.Function{
					Raw:     "define i32 @f() {",
					BodyRaw: []string{"entry:", "  ret i32 0"},
				},
			},
			want: []string{"define i32 @f() {", "entry:", "  ret i32 0"},
		},
		{
			name: "modified global returns its fields, which its raw text no longer matches",
			entry: ir.TopLevelEntry{Kind: ir.TopGlobal, Raw: "@x = global { ptr, i64, i64 } { ptr @a, i64 1, i64 1 }",
				Global: &ir.Global{Name: "x", Linkage: "global", Type: "{ ptr }", Initializer: "zeroinitializer", Modified: true}},
			want: []string{"@x = global { ptr } zeroinitializer"},
		},
		{
			name:  "function kind with nil Function returns Raw",
			entry: ir.TopLevelEntry{Kind: ir.TopFunction, Raw: "define void @g() {}"},
			want:  []string{"define void @g() {}"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := entryTextLines(tt.entry)
			if len(got) != len(tt.want) {
				t.Fatalf("entryTextLines() returned %d lines, want %d", len(got), len(tt.want))
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("line %d = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestFindSSADef(t *testing.T) {
	blocks := []*ir.BasicBlock{
		{
			Label: "entry",
			Instructions: []*ir.Instruction{
				{SSAName: "%0", Kind: ir.InstAlloca, Raw: "  %0 = alloca i32"},
				{SSAName: "%1", Kind: ir.InstOther, Raw: "  %1 = load i32, ptr %0"},
			},
		},
		{
			Label: "body",
			Instructions: []*ir.Instruction{
				{SSAName: "%2", Kind: ir.InstOther, Raw: "  %2 = add i32 %1, 1"},
				{SSAName: "", Kind: ir.InstOther, Raw: "  store i32 %2, ptr %0"},
			},
		},
	}
	tests := []struct {
		name    string
		ssaName string
		wantRaw string
	}{
		{"first block", "%0", "  %0 = alloca i32"},
		{"later block", "%2", "  %2 = add i32 %1, 1"},
		{"not defined", "%99", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if inst := findSSADef(blocks, tt.ssaName); inst != nil {
				got = inst.Raw
			}
			if got != tt.wantRaw {
				t.Errorf("findSSADef(_, %q) = %q, want %q", tt.ssaName, got, tt.wantRaw)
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

func TestIsRuntimeFuncInModule(t *testing.T) {
	src := `define double @fminimum(double %x, double %y) local_unnamed_addr #4 !dbg !1 {
  ret double %x
}
define noundef i32 @handle_connect(ptr %ctx) local_unnamed_addr #5 !dbg !2 {
  ret i32 0
}
define i32 @nodebug(ptr %ctx) {
  ret i32 0
}
!1 = distinct !DISubprogram(name: "runtime.fminimum", linkageName: "fminimum", spFlags: DISPFlagDefinition)
!2 = distinct !DISubprogram(name: "main.handle_connect", linkageName: "handle_connect", spFlags: DISPFlagDefinition)
`
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	metaByID := metadataByID(m)
	want := map[string]bool{"fminimum": true, "handle_connect": false, "nodebug": false}
	for _, fn := range m.Functions {
		if got := isRuntimeFuncInModule(fn, metaByID); got != want[fn.Name] {
			t.Errorf("isRuntimeFuncInModule(%s) = %v, want %v", fn.Name, got, want[fn.Name])
		}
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

func TestUnquotedCallee(t *testing.T) {
	tests := []struct {
		name string
		inst *ir.Instruction
		want string
	}{
		{"bare name", &ir.Instruction{Kind: ir.InstCall, Call: &ir.CallInst{Callee: "@abort"}}, "abort"},
		{"quoted name", &ir.Instruction{Kind: ir.InstCall, Call: &ir.CallInst{Callee: `@"github.com/x/bpf.f"`}}, "github.com/x/bpf.f"},
		{"not a call", &ir.Instruction{Kind: ir.InstOther}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unquotedCallee(tt.inst); got != tt.want {
				t.Errorf("unquotedCallee() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveMetaRefsFromAST(t *testing.T) {
	tests := []struct {
		name        string
		elementsRef string
		metaByID    map[int]*ir.MetadataNode
		wantLen     int
	}{
		{
			name:        "bad ref",
			elementsRef: "not_a_ref",
			wantLen:     0,
		},
		{
			name:        "missing node",
			elementsRef: "!99",
			metaByID:    map[int]*ir.MetadataNode{},
			wantLen:     0,
		},
		{
			name:        "empty tuple",
			elementsRef: "!0",
			metaByID:    map[int]*ir.MetadataNode{0: {ID: 0, Tuple: nil}},
			wantLen:     0,
		},
		{
			name:        "direct refs",
			elementsRef: "!0",
			metaByID: map[int]*ir.MetadataNode{
				0: {ID: 0, Tuple: []string{"!1", "!2"}},
				1: {ID: 1, Kind: "DIDerivedType"},
				2: {ID: 2, Kind: "DIDerivedType"},
			},
			wantLen: 2,
		},
		{
			name:        "nested tuple",
			elementsRef: "!0",
			metaByID: map[int]*ir.MetadataNode{
				0: {ID: 0, Tuple: []string{"!1"}},
				1: {ID: 1, Kind: "", Tuple: []string{"!2", "!3"}},
				2: {ID: 2, Kind: "DIDerivedType"},
				3: {ID: 3, Kind: "DIDerivedType"},
			},
			wantLen: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveMetaRefsFromAST(tt.elementsRef, tt.metaByID)
			if len(got) != tt.wantLen {
				t.Errorf("resolveMetaRefsFromAST() returned %d refs, want %d: %v", len(got), tt.wantLen, got)
			}
		})
	}
}

func TestFindMaxMetaIDFromModule(t *testing.T) {
	tests := []struct {
		name  string
		nodes []*ir.MetadataNode
		extra []ir.TopLevelEntry
		want  int
	}{
		{
			name:  "from nodes",
			nodes: []*ir.MetadataNode{{ID: 3}, {ID: 7}, {ID: 1}},
			want:  7,
		},
		{
			name:  "from entries",
			extra: []ir.TopLevelEntry{{Kind: ir.TopMetadata, Raw: "!42 = !{}"}},
			want:  42,
		},
		{
			name: "empty",
			want: -1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{MetadataNodes: tt.nodes, Entries: tt.extra}
			if got := findMaxMetaIDFromModule(m); got != tt.want {
				t.Errorf("findMaxMetaIDFromModule() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestAppendMetaEntryToModule(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantLen int
		wantRaw string
	}{
		{
			name:    "appends single metadata entry",
			raw:     "!0 = !{}",
			wantLen: 1,
			wantRaw: "!0 = !{}",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{}
			appendMetaEntryToModule(m, tt.raw)
			if len(m.Entries) != tt.wantLen || m.Entries[0].Raw != tt.wantRaw {
				t.Errorf("unexpected entries: %v", m.Entries)
			}
		})
	}
}

func TestIsMapType(t *testing.T) {
	tests := []struct {
		t    string
		want bool
	}{
		{`%main.bpfMapDef`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapDef"`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]"`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.ProgArray"`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, github.com/kyleseneker/tinybpf/bpf.MapDef]"`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.PtRegs"`, false},
		{`%main.Map`, false},
		{`%main.bpfMapDefaults`, false},
		{`[2 x %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]"]`, false},
		{`{ %"github.com/kyleseneker/tinybpf/bpf.MapDef", i32 }`, false},
	}
	for _, tt := range tests {
		t.Run(tt.t, func(t *testing.T) {
			if got := isMapType(tt.t); got != tt.want {
				t.Errorf("isMapType(%q) = %v, want %v", tt.t, got, tt.want)
			}
		})
	}
}

func TestIsMapDefType(t *testing.T) {
	tests := []struct {
		t    string
		want bool
	}{
		{`%main.bpfMapDef`, true},
		{`%bpfMapDef`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapDef"`, true},
		{`%main.bpfMapDefaults`, false},
		{`%main.notbpfMapDef`, false},
		{`%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]"`, false},
		{`%"github.com/kyleseneker/tinybpf/bpf.ProgArray"`, false},
	}
	for _, tt := range tests {
		t.Run(tt.t, func(t *testing.T) {
			if got := isMapDefType(tt.t); got != tt.want {
				t.Errorf("isMapDefType(%q) = %v, want %v", tt.t, got, tt.want)
			}
		})
	}
}

func TestIsGenericInstance(t *testing.T) {
	tests := []struct {
		t      string
		prefix string
		want   bool
	}{
		{`%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]"`, bpfPackageMapPrefix, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, main.bpfMapDef]"`, bpfPackageMapOfMapsPrefix, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, main.bpfMapDef]"`, bpfPackageMapPrefix, false},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapDef"`, bpfPackageMapPrefix, false},
		{`[2 x %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]"]`, bpfPackageMapPrefix, false},
	}
	for _, tt := range tests {
		t.Run(tt.t, func(t *testing.T) {
			if got := isGenericInstance(tt.t, tt.prefix); got != tt.want {
				t.Errorf("isGenericInstance(%q, %q) = %v, want %v", tt.t, tt.prefix, got, tt.want)
			}
		})
	}
}

func TestSymbolName(t *testing.T) {
	tests := []struct {
		ref, want string
	}{
		{"@main.parse", "main.parse"},
		{`@"main$alloc.1"`, "main$alloc.1"},
		{" @counts ", "counts"},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			if got := symbolName(tt.ref); got != tt.want {
				t.Errorf("symbolName(%q) = %q, want %q", tt.ref, got, tt.want)
			}
		})
	}
}

func TestSliceBacking(t *testing.T) {
	backing := &ir.Global{Name: "main$alloc", Type: "[2 x ptr]", Initializer: "[ptr null, ptr @main.in1]"}
	globals := map[string]*ir.Global{"main$alloc": backing}
	tests := []struct {
		name    string
		init    string
		field   int
		want    *ir.Global
		wantN   int
		wantErr string
	}{
		{"slice", `{ i32 1, { ptr, i64, i64 } { ptr @"main$alloc", i64 2, i64 2 } }`, 1, backing, 2, ""},
		{"nil slice", `{ i32 1, { ptr, i64, i64 } zeroinitializer }`, 1, nil, 0, ""},
		{"struct of zeros", "zeroinitializer", 1, nil, 0, ""},
		{"empty slice", `{ i32 1, { ptr, i64, i64 } { ptr @"main$alloc", i64 0, i64 0 } }`, 1, nil, 0, ""},
		{"not a struct", "42", 1, nil, 0, "is not a struct"},
		{"field past the struct", `{ i32 1 }`, 1, nil, 0, "has 1 fields"},
		{"field that is not a slice", `{ i32 1, i32 2 }`, 1, nil, 0, "is not a slice"},
		{"length that is not a constant", `{ i32 1, { ptr, i64, i64 } { ptr @"main$alloc", i64 %n, i64 2 } }`, 1, nil, 0,
			"no constant length"},
		{"elements that are not a global", `{ i32 1, { ptr, i64, i64 } { ptr @missing, i64 1, i64 1 } }`, 1, nil, 0,
			"are not a global"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, n, err := sliceBacking(&ir.Global{Initializer: tt.init}, tt.field, globals)
			if (err != nil) != (tt.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("sliceBacking() error = %v, want one containing %q", err, tt.wantErr)
			}
			if got != tt.want || n != tt.wantN {
				t.Errorf("sliceBacking() = %v, %d, want %v, %d", got, n, tt.want, tt.wantN)
			}
		})
	}
}

func TestPointerWords(t *testing.T) {
	tests := []struct {
		name, typ, val string
		want           []string
		wantErr        string
	}{
		{"pointer", "ptr", "@f", []string{"@f"}, ""},
		{"null pointer", "ptr", "null", []string{"null"}, ""},
		{"array of pointers", "[2 x ptr]", "[ptr null, ptr @main.in1]", []string{"null", "@main.in1"}, ""},
		{"array of TinyGo's function values, each a context and a function", "[2 x { ptr, ptr }]",
			"[{ ptr, ptr } zeroinitializer, { ptr, ptr } { ptr null, ptr @main.parse }]",
			[]string{"null", "null", "null", "@main.parse"}, ""},
		{"zero array", "[2 x { ptr, ptr }]", "zeroinitializer", []string{"null", "null", "null", "null"}, ""},
		{"zero struct", "{ ptr, [2 x ptr] }", "zeroinitializer", []string{"null", "null", "null"}, ""},
		{"quoted symbol", "[1 x ptr]", `[ptr @"main$string"]`, []string{`@"main$string"`}, ""},
		{"integer", "[1 x i64]", "[i64 7]", nil, "is not a pointer"},
		{"pointer that is not to a symbol", "ptr", "inttoptr (i64 2 to ptr)", nil, "not a pointer to a symbol"},
		{"array type without a count", "[ptr]", "[ptr null]", nil, "not an array type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pointerWords(tt.typ, tt.val)
			if (err != nil) != (tt.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("pointerWords() error = %v, want one containing %q", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("pointerWords() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRepeatPointerWords(t *testing.T) {
	tests := []struct {
		name, typ string
		n         int
		want      []string
		wantErr   bool
	}{
		{"pointers", "ptr", 2, []string{"null", "null"}, false},
		{"function values", "{ ptr, ptr }", 2, []string{"null", "null", "null", "null"}, false},
		{"none", "ptr", 0, []string{}, false},
		{"integers", "i64", 2, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := repeatPointerWords(tt.typ, tt.n)
			if (err != nil) != tt.wantErr || !slices.Equal(got, tt.want) {
				t.Errorf("repeatPointerWords() = %q, %v, want %q, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestAggregatePointerWords(t *testing.T) {
	tests := []struct {
		name, val, open, closing string
		want                     []string
		wantErr                  bool
	}{
		{"array", "[ptr @a, ptr null]", "[", "]", []string{"@a", "null"}, false},
		{"struct", "{ ptr null, ptr @f }", "{", "}", []string{"null", "@f"}, false},
		{"nested", "[{ ptr, ptr } { ptr null, ptr @f }]", "[", "]", []string{"null", "@f"}, false},
		{"not between the delimiters", "{ ptr @a }", "[", "]", nil, true},
		{"element that is not a pointer", "[i32 1]", "[", "]", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := aggregatePointerWords(tt.val, tt.open, tt.closing)
			if (err != nil) != tt.wantErr || !slices.Equal(got, tt.want) {
				t.Errorf("aggregatePointerWords() = %q, %v, want %q, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// goNames returns the Go field names of fields, as the transform reads them at their indexes in a struct.
func goNames(fields []mapFieldInfo) map[int]string {
	names := make(map[int]string, len(fields))
	for i, f := range fields {
		names[i] = f.goName
	}
	return names
}

// TestBPFPackageLayout checks the bpf package's types against the names and field indexes the transform reads them
// by, so that a change to one of the types fails here, not in a build that reads the wrong field.
func TestBPFPackageLayout(t *testing.T) {
	withInner := goNames(typedMapFields)
	withInner[mapOfMapsInnerField] = "Inner"
	withInner[mapOfMapsValuesField] = "Values"
	tests := []struct {
		name   string
		typ    reflect.Type
		irName string         // the transform's IR name for the type, or the prefix of its instances'
		fields map[int]string // the field at each index the transform reads
		ints   int            // the leading uint32 fields, which the transform reads as i32
		count  int            // the fields the transform requires
	}{
		{
			name:   "MapDef",
			typ:    reflect.TypeFor[bpf.MapDef](),
			irName: bpfPackageMapDef,
			fields: goNames(mapFields[:len(mapFields)-1]),
			ints:   len(mapFields) - 1,
			count:  len(mapFields) - 1,
		},
		{
			name:   "Map",
			typ:    reflect.TypeFor[bpf.Map[uint32, uint64]](),
			irName: bpfPackageMapPrefix,
			fields: goNames(typedMapFields),
			ints:   len(typedMapFields),
			count:  len(typedMapFields) + 2,
		},
		{
			name:   "ProgArray",
			typ:    reflect.TypeFor[bpf.ProgArray](),
			irName: bpfPackageProgArray,
			fields: map[int]string{0: "MaxEntries", 1: "Pinning", progArraysField: "Programs"},
			ints:   2,
			count:  progArraysField + 1,
		},
		{
			name:   "MapOfMaps",
			typ:    reflect.TypeFor[bpf.MapOfMaps[uint32, bpf.Map[uint32, uint64]]](),
			irName: bpfPackageMapOfMapsPrefix,
			fields: withInner,
			ints:   len(typedMapFields),
			count:  mapOfMapsFields,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if name := `%"` + tt.typ.PkgPath() + "." + tt.typ.Name() + `"`; !strings.HasPrefix(name, tt.irName) {
				t.Errorf("IR name %s, want one starting %s", name, tt.irName)
			}
			if n := tt.typ.NumField(); n != tt.count {
				t.Errorf("%d fields, want %d", n, tt.count)
			}
			for i, want := range tt.fields {
				if i >= tt.typ.NumField() || tt.typ.Field(i).Name != want {
					t.Errorf("field %d isn't %s", i, want)
				}
			}
			for i := range tt.ints {
				if f := tt.typ.Field(i); f.Type.Kind() != reflect.Uint32 {
					t.Errorf("field %d, %s, is %s, want uint32", i, f.Name, f.Type)
				}
			}
		})
	}
}
