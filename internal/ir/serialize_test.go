package ir

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func makeInstModule(inst *Instruction) *Module {
	return &Module{
		Entries: []TopLevelEntry{{
			Kind: TopFunction,
			Function: &Function{
				Name: "wrapper", RetType: "void",
				Blocks: []*BasicBlock{{
					Label:        "entry",
					Instructions: []*Instruction{inst},
				}},
			},
		}},
	}
}

func wantInstFunc(instLine string) string {
	return "define void @wrapper() {\nentry:\n" + instLine + "\n}"
}

func TestSerialize(t *testing.T) {
	tests := []struct {
		name string
		mod  *Module
		want string
	}{
		{
			name: "empty module",
			mod:  &Module{},
			want: "",
		},
		{
			name: "single raw comment",
			mod: &Module{
				Entries: []TopLevelEntry{
					{Kind: TopComment, Raw: "; hello"},
				},
			},
			want: "; hello",
		},
		{
			name: "newline separators between entries",
			mod: &Module{
				Entries: []TopLevelEntry{
					{Kind: TopComment, Raw: "; a"},
					{Kind: TopComment, Raw: "; b"},
					{Kind: TopComment, Raw: "; c"},
				},
			},
			want: "; a\n; b\n; c",
		},
		{
			name: "data layout",
			mod: &Module{
				DataLayout: "e-m:e-p:32:32",
				Entries: []TopLevelEntry{
					{Kind: TopDataLayout},
				},
			},
			want: `target datalayout = "e-m:e-p:32:32"`,
		},
		{
			name: "triple",
			mod: &Module{
				Triple: "bpfel-unknown-none",
				Entries: []TopLevelEntry{
					{Kind: TopTriple},
				},
			},
			want: `target triple = "bpfel-unknown-none"`,
		},
		{
			name: "source file name",
			mod: &Module{
				Entries: []TopLevelEntry{
					{Kind: TopSourceFilename, Raw: `source_filename = "test.c"`},
				},
			},
			want: `source_filename = "test.c"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Serialize(tt.mod)
			if got != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestEstimateSize(t *testing.T) {
	tests := []struct {
		name string
		mod  *Module
		want int
	}{
		{
			name: "empty module",
			mod:  &Module{},
			want: 0,
		},
		{
			name: "two entries",
			mod: &Module{
				Entries: []TopLevelEntry{
					{Raw: "hello"},
					{Raw: "world"},
				},
			},
			want: 170,
		},
		{
			name: "entry with function body",
			mod: &Module{
				Entries: []TopLevelEntry{
					{
						Kind: TopFunction,
						Function: &Function{
							Blocks: []*BasicBlock{{Label: "entry", Instructions: []*Instruction{{Op: "ret"}}}},
						},
					},
				},
			},
			want: 151,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := estimateSize(tt.mod)
			if got != tt.want {
				t.Errorf("estimateSize() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestSerializeTypeDef(t *testing.T) {
	tests := []struct {
		name string
		td   *TypeDef
		want string
	}{
		{"struct", &TypeDef{Name: "%main.event", Type: &Type{Kind: StructType, Fields: []*Type{{Kind: IntType, Bits: 32}, {Kind: PointerType}}}},
			"%main.event = type { i32, ptr }"},
		{"opaque", &TypeDef{Name: "%t"}, "%t = type opaque"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b strings.Builder
			serializeTypeDef(&b, tt.td)
			if got := b.String(); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSerializeNamedMetadata(t *testing.T) {
	tests := []struct {
		name string
		nm   *NamedMetadata
		want string
	}{
		{"refs", &NamedMetadata{Name: "llvm.module.flags", Refs: []string{"!0", "!1"}}, "!llvm.module.flags = !{!0, !1}"},
		{"no refs", &NamedMetadata{Name: "llvm.ident"}, "!llvm.ident = !{}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b strings.Builder
			serializeNamedMetadata(&b, tt.nm)
			if got := b.String(); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSerializeGlobal(t *testing.T) {
	tests := []struct {
		name  string
		entry TopLevelEntry
		want  string
	}{
		{
			name: "name and linkage only",
			entry: TopLevelEntry{
				Kind: TopGlobal,
				Global: &Global{
					Name:    "foo",
					Linkage: "global",
				},
			},
			want: "@foo = global",
		},
		{
			name: "with type and initializer",
			entry: TopLevelEntry{
				Kind: TopGlobal,
				Global: &Global{
					Name:        "bar",
					Linkage:     "global",
					Type:        "i32",
					Initializer: "42",
				},
			},
			want: "@bar = global i32 42",
		},
		{
			name: "name that needs quotes",
			entry: TopLevelEntry{
				Kind: TopGlobal,
				Global: &Global{
					Name:        "main$alloc.1",
					Linkage:     "internal global",
					Type:        "[1 x ptr]",
					Initializer: "[ptr @parse]",
				},
			},
			want: `@"main$alloc.1" = internal global [1 x ptr] [ptr @parse]`,
		},
		{
			name: "with section",
			entry: TopLevelEntry{
				Kind: TopGlobal,
				Global: &Global{
					Name:        "sec",
					Linkage:     "global",
					Type:        "i32",
					Initializer: "0",
					Section:     ".maps",
				},
			},
			want: `@sec = global i32 0, section ".maps"`,
		},
		{
			name: "with align",
			entry: TopLevelEntry{
				Kind: TopGlobal,
				Global: &Global{
					Name:        "aligned",
					Linkage:     "global",
					Type:        "i64",
					Initializer: "0",
					Align:       8,
				},
			},
			want: "@aligned = global i64 0, align 8",
		},
		{
			name: "with metadata",
			entry: TopLevelEntry{
				Kind: TopGlobal,
				Global: &Global{
					Name:        "meta",
					Linkage:     "global",
					Type:        "i32",
					Initializer: "0",
					Metadata:    []MetaAttach{{Key: "dbg", Value: "!5"}},
				},
			},
			want: "@meta = global i32 0, !dbg !5",
		},
		{
			name: "all fields",
			entry: TopLevelEntry{
				Kind: TopGlobal,
				Global: &Global{
					Name:        "all",
					Linkage:     "internal global",
					Type:        "i64",
					Initializer: "42",
					Section:     ".data",
					Align:       8,
					Metadata: []MetaAttach{
						{Key: "dbg", Value: "!0"},
						{Key: "type", Value: "!1"},
					},
				},
			},
			want: `@all = internal global i64 42, section ".data", align 8, !dbg !0, !type !1`,
		},
		{
			name: "with an attribute group",
			entry: TopLevelEntry{
				Kind: TopGlobal,
				Global: &Global{
					Name:     "llvm.task_struct:0:0$0:0",
					Linkage:  "external global",
					Type:     "i64",
					Metadata: []MetaAttach{{Key: "llvm.preserve.access.index", Value: "!140"}},
					Attrs:    "#0",
				},
			},
			want: `@"llvm.task_struct:0:0$0:0" = external global i64, !llvm.preserve.access.index !140 #0`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mod := &Module{Entries: []TopLevelEntry{tt.entry}}
			got := Serialize(mod)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSerializeDeclare(t *testing.T) {
	tests := []struct {
		name  string
		entry TopLevelEntry
		want  string
	}{
		{
			name: "with params",
			entry: TopLevelEntry{
				Kind: TopDeclare,
				Declare: &Declare{
					Name:    "my_func",
					RetType: "i32",
					Params:  "ptr, i64",
				},
			},
			want: "declare i32 @my_func(ptr, i64)",
		},
		{
			name: "with return attributes and attributes",
			entry: TopLevelEntry{
				Kind: TopDeclare,
				Declare: &Declare{
					Name:     "runtime.alloc",
					RetAttrs: "noalias nonnull",
					RetType:  "ptr",
					Params:   "i64, ptr, ptr",
					Attrs:    "#0",
				},
			},
			want: "declare noalias nonnull ptr @runtime.alloc(i64, ptr, ptr) #0",
		},
		{
			name: "a kfunc's prototype, with debug info and a section",
			entry: TopLevelEntry{
				Kind: TopDeclare,
				Declare: &Declare{
					Name:     "bpf_task_from_pid",
					Metadata: Attachments{{Key: "dbg", Value: "!80"}},
					RetAttrs: "extern_weak",
					RetType:  "ptr",
					Params:   "i32",
					Attrs:    "#2",
					Section:  ".ksyms",
				},
			},
			want: `declare !dbg !80 extern_weak ptr @bpf_task_from_pid(i32) #2 section ".ksyms"`,
		},
		{
			name: "void no params",
			entry: TopLevelEntry{
				Kind: TopDeclare,
				Declare: &Declare{
					Name:    "nop",
					RetType: "void",
					Params:  "",
				},
			},
			want: "declare void @nop()",
		},
		{
			name: "with a name that must be quoted",
			entry: TopLevelEntry{
				Kind: TopDeclare,
				Declare: &Declare{
					Name:    "github.com/kyleseneker/tinybpf/bpf.GetCurrentPidTgid",
					RetType: "i64",
					Params:  "ptr",
				},
			},
			want: `declare i64 @"github.com/kyleseneker/tinybpf/bpf.GetCurrentPidTgid"(ptr)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mod := &Module{Entries: []TopLevelEntry{tt.entry}}
			got := Serialize(mod)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSerializeFunction(t *testing.T) {
	tests := []struct {
		name string
		fn   *Function
		want string
	}{
		{
			name: "single block with label",
			fn: &Function{
				Name: "f", RetType: "void",
				Blocks: []*BasicBlock{{
					Label: "entry",
					Instructions: []*Instruction{
						{Op: "ret"},
					},
				}},
			},
			want: "define void @f() {\nentry:\n  ret void\n}",
		},
		{
			name: "block without label",
			fn: &Function{
				Name: "f", RetType: "void",
				Blocks: []*BasicBlock{{
					Label: "",
					Instructions: []*Instruction{
						{Op: "ret"},
					},
				}},
			},
			want: "define void @f() {\n  ret void\n}",
		},
		{
			name: "multiple blocks",
			fn: &Function{
				Name: "f", RetType: "i32", Params: "i1 %cond",
				Blocks: []*BasicBlock{
					{
						Label: "entry",
						Instructions: []*Instruction{
							{Op: "br", Operands: []Operand{{Type: "i1", Value: "%cond"}}, Blocks: []string{"%then", "%else"}},
						},
					},
					{
						Label: "then",
						Instructions: []*Instruction{
							{Op: "ret", Operands: []Operand{{Type: "i32", Value: "1"}}},
						},
					},
					{
						Label: "else",
						Instructions: []*Instruction{
							{Op: "ret", Operands: []Operand{{Type: "i32", Value: "0"}}},
						},
					},
				},
			},
			want: "define i32 @f(i1 %cond) {\n" +
				"entry:\n  br i1 %cond, label %then, label %else\n" +
				"\nthen:\n  ret i32 1\n" +
				"\nelse:\n  ret i32 0\n}",
		},
		{
			name: "instructions with and without parts",
			fn: &Function{
				Name: "f", RetType: "void",
				Blocks: []*BasicBlock{{
					Label: "entry",
					Instructions: []*Instruction{
						{
							Call: &CallInst{RetType: "void", Callee: "foo"},
						},
						{Op: "ret"},
					},
				}},
			},
			want: "define void @f() {\nentry:\n  call void @foo()\n  ret void\n}",
		},
		{
			name: "no blocks",
			fn:   &Function{Name: "empty", RetType: "void"},
			want: "define void @empty() {\n}",
		},
		{
			name: "every part of the define line",
			fn: &Function{Name: "main.f", Linkage: "internal", RetAttrs: "noundef", RetType: "i32", Params: "ptr %ctx",
				Attrs: "unnamed_addr #0 alwaysinline", Section: "kprobe/x", Metadata: Attachments{{Key: "dbg", Value: "!5"}}},
			want: `define internal noundef i32 @main.f(ptr %ctx) unnamed_addr #0 alwaysinline section "kprobe/x" !dbg !5 {` + "\n}",
		},
		{
			name: "a linkage and a quoted name",
			fn:   &Function{Name: "main.(*T).m", Linkage: "available_externally", RetType: "void", Attrs: "unnamed_addr"},
			want: `define available_externally void @"main.(*T).m"() unnamed_addr {` + "\n}",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mod := &Module{
				Entries: []TopLevelEntry{{
					Kind:     TopFunction,
					Function: tt.fn,
				}},
			}
			got := Serialize(mod)
			if got != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestWriteInstruction(t *testing.T) {
	tests := []struct {
		name     string
		inst     *Instruction
		wantLine string
	}{
		{
			name: "an opcode and operands",
			inst: &Instruction{SSAName: "%v", Op: "load", Type: "i32", Operands: []Operand{{Type: "ptr", Value: "%p"}},
				Align: 4, Metadata: Attachments{{Key: "dbg", Value: "!5"}}},
			wantLine: "  %v = load i32, ptr %p, align 4, !dbg !5",
		},
		{
			name:     "an opcode alone",
			inst:     &Instruction{Op: "unreachable"},
			wantLine: "  unreachable",
		},
		{
			name: "a debug record, indented as LLVM indents it",
			inst: &Instruction{Op: "#dbg_value", Operands: []Operand{{Type: "ptr", Value: "%x"}, {Value: "!12"},
				{Value: "!DIExpression()"}, {Value: "!15"}}},
			wantLine: "    #dbg_value(ptr %x, !12, !DIExpression(), !15)",
		},
		{
			name:     "a call",
			inst:     &Instruction{SSAName: "%r", Call: &CallInst{RetType: "i64", Callee: "f"}},
			wantLine: "  %r = call i64 @f()",
		},
		{
			name: "flags",
			inst: &Instruction{SSAName: "%p", Op: "getelementptr", Flags: []string{"inbounds"}, Type: "i8",
				Operands: []Operand{{Type: "ptr", Value: "%x"}, {Type: "i64", Value: "8"}}},
			wantLine: "  %p = getelementptr inbounds i8, ptr %x, i64 8",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Serialize(makeInstModule(tt.inst))
			want := wantInstFunc(tt.wantLine)
			if got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestFormText(t *testing.T) {
	i32 := func(v string) Operand { return Operand{Type: "i32", Value: v} }
	i64 := func(v string) Operand { return Operand{Type: "i64", Value: v} }
	ptr := func(v string) Operand { return Operand{Type: "ptr", Value: v} }
	tests := []struct {
		name string
		f    form
		inst Instruction
		want string
	}{
		{"arithmetic", formBinary, Instruction{Operands: []Operand{i64("%a"), i64("8")}}, "i64 %a, 8"},
		{"a comparison", formCompare, Instruction{Pred: "ult", Operands: []Operand{i64("%a"), i64("%b")}},
			"ult i64 %a, %b"},
		{"a negation", formUnary, Instruction{Operands: []Operand{{Type: "double", Value: "%x"}}}, "double %x"},
		{"a cast", formCast, Instruction{Type: "i64", Operands: []Operand{i32("%a")}}, "i32 %a to i64"},
		{"a select", formList, Instruction{Operands: []Operand{{Type: "i1", Value: "%c"}, ptr("@a"), ptr("null")}},
			"i1 %c, ptr @a, ptr null"},
		{"a load", formLoad, Instruction{Type: "i32", Operands: []Operand{ptr("%p")}, Align: 4}, "i32, ptr %p, align 4"},
		{"a phi", formPhi, Instruction{Operands: []Operand{i64("%a")}, Blocks: []string{"%entry"}}, "i64 [ %a, %entry ]"},
		{"a getelementptr", formGEP, Instruction{Type: "i8", Operands: []Operand{ptr("%p"), i64("4")}},
			"i8, ptr %p, i64 4"},
		{"an alloca", formAlloca, Instruction{Type: "i32"}, "i32"},
		{"an alloca of several", formAlloca, Instruction{Type: "i8", Operands: []Operand{i64("%n")}, Align: 1},
			"i8, i64 %n, align 1"},
		{"a return", formRet, Instruction{Operands: []Operand{i32("0")}}, "i32 0"},
		{"a return of void", formRet, Instruction{}, "void"},
		{"unreachable", formUnreachable, Instruction{}, ""},
		{"an extractvalue", formExtractValue, Instruction{Operands: []Operand{{Type: "{ ptr, i64 }", Value: "%s"}},
			Indices: []string{"1"}}, "{ ptr, i64 } %s, 1"},
		{"an insertvalue", formInsertValue, Instruction{Operands: []Operand{{Type: "%T", Value: "undef"}, ptr("%p")},
			Indices: []string{"0", "1"}}, "%T undef, ptr %p, 0, 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.f.text(&tt.inst); got != tt.want {
				t.Errorf("text() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMemoryText(t *testing.T) {
	ptr := Operand{Type: "ptr", Value: "%p"}
	tests := []struct {
		name string
		f    form
		inst Instruction
		want string
	}{
		{"a load", formLoad, Instruction{Type: "i32", Operands: []Operand{ptr}, Align: 4}, "i32, ptr %p, align 4"},
		{"an atomic load", formLoad, Instruction{Type: "i32", Operands: []Operand{ptr}, SyncScope: "singlethread",
			Ordering: "seq_cst", Align: 4}, `i32, ptr %p syncscope("singlethread") seq_cst, align 4`},
		{"a store", formStore, Instruction{Operands: []Operand{{Type: "i32", Value: "0"}, ptr}, Align: 4},
			"i32 0, ptr %p, align 4"},
		{"an atomicrmw", formAtomicRMW, Instruction{Pred: "add", Operands: []Operand{ptr, {Type: "i32", Value: "1"}},
			Ordering: "seq_cst", Align: 4}, "add ptr %p, i32 1 seq_cst, align 4"},
		{"a cmpxchg", formCmpXchg, Instruction{Operands: []Operand{ptr, {Type: "i32", Value: "0"}, {Type: "i32",
			Value: "1"}}, Ordering: "acq_rel monotonic"}, "ptr %p, i32 0, i32 1 acq_rel monotonic"},
		{"a fence", formFence, Instruction{SyncScope: "singlethread", Ordering: "seq_cst"},
			`syncscope("singlethread") seq_cst`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := memoryText(tt.f, &tt.inst); got != tt.want {
				t.Errorf("memoryText() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBranchText(t *testing.T) {
	i32 := func(v string) Operand { return Operand{Type: "i32", Value: v} }
	tests := []struct {
		name string
		f    form
		inst Instruction
		want string
	}{
		{"a phi", formPhi, Instruction{Operands: []Operand{{Type: "i64", Value: "%a"}, {Type: "i64", Value: "0"}},
			Blocks: []string{"%entry", "%loop"}}, "i64 [ %a, %entry ], [ 0, %loop ]"},
		{"a branch", formBr, Instruction{Blocks: []string{"%next"}}, "label %next"},
		{"a conditional branch", formBr, Instruction{Operands: []Operand{{Type: "i1", Value: "%c"}},
			Blocks: []string{"%then", "%else"}}, "i1 %c, label %then, label %else"},
		{"a switch, its cases a line each", formSwitch, Instruction{Operands: []Operand{i32("%v"), i32("1"), i32("2")},
			Blocks: []string{"%d", "%one", "%two"}}, "i32 %v, label %d [\n    i32 1, label %one\n    i32 2, label %two\n  ]"},
		{"a switch without cases", formSwitch, Instruction{Operands: []Operand{i32("%v")}, Blocks: []string{"%d"}},
			"i32 %v, label %d [\n  ]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := branchText(tt.f, &tt.inst); got != tt.want {
				t.Errorf("branchText() = %q, want %q", got, tt.want)
			}
		})
	}
}
func TestAtomicTail(t *testing.T) {
	tests := []struct {
		name string
		inst *Instruction
		want string
	}{
		{"not atomic", &Instruction{}, ""},
		{"an ordering", &Instruction{Ordering: "seq_cst"}, " seq_cst"},
		{"a sync scope and orderings", &Instruction{SyncScope: "singlethread", Ordering: "acq_rel monotonic"},
			` syncscope("singlethread") acq_rel monotonic`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := atomicTail(tt.inst); got != tt.want {
				t.Errorf("atomicTail() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAlignClause(t *testing.T) {
	tests := []struct {
		align int
		want  string
	}{
		{0, ""},
		{8, ", align 8"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := alignClause(&Instruction{Align: tt.align}); got != tt.want {
				t.Errorf("alignClause() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSerializeCallInst(t *testing.T) {
	tests := []struct {
		name     string
		inst     *Instruction
		wantLine string
	}{
		{
			name: "no SSAName no Tail",
			inst: &Instruction{
				Call: &CallInst{RetType: "void", Callee: "foo"},
			},
			wantLine: "  call void @foo()",
		},
		{
			name: "with SSAName",
			inst: &Instruction{
				SSAName: "%0",
				Call:    &CallInst{RetType: "i32", Callee: "bar", Args: []Operand{{Type: "i32", Value: "1"}}},
			},
			wantLine: "  %0 = call i32 @bar(i32 1)",
		},
		{
			name: "with attributes after the arguments",
			inst: &Instruction{
				Call:     &CallInst{RetType: "void", Callee: "foo", Args: []Operand{{Type: "i32", Value: "1"}}, Attrs: "#6"},
				Metadata: Attachments{{Key: "dbg", Value: "!5"}},
			},
			wantLine: "  call void @foo(i32 1) #6, !dbg !5",
		},
		{
			name: "with Tail",
			inst: &Instruction{
				Call: &CallInst{RetType: "void", Callee: "baz", Tail: "tail"},
			},
			wantLine: "  tail call void @baz()",
		},
		{
			name: "with SSAName and Tail",
			inst: &Instruction{
				SSAName: "%1",
				Call:    &CallInst{RetType: "i64", Callee: "qux", Args: []Operand{{Type: "ptr", Value: "%p"}}, Tail: "musttail"},
			},
			wantLine: "  %1 = musttail call i64 @qux(ptr %p)",
		},
		{
			name: "with metadata",
			inst: &Instruction{
				Call:     &CallInst{RetType: "void", Callee: "foo"},
				Metadata: []MetaAttach{{Key: "dbg", Value: "!3"}},
			},
			wantLine: "  call void @foo(), !dbg !3",
		},
		{
			name: "quoted name",
			inst: &Instruction{
				Call: &CallInst{RetType: "void", Callee: "main$1"},
			},
			wantLine: `  call void @"main$1"()`,
		},
		{
			name: "indirect",
			inst: &Instruction{
				Call: &CallInst{RetType: "i64", Callee: "inttoptr (i64 1 to ptr)", Indirect: true, Args: []Operand{{Type: "ptr", Value: "%p"}}},
			},
			wantLine: "  call i64 inttoptr (i64 1 to ptr)(ptr %p)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Serialize(makeInstModule(tt.inst))
			want := wantInstFunc(tt.wantLine)
			if got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestSerializeAttrGroup(t *testing.T) {
	tests := []struct {
		name  string
		entry TopLevelEntry
		want  string
	}{
		{
			name: "attr group",
			entry: TopLevelEntry{
				Kind: TopAttrGroup,
				AttrGroup: &AttrGroup{
					ID:   "0",
					Body: "nounwind",
				},
			},
			want: "attributes #0 = { nounwind }",
		},
		{
			name: "body with extra whitespace trimmed",
			entry: TopLevelEntry{
				Kind: TopAttrGroup,
				AttrGroup: &AttrGroup{
					ID:   "4",
					Body: `  "target-cpu"="generic"  `,
				},
			},
			want: `attributes #4 = { "target-cpu"="generic" }`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mod := &Module{Entries: []TopLevelEntry{tt.entry}}
			got := Serialize(mod)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSerializeMetadata(t *testing.T) {
	tests := []struct {
		name         string
		entry        TopLevelEntry
		want         string
		wantContains []string
	}{
		{
			name: "tuple",
			entry: TopLevelEntry{
				Kind: TopMetadata,
				Metadata: &MetadataNode{
					ID:    0,
					Tuple: []string{"!1", "!2", "!3"},
				},
			},
			want: "!0 = !{!1, !2, !3}",
		},
		{
			name: "DI single field unquoted DW_ prefix",
			entry: TopLevelEntry{
				Kind: TopMetadata,
				Metadata: &MetadataNode{
					ID:     1,
					Kind:   "DICompositeType",
					Fields: map[string]string{"tag": "DW_TAG_structure_type"},
				},
			},
			want: "!1 = !DICompositeType(tag: DW_TAG_structure_type)",
		},
		{
			name: "DI single field unquoted metadata ref",
			entry: TopLevelEntry{
				Kind: TopMetadata,
				Metadata: &MetadataNode{
					ID:     2,
					Kind:   "DIDerivedType",
					Fields: map[string]string{"baseType": "!4"},
				},
			},
			want: "!2 = !DIDerivedType(baseType: !4)",
		},
		{
			name: "DI single field unquoted numeric",
			entry: TopLevelEntry{
				Kind: TopMetadata,
				Metadata: &MetadataNode{
					ID:     3,
					Kind:   "DIBasicType",
					Fields: map[string]string{"size": "32"},
				},
			},
			want: "!3 = !DIBasicType(size: 32)",
		},
		{
			name: "DI single field quoted value with dot",
			entry: TopLevelEntry{
				Kind: TopMetadata,
				Metadata: &MetadataNode{
					ID:     4,
					Kind:   "DICompositeType",
					Fields: map[string]string{"name": "main.bpfCoreTaskStruct"},
				},
			},
			want: `!4 = !DICompositeType(name: "main.bpfCoreTaskStruct")`,
		},
		{
			name: "DI multiple fields check containment",
			entry: TopLevelEntry{
				Kind: TopMetadata,
				Metadata: &MetadataNode{
					ID:     5,
					Kind:   "DIDerivedType",
					Fields: map[string]string{"tag": "DW_TAG_member", "size": "32"},
				},
			},
			wantContains: []string{"!5 = !DIDerivedType(", "tag: DW_TAG_member", "size: 32", ")"},
		},
		{
			name: "distinct",
			entry: TopLevelEntry{
				Kind:     TopMetadata,
				Metadata: &MetadataNode{ID: 6, Distinct: true, Kind: "DICompileUnit", Fields: map[string]string{"language": "DW_LANG_Go"}},
			},
			want: "!6 = distinct !DICompileUnit(language: DW_LANG_Go)",
		},
		{
			name: "positional operands",
			entry: TopLevelEntry{
				Kind:     TopMetadata,
				Metadata: &MetadataNode{ID: 7, Kind: "DIExpression", Args: "DW_OP_deref"},
			},
			want: "!7 = !DIExpression(DW_OP_deref)",
		},
		{
			name: "no operands",
			entry: TopLevelEntry{
				Kind:     TopMetadata,
				Metadata: &MetadataNode{ID: 8, Kind: "DIExpression"},
			},
			want: "!8 = !DIExpression()",
		},
		{
			name: "empty tuple",
			entry: TopLevelEntry{
				Kind:     TopMetadata,
				Metadata: &MetadataNode{ID: 9, Tuple: []string{}},
			},
			want: "!9 = !{}",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mod := &Module{Entries: []TopLevelEntry{tt.entry}}
			got := Serialize(mod)
			if tt.want != "" {
				if got != tt.want {
					t.Errorf("got %q, want %q", got, tt.want)
				}
			}
			for _, s := range tt.wantContains {
				if !strings.Contains(got, s) {
					t.Errorf("output %q missing %q", got, s)
				}
			}
		})
	}
}

func TestSerializeMetaAttachments(t *testing.T) {
	tests := []struct {
		name       string
		meta       []MetaAttach
		wantSuffix string
	}{
		{
			name:       "no attachments",
			meta:       nil,
			wantSuffix: "",
		},
		{
			name:       "single attachment",
			meta:       []MetaAttach{{Key: "dbg", Value: "!5"}},
			wantSuffix: ", !dbg !5",
		},
		{
			name: "multiple attachments",
			meta: []MetaAttach{
				{Key: "dbg", Value: "!5"},
				{Key: "llvm.preserve.access.index", Value: "!7"},
			},
			wantSuffix: ", !dbg !5, !llvm.preserve.access.index !7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := &Instruction{
				Call:     &CallInst{RetType: "void", Callee: "target"},
				Metadata: tt.meta,
			}
			got := Serialize(makeInstModule(inst))
			want := wantInstFunc("  call void @target()" + tt.wantSuffix)
			if got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestNeedsQuoting(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"metadata ref", "!42", false},
		{"DW_TAG prefix", "DW_TAG_member", false},
		{"DW_ATE prefix", "DW_ATE_signed", false},
		{"plain alpha", "abc", false},
		{"alphanumeric", "abc123", false},
		{"underscore", "foo_bar", false},
		{"empty string", "", false},
		{"dot in name", "main.Struct", true},
		{"space", "hello world", true},
		{"slash", "a/b", true},
		{"colon", "a:b", true},
		{"dash", "a-b", true},
		{"at sign", "@foo", true},
		{"parenthesis", "(x)", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := needsQuoting(tt.input)
			if got != tt.want {
				t.Errorf("needsQuoting(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

// TestRoundTrip checks that each module is written back as it was read. For a fixture with regenerate set, it also
// checks that the module, and opt -O2's output for it, are the same module when every node with fields is written
// from them, as a pass that edits one writes it.
func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		ir   string // inline IR; empty means load from file
		file string // testdata filename; used only when ir is empty
		opt  bool   // also round-trip opt -O2's output for file
	}{
		{name: "SampleIR", ir: testutil.SampleIR("my_program")},
		{name: "mapAndHelper", ir: mapAndHelperIR},
		{name: "coreGEP", ir: coreGEPIR},
		{name: "coreFieldExists", ir: coreFieldExistsIR},
		{name: "metadata", ir: metadataIR},
		{name: "datasections", ir: datasectionsIR},
		{name: "runtimeAndAlloc", ir: runtimeAndAllocIR},
		{name: "cleanup", ir: cleanupIR},
		{name: "multi-line", ir: multiLineIR},
		{name: "numbers, and names that look like one", ir: `@0 = global i32 1, align 4
@"0" = global i32 2, align 4
@"\220\22" = global i32 3, align 4
@refs = global [3 x ptr] [ptr @0, ptr @"0", ptr @"\220\22"], align 8
`},
		{name: "minimal.ll", file: "minimal.ll"},
		{name: "tinygo_probe.ll", file: "tinygo_probe.ll", opt: true},
		{name: "tinygo_core.ll", file: "tinygo_core.ll", opt: true},
		{name: "tinygo_kitchensink.ll", file: "tinygo_kitchensink.ll", opt: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := tt.ir
			if input == "" {
				input = testutil.ReadFixture(t, tt.file)
			}
			testRoundTrip(t, tt.name, input)
			if !tt.opt {
				return
			}
			testRoundTrip(t, tt.name+" after opt -O2", llvmtest.Opt(t, input, "-O2"))
		})
	}
}

func TestEntryText(t *testing.T) {
	m, err := Parse("@x = global i32 0\n\ndefine i32 @f() {\nentry:\n  ret i32 0\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	m.Globals[0].Initializer = "1"
	tests := []struct {
		name string
		i    int
		want string
	}{
		{"global written from its fields", 0, "@x = global i32 1"},
		{"blank line", 1, ""},
		{"function", 2, "define i32 @f() {\nentry:\n  ret i32 0\n}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.EntryText(tt.i); got != tt.want {
				t.Errorf("EntryText(%d) = %q, want %q", tt.i, got, tt.want)
			}
		})
	}
}
