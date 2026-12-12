package ir

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
							Blocks: []*BasicBlock{{Label: "entry", Instructions: []*Instruction{{Op: "ret", Operands: "void"}}}},
						},
					},
				},
			},
			want: 155,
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
						{Op: "ret", Operands: "void"},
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
						{Op: "ret", Operands: "void"},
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
							{Op: "br", Operands: "i1 %cond, label %then, label %else"},
						},
					},
					{
						Label: "then",
						Instructions: []*Instruction{
							{Op: "ret", Operands: "i32 1"},
						},
					},
					{
						Label: "else",
						Instructions: []*Instruction{
							{Op: "ret", Operands: "i32 0"},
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
						{Op: "ret", Operands: "void"},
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
			name:     "an opcode and operands",
			inst:     &Instruction{SSAName: "%v", Op: "load", Operands: "i32, ptr %p, align 4", Metadata: Attachments{{Key: "dbg", Value: "!5"}}},
			wantLine: "  %v = load i32, ptr %p, align 4, !dbg !5",
		},
		{
			name:     "an opcode alone",
			inst:     &Instruction{Op: "unreachable"},
			wantLine: "  unreachable",
		},
		{
			name:     "a debug record, indented as LLVM indents it",
			inst:     &Instruction{Op: "#dbg_value", Operands: "ptr %x, !12, !DIExpression(), !15"},
			wantLine: "    #dbg_value(ptr %x, !12, !DIExpression(), !15)",
		},
		{
			name: "a call dispatches",
			inst: &Instruction{
				Call: &CallInst{RetType: "void", Callee: "nop"},
			},
			wantLine: "  call void @nop()",
		},
		{
			name: "a getelementptr dispatches",
			inst: &Instruction{
				SSAName: "%p",
				GEP: &GEPInst{
					BaseType: "i8",
					PtrType:  "ptr",
					Base:     "%x",
				},
			},
			wantLine: "  %p = getelementptr i8, ptr %x",
		},
		{
			name: "an alloca dispatches",
			inst: &Instruction{
				SSAName: "%a",
				Alloca:  &AllocaInst{Type: "i32"},
			},
			wantLine: "  %a = alloca i32",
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

func TestSerializeGEPInst(t *testing.T) {
	tests := []struct {
		name     string
		inst     *Instruction
		wantLine string
	}{
		{
			name: "minimal without inbounds or PtrType",
			inst: &Instruction{
				GEP: &GEPInst{
					BaseType: "i8",
					Base:     "%p",
				},
			},
			wantLine: "  getelementptr i8, %p",
		},
		{
			name: "with inbounds",
			inst: &Instruction{
				SSAName: "%gep",
				GEP: &GEPInst{
					Inbounds: true,
					BaseType: "i8",
					PtrType:  "ptr",
					Base:     "%p",
					Indices:  []string{"i64 4"},
				},
			},
			wantLine: "  %gep = getelementptr inbounds i8, ptr %p, i64 4",
		},
		{
			name: "with flags",
			inst: &Instruction{
				GEP: &GEPInst{
					Inbounds: true,
					Flags:    "nuw",
					BaseType: "i8",
					PtrType:  "ptr",
					Base:     "%p",
					Indices:  []string{"i64 4"},
				},
			},
			wantLine: "  getelementptr inbounds nuw i8, ptr %p, i64 4",
		},
		{
			name: "with PtrType and multiple indices",
			inst: &Instruction{
				SSAName: "%ptr",
				GEP: &GEPInst{
					Inbounds: true,
					BaseType: "%main.Task",
					PtrType:  "ptr",
					Base:     "%task",
					Indices:  []string{"i32 0", "i32 1"},
				},
			},
			wantLine: "  %ptr = getelementptr inbounds %main.Task, ptr %task, i32 0, i32 1",
		},
		{
			name: "with metadata",
			inst: &Instruction{
				SSAName: "%g",
				GEP: &GEPInst{
					Inbounds: true,
					BaseType: "i8",
					PtrType:  "ptr",
					Base:     "%p",
					Indices:  []string{"i64 0"},
				},
				Metadata: []MetaAttach{{Key: "llvm.preserve.access.index", Value: "!7"}},
			},
			wantLine: "  %g = getelementptr inbounds i8, ptr %p, i64 0, !llvm.preserve.access.index !7",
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

func TestSerializeAllocaInst(t *testing.T) {
	tests := []struct {
		name     string
		inst     *Instruction
		wantLine string
	}{
		{
			name: "without align",
			inst: &Instruction{
				SSAName: "%a",
				Alloca:  &AllocaInst{Type: "i32"},
			},
			wantLine: "  %a = alloca i32",
		},
		{
			name: "with align",
			inst: &Instruction{
				SSAName: "%buf",
				Alloca:  &AllocaInst{Type: "[16 x i8]", Align: 4},
			},
			wantLine: "  %buf = alloca [16 x i8], align 4",
		},
		{
			name: "no SSAName",
			inst: &Instruction{
				Alloca: &AllocaInst{Type: "i8"},
			},
			wantLine: "  alloca i8",
		},
		{
			name: "with metadata",
			inst: &Instruction{
				SSAName:  "%s",
				Alloca:   &AllocaInst{Type: "%myStruct", Align: 8},
				Metadata: []MetaAttach{{Key: "dbg", Value: "!2"}},
			},
			wantLine: "  %s = alloca %myStruct, align 8, !dbg !2",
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
		{name: "minimal", ir: minimalIR},
		{name: "transformSeed", ir: transformSeedIR},
		{name: "mapAndHelper", ir: mapAndHelperIR},
		{name: "coreGEP", ir: coreGEPIR},
		{name: "coreFieldExists", ir: coreFieldExistsIR},
		{name: "metadata", ir: metadataIR},
		{name: "datasections", ir: datasectionsIR},
		{name: "runtimeAndAlloc", ir: runtimeAndAllocIR},
		{name: "cleanup", ir: cleanupIR},
		{name: "multi-line", ir: multiLineIR},
		{name: "minimal.ll", file: "minimal.ll"},
		{name: "tinygo_probe.ll", file: "tinygo_probe.ll", opt: true},
		{name: "tinygo_core.ll", file: "tinygo_core.ll", opt: true},
		{name: "tinygo_kitchensink.ll", file: "tinygo_kitchensink.ll", opt: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := tt.ir
			if input == "" {
				data, err := os.ReadFile(filepath.Join("testdata", tt.file))
				if err != nil {
					t.Fatal(err)
				}
				input = string(data)
			}
			testRoundTrip(t, tt.name, input)
			if !tt.opt {
				return
			}
			opt, err := exec.Command(llvmTool(t, "opt"), "-S", "-O2", filepath.Join("testdata", tt.file), "-o", "-").Output()
			if err != nil {
				t.Fatalf("opt -O2: %v", err)
			}
			testRoundTrip(t, tt.name+" after opt -O2", string(opt))
		})
	}
}

// llvmTool returns the path of the LLVM tool name, or skips the test without it.
func llvmTool(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not on PATH", name)
	}
	return path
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
