package transform

import (
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCoreAccessContextRewriteAccess(t *testing.T) {
	const field = "%0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.7) %p, i32 2, i32 2), " +
		"!dbg !3, !llvm.preserve.access.index !7"
	const element = "%0 = call ptr @llvm.preserve.array.access.index.p0.p0(ptr elementtype([4 x { i32, ptr }]) %p, " +
		"i32 1, i32 3), !dbg !3, !llvm.preserve.access.index !7"
	tests := []struct {
		name     string
		gep      string
		wantDecl string
		want     string
	}{
		{"a field", "%main.bpfCoreTaskStruct, ptr %p, i32 0, i32 2", "", field},
		{"an element", "[4 x { i32, ptr }], ptr %p, i32 0, i64 3", elementIntrinsicDecl, element},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("%main.bpfCoreTaskStruct = type { i32, i32, ptr }\n")
			if err != nil {
				t.Fatal(err)
			}
			ctx := &coreAccessContext{m: m, layout: newIRLayout(m), accessTypes: map[string]bool{}}
			inst := ir.ParseInstruction("  %0 = getelementptr inbounds " + tt.gep + ", !dbg !3")
			if before := ctx.rewriteAccess(inst, &ir.MetadataNode{ID: 7}, false); before != nil {
				t.Errorf("instructions before it = %v, want none", before)
			}
			if got := strings.TrimSpace(inst.String()); got != tt.want {
				t.Errorf("rewritten = %q, want %q", got, tt.want)
			}
			if out := ir.Serialize(m); !strings.Contains(out, tt.wantDecl) {
				t.Errorf("module = %q, want %q", out, tt.wantDecl)
			}
		})
	}
}

func TestCoreAccessContextRewriteStrided(t *testing.T) {
	tests := []struct {
		name  string
		gep   string
		array string
		want  []string
	}{
		{"an element", "[4 x %s], ptr %p, i32 0, i64 %i", "!1", []string{
			"%element.5.size = call i32 @llvm.bpf.preserve.type.info(i32 5, i64 1), !llvm.preserve.access.index !4",
			"%element.5.wide = zext i32 %element.5.size to i64",
			"%element.5.stride = mul i64 %element.5.wide, 1",
			`%element.5.offset = call i64 asm "$0 *= $2", "=r,0,r"(i64 %i, i64 %element.5.stride)`,
			"%0 = getelementptr i8, ptr %p, i64 %element.5.offset, !dbg !3",
		}},
		{"an array in an array", "[4 x [2 x [3 x %s]]], ptr %p, i32 0, i64 1", "!2", []string{
			"%element.5.size = call i32 @llvm.bpf.preserve.type.info(i32 5, i64 1), !llvm.preserve.access.index !4",
			"%element.5.wide = zext i32 %element.5.size to i64",
			"%element.5.stride = mul i64 %element.5.wide, 6",
			`%element.5.offset = call i64 asm "$0 *= $2", "=r,0,r"(i64 1, i64 %element.5.stride)`,
			"%0 = getelementptr i8, ptr %p, i64 %element.5.offset, !dbg !3",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(`!1 = !DICompositeType(tag: DW_TAG_array_type, baseType: !3)
!2 = !DICompositeType(tag: DW_TAG_array_type, baseType: !1)
!3 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreRlimit", baseType: !4)
!4 = !DICompositeType(tag: DW_TAG_structure_type)
`)
			if err != nil {
				t.Fatal(err)
			}
			ctx := &coreAccessContext{m: m, strided: 5}
			inst := ir.ParseInstruction("  %0 = getelementptr inbounds " + tt.gep + ", !dbg !3")
			var got []string
			for _, i := range append(ctx.rewriteStrided(inst, m.Meta(tt.array)), inst) {
				got = append(got, strings.TrimSpace(i.String()))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("rewritten = %q, want %q", got, tt.want)
			}
			if out := ir.Serialize(m); !strings.Contains(out, typeInfoIntrinsicDecl) || ctx.strided != 6 {
				t.Errorf("strided = %d, want 6, and the module lacks %q:\n%s", ctx.strided, typeInfoIntrinsicDecl, out)
			}
		})
	}
}

func TestCoreAccessContextAccessType(t *testing.T) {
	const source = "%runtime.timespec = type { i32, ptr }\n"
	tests := []struct {
		name    string
		irTypes []string // each access's
		comps   []int    // and the number of its debug type
		want    []string // each access's type
		added   string
	}{
		{"structs of one IR type", []string{"%runtime.timespec", "%runtime.timespec"}, []int{7, 9},
			[]string{"%core.7", "%core.9"}, "%core.7 = type { i32, ptr }\n%core.9 = type { i32, ptr }"},
		{"accesses of one struct", []string{"%runtime.timespec", "%runtime.timespec"}, []int{7, 7},
			[]string{"%core.7", "%core.7"}, "%core.7 = type { i32, ptr }"},
		{"an anonymous struct", []string{"{ i32, [4 x %runtime.timespec] }"}, []int{8},
			[]string{"%core.8"}, "%core.8 = type { i32, [4 x %runtime.timespec] }"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(source)
			if err != nil {
				t.Fatal(err)
			}
			ctx := &coreAccessContext{m: m, layout: newIRLayout(m), accessTypes: map[string]bool{}}
			var got []string
			for i, irType := range tt.irTypes {
				got = append(got, ctx.accessType(irType, &ir.MetadataNode{ID: tt.comps[i]}))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("types = %q, want %q", got, tt.want)
			}
			if out := ir.Serialize(m); out != source+"\n"+tt.added {
				t.Errorf("module = %q, want %q", out, source+"\n"+tt.added)
			}
		})
	}
}

// nestedCoreIR reads a field of a struct nested in a bpfCore struct, sock.__sk_common.skc_dport, and an element of
// an array field, with the nested struct's IR type and the member's debug type filled in by each test: the typedef
// !28 for the named bpfCoreSockCommon, or the struct !21 for an anonymous struct.
const nestedCoreIR = `%main.bpfCoreSock = type { %main.bpfCoreSockCommon, i32 }
%main.bpfCoreSockCommon = type { i32, i16, [16 x i8] }

define i32 @prog(ptr %ctx) !dbg !10 {
entry:
  %1 = load ptr, ptr %ctx, align 8
    #dbg_value(ptr %1, !11, !DIExpression(), !40)
  %2 = getelementptr inbounds %main.bpfCoreSock, ptr %1, i32 0, i32 0, !dbg !41
  %4 = getelementptr inbounds INNER, ptr %2, i32 0, i32 1, !dbg !15
  %6 = getelementptr inbounds INNER, ptr %2, i32 0, i32 2, !dbg !15
  %5 = getelementptr inbounds [16 x i8], ptr %6, i32 0, i64 3, !dbg !15
  ret i32 0
}

!10 = distinct !DISubprogram(name: "prog", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "sk", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreSock", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 224, elements: !16)
!15 = !DILocation(line: 1, scope: !10)
!16 = !{!17, !18}
!17 = !DIDerivedType(tag: DW_TAG_member, name: "__skCommon", baseType: MEMBER, size: 192)
!18 = !DIDerivedType(tag: DW_TAG_member, name: "SkMark", baseType: !19, size: 32, offset: 192)
!19 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
!20 = !DIBasicType(name: "uint16", size: 16, encoding: DW_ATE_unsigned)
!21 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !22)
!22 = !{!23, !24, !25}
!23 = !DIDerivedType(tag: DW_TAG_member, name: "SkcDaddr", baseType: !19, size: 32)
!24 = !DIDerivedType(tag: DW_TAG_member, name: "SkcDport", baseType: !20, size: 16, offset: 32)
!25 = !DIDerivedType(tag: DW_TAG_member, name: "SkcV6Daddr", baseType: !26, size: 128, offset: 48)
!26 = !DICompositeType(tag: DW_TAG_array_type, baseType: !27, size: 128, elements: !{})
!27 = !DIBasicType(name: "uint8", size: 8, encoding: DW_ATE_unsigned)
!28 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreSockCommon", baseType: !21)
!40 = !DILocation(line: 1, column: 5, scope: !10)
!41 = !DILocation(line: 1, column: 8, scope: !10)
`

// flavorCoreIR reads a task's state through task_struct___new and task_struct___old, which TinyGo gives one IR type.
const flavorCoreIR = `%runtime.stringIterator = type { i64 }

define i64 @taskState(ptr %t) !dbg !10 {
entry:
    #dbg_value(ptr %t, !11, !DIExpression(), !30)
    #dbg_value(ptr %t, !12, !DIExpression(), !31)
  %0 = getelementptr inbounds %runtime.stringIterator, ptr %t, i32 0, i32 0, !dbg !32
  %1 = load i64, ptr %0, align 8
    #dbg_value(ptr %t, !11, !DIExpression(), !35)
    #dbg_value(ptr %t, !13, !DIExpression(), !33)
  %2 = getelementptr inbounds %runtime.stringIterator, ptr %t, i32 0, i32 0, !dbg !34
  %3 = load i64, ptr %2, align 8
  ret i64 %3
}

!10 = distinct !DISubprogram(name: "taskState", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "t", arg: 1, scope: !10, type: !14)
!12 = !DILocalVariable(name: "n", scope: !10, type: !15)
!13 = !DILocalVariable(name: "o", scope: !10, type: !18)
!14 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: null, size: 64)
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !16, size: 64)
!16 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct___new", baseType: !17)
!17 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !21)
!18 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !19, size: 64)
!19 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct___old", baseType: !20)
!20 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !23)
!21 = !{!22}
!22 = !DIDerivedType(tag: DW_TAG_member, name: "X__state", baseType: !25, size: 64)
!23 = !{!24}
!24 = !DIDerivedType(tag: DW_TAG_member, name: "State", baseType: !25, size: 64)
!25 = !DIBasicType(name: "int64", size: 64, encoding: DW_ATE_signed)
!30 = !DILocation(line: 23, column: 34, scope: !10)
!31 = !DILocation(line: 24, column: 9, scope: !10)
!32 = !DILocation(line: 24, column: 11, scope: !10)
!33 = !DILocation(line: 25, column: 9, scope: !10)
!34 = !DILocation(line: 25, column: 11, scope: !10)
!35 = !DILocation(line: 25, column: 34, scope: !10)
`

// heldCoreIR reads a field of a bpfCore struct the program holds, %t, through p, a pointer variable to it.
const heldCoreIR = `%main.bpfCoreTaskStruct = type { i32, i32 }

define i32 @prog(ptr %ctx) !dbg !10 {
entry:
  %t = alloca %main.bpfCoreTaskStruct, align 8
    #dbg_value(ptr %t, !11, !DIExpression(), !20)
  %0 = getelementptr inbounds %main.bpfCoreTaskStruct, ptr %t, i32 0, i32 1, !dbg !21
  %1 = load i32, ptr %0, align 4
  ret i32 %1
}

!10 = distinct !DISubprogram(name: "prog", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "p", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !15)
!15 = !{!16, !17}
!16 = !DIDerivedType(tag: DW_TAG_member, name: "Pid", baseType: !18, size: 32)
!17 = !DIDerivedType(tag: DW_TAG_member, name: "Tgid", baseType: !18, size: 32, offset: 32)
!18 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!20 = !DILocation(line: 1, column: 5, scope: !10)
!21 = !DILocation(line: 1, column: 7, scope: !10)
`

// elementCoreIR reads a field of a bpfCore struct through p, a pointer variable to ELEMENT, whose IR type has the name
// of one of the runtime's structs of its layout.
var elementCoreIR = strings.NewReplacer(
	"%main.bpfCoreTaskStruct = type { i32, i32 }",
	"%runtime.timespec = type { i32, i32 }\n%main.held = type { %runtime.timespec, [64 x i8] }",
	"%t = alloca %main.bpfCoreTaskStruct, align 8", "%h = alloca %main.held, align 8\n  %t = getelementptr inbounds ELEMENT",
	"%main.bpfCoreTaskStruct, ptr %t", "%runtime.timespec, ptr %t").Replace(heldCoreIR)

// arrayCoreIR reads a field of an element of an array in a bpfCore struct, signal.rlim[7].rlim_cur.
const arrayCoreIR = `%main.bpfCoreSignal = type { i64, [16 x %main.bpfCoreRlimit] }
%main.bpfCoreRlimit = type { i64, i64 }

define i64 @prog(ptr %s, i64 %i) !dbg !10 {
entry:
    #dbg_value(ptr %s, !11, !DIExpression(), !20)
  %0 = getelementptr inbounds %main.bpfCoreSignal, ptr %s, i32 0, i32 1, !dbg !21
  %1 = getelementptr inbounds [16 x %main.bpfCoreRlimit], ptr %0, i32 0, i64 7, !dbg !22
  %2 = getelementptr inbounds %main.bpfCoreRlimit, ptr %1, i32 0, i32 0, !dbg !23
  %3 = load i64, ptr %2, align 8
  ret i64 %3
}

!10 = distinct !DISubprogram(name: "prog", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "s", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreSignal", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 2112, elements: !15)
!15 = !{!16, !17}
!16 = !DIDerivedType(tag: DW_TAG_member, name: "Flags", baseType: !19, size: 64)
!17 = !DIDerivedType(tag: DW_TAG_member, name: "Rlim", baseType: !18, size: 2048, offset: 64)
!18 = !DICompositeType(tag: DW_TAG_array_type, baseType: !24, size: 2048, elements: !{})
!19 = !DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)
!20 = !DILocation(line: 1, column: 5, scope: !10)
!21 = !DILocation(line: 1, column: 7, scope: !10)
!22 = !DILocation(line: 1, column: 11, scope: !10)
!23 = !DILocation(line: 1, column: 15, scope: !10)
!24 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreRlimit", baseType: !25)
!25 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, elements: !26)
!26 = !{!27, !28}
!27 = !DIDerivedType(tag: DW_TAG_member, name: "RlimCur", baseType: !19, size: 64)
!28 = !DIDerivedType(tag: DW_TAG_member, name: "RlimMax", baseType: !19, size: 64, offset: 64)
`

// arraysCoreIR is arrayCoreIR with the elements in an array of arrays, signal.rlim[7][1].rlim_cur.
var arraysCoreIR = strings.NewReplacer(
	"[16 x %main.bpfCoreRlimit]", "[8 x [2 x %main.bpfCoreRlimit]]",
	"  %2 = getelementptr inbounds %main.bpfCoreRlimit, ptr %1,",
	"  %4 = getelementptr inbounds [2 x %main.bpfCoreRlimit], ptr %1, i32 0, i64 1, !dbg !22\n"+
		"  %2 = getelementptr inbounds %main.bpfCoreRlimit, ptr %4,",
	"!18 = !DICompositeType(tag: DW_TAG_array_type, baseType: !24, size: 2048, elements: !{})",
	"!8 = !DISubrange(count: 8, lowerBound: 0)\n!9 = !DISubrange(count: 2, lowerBound: 0)\n"+
		"!18 = !DICompositeType(tag: DW_TAG_array_type, baseType: !29, size: 2048, elements: !{!8})\n"+
		"!29 = !DICompositeType(tag: DW_TAG_array_type, baseType: !24, size: 256, elements: !{!9})").Replace(arrayCoreIR)

func TestCheckCoreRead(t *testing.T) {
	tests := []struct {
		name    string
		result  string // the IR type of what the call reads
		callee  string
		wantErr string
	}{
		{"integer", "i32", "CoreRead[basic:int32]", ""},
		{"pointer to a bpfCore struct", "ptr", "CoreRead[pointer:named:main.bpfCoreTaskStruct]", ""},
		{"array of integers", "[16 x i8]", "CoreRead[array:16:basic:uint8]", ""},
		{"kernel enum", "i32", "CoreRead[named:main.bpfCorePidType]", ""},
		{"array of them", "[4 x i32]", "CoreRead[array:4:named:main.bpfCorePidType]", ""},
		{"struct of the program's own", "{ ptr, i64 }", "CoreRead[named:main.iovec]", ""},
		{"bpfCore struct", "{ i16 }", "CoreRead[named:main.bpfCoreSockCommon]",
			"bpf.CoreRead reads the whole of a bpfCoreSockCommon, whose layout is Go's, not the kernel's (x.go:7)"},
		{"arrays of bpfCore structs", "[2 x [4 x { i16 }]]", "CoreRead[array:2:array:4:named:main.bpfCoreSockCommon]",
			"bpf.CoreRead reads the whole of a bpfCoreSockCommon, whose layout is Go's, not the kernel's (x.go:7)"},
		{"anonymous struct", "{ i16 }", "CoreRead[struct:{Family:basic:uint16}]",
			"bpf.CoreRead reads the whole of an anonymous struct, whose layout is Go's, not the kernel's (x.go:7)"},
		{"another function", "i32", "CoreTypeSize[named:main.bpfCoreSockCommon]", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(`!1 = distinct !DISubprogram(name: "main.f", file: !2)
!2 = !DIFile(filename: "x.go", directory: "/")
!3 = !DILocation(line: 7, scope: !1)
`)
			if err != nil {
				t.Fatal(err)
			}
			inst := ir.ParseInstruction("  %v = call " + tt.result + ` @"` + bpfPackage + "." + tt.callee +
				`"(ptr %p, ptr undef), !dbg !3`)
			got := ""
			if err := checkCoreRead(inst, &coreAccessContext{m: m, layout: newIRLayout(m)}); err != nil {
				got = err.Error()
			}
			if got != tt.wantErr {
				t.Errorf("checkCoreRead error = %q, want %q", got, tt.wantErr)
			}
		})
	}
}

func TestRewriteCoreAccessModule(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		want    []string // a bpfCore type's struct is a node after src's last, in the order of the typedefs
		absent  []string
		wantErr string
	}{
		{
			name: "access through a type TinyGo merged with another of the same layout",
			src: `%"internal/task.pseudoAtomic[uint32]" = type { i32 }
%main.other = type { i64 }

define i32 @prog(ptr %ctx, ptr %o) !dbg !10 {
entry:
    #dbg_value(ptr %ctx, !11, !DIExpression(), !20)
  %0 = getelementptr inbounds %"internal/task.pseudoAtomic[uint32]", ptr %ctx, i32 0, i32 0, !dbg !21
  %1 = load i32, ptr %0, align 4
    #dbg_value(ptr %o, !16, !DIExpression(), !22)
  %2 = getelementptr inbounds %main.other, ptr %o, i32 0, i32 0, !dbg !23
  ret i32 %1
}

!10 = distinct !DISubprogram(name: "prog", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "tp", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTraceEventRawSchedProcessExec", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, elements: !17)
!15 = !DILocation(line: 1, scope: !10)
!16 = !DILocalVariable(name: "o", scope: !10, type: !12)
!17 = !{!18}
!18 = !DIDerivedType(tag: DW_TAG_member, name: "__data_loc_filename", baseType: !19, size: 32)
!19 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
!20 = !DILocation(line: 1, column: 5, scope: !10)
!21 = !DILocation(line: 1, column: 8, scope: !10)
!22 = !DILocation(line: 2, column: 5, scope: !10)
!23 = !DILocation(line: 2, column: 7, scope: !10)
`,
			want: []string{`%0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.24) %ctx, i32 0, i32 0), !dbg !21, !llvm.preserve.access.index !24`},
			// %o's debug type names the bpfCore struct, but its IR type has a different layout.
			absent: []string{"%2 = call"},
		},
		{
			name: "access through a pointer loaded from a struct field",
			src: `%runtime._defer = type { i64, ptr }
%"internal/task.Stack" = type { ptr }

define i32 @prog(ptr %ctx) !dbg !10 {
entry:
    #dbg_value(ptr %ctx, !11, !DIExpression(), !27)
  %0 = getelementptr inbounds %runtime._defer, ptr %ctx, i32 0, i32 1, !dbg !28
  %1 = load ptr, ptr %0, align 8, !dbg !15
  %2 = getelementptr inbounds %"internal/task.Stack", ptr %1, i32 0, i32 0, !dbg !15
  %3 = load ptr, ptr %2, align 8, !dbg !15
  ret i32 0
}

!10 = distinct !DISubprogram(name: "prog", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "args", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.unlinkatArgs", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, elements: !16)
!15 = !DILocation(line: 1, scope: !10)
!16 = !{!17, !18}
!17 = !DIDerivedType(tag: DW_TAG_member, name: "Dfd", baseType: !19, size: 64)
!18 = !DIDerivedType(tag: DW_TAG_member, name: "Name", baseType: !20, size: 64, offset: 64)
!19 = !DIBasicType(name: "int64", size: 64, encoding: DW_ATE_signed)
!20 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !21, size: 64)
!21 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreFilename", baseType: !22)
!22 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !23)
!23 = !{!24}
!24 = !DIDerivedType(tag: DW_TAG_member, name: "Name", baseType: !25, size: 64)
!25 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !26, size: 64)
!26 = !DIBasicType(name: "uint8", size: 8, encoding: DW_ATE_unsigned)
!27 = !DILocation(line: 1, column: 5, scope: !10)
!28 = !DILocation(line: 1, column: 10, scope: !10)
`,
			want: []string{
				`%2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.29) %1, i32 0, i32 0), !dbg !15, !llvm.preserve.access.index !29`,
				// The context struct is not a bpfCore type, so the access to its field stays a GEP.
				`%0 = getelementptr inbounds %runtime._defer, ptr %ctx, i32 0, i32 1`,
			},
		},
		{
			name: "field of a named bpfCore struct nested in another",
			src:  strings.NewReplacer("INNER", "%main.bpfCoreSockCommon", "MEMBER", "!28").Replace(nestedCoreIR),
			want: []string{
				`%2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.42) %1, i32 0, i32 0), !dbg !41, !llvm.preserve.access.index !42`,
				`%4 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.43) %2, i32 1, i32 1), !dbg !15, !llvm.preserve.access.index !43`,
			},
			// An array element's offset within a relocated field stays a GEP.
			absent: []string{"preserve.array"},
		},
		{
			name: "field of an anonymous struct nested in a bpfCore struct",
			src:  strings.NewReplacer("INNER", "{ i32, i16, [16 x i8] }", "MEMBER", "!21").Replace(nestedCoreIR),
			want: []string{
				`%2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.42) %1, i32 0, i32 0), !dbg !41, !llvm.preserve.access.index !42`,
				`%4 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.21) %2, i32 1, i32 1), !dbg !15, !llvm.preserve.access.index !21`,
				`%5 = getelementptr inbounds [16 x i8], ptr %6, i32 0, i64 3`,
			},
		},
		{
			name: "an element of an array in a bpfCore struct",
			src:  arrayCoreIR,
			want: []string{
				`%0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.29) %s, i32 1, i32 1), !dbg !21, !llvm.preserve.access.index !29`,
				`%1 = call ptr @llvm.preserve.array.access.index.p0.p0(ptr elementtype([16 x %main.bpfCoreRlimit]) %0, i32 1, i32 7), !dbg !22, !llvm.preserve.access.index !18`,
				`%2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.30) %1, i32 0, i32 0), !dbg !23, !llvm.preserve.access.index !30`,
			},
		},
		{
			name: "an element of an array of structs of no bpfCore type",
			src:  strings.ReplaceAll(arrayCoreIR, "main.bpfCoreRlimit", "main.rlimit"),
			want: []string{
				`%1 = call ptr @llvm.preserve.array.access.index.p0.p0(ptr elementtype([16 x %main.rlimit]) %0, i32 1, i32 7), !dbg !22, !llvm.preserve.access.index !18`,
				`%2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.25) %1, i32 0, i32 0), !dbg !23, !llvm.preserve.access.index !25`,
			},
		},
		{
			name: "an element at an index that is not a constant",
			src:  strings.Replace(arrayCoreIR, "i64 7", "i64 %i", 1),
			want: []string{
				`%element.0.size = call i32 @llvm.bpf.preserve.type.info(i32 0, i64 1), !llvm.preserve.access.index !30`,
				`%element.0.offset = call i64 asm "$0 *= $2", "=r,0,r"(i64 %i, i64 %element.0.stride)`,
				`%1 = getelementptr i8, ptr %0, i64 %element.0.offset, !dbg !22`,
				`%2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.30) %1, i32 0, i32 0), !dbg !23, !llvm.preserve.access.index !30`,
			},
			absent: []string{"preserve.array"},
		},
		{
			name:    "an element of an array of structs of no bpfCore type, at an index that is not a constant",
			src:     strings.NewReplacer("main.bpfCoreRlimit", "main.rlimit", "i64 7", "i64 %i").Replace(arrayCoreIR),
			wantErr: "an index that is not a constant, or is one of an array of arrays, needs the kernel's size of the struct that an array in a kernel struct holds",
		},
		{
			name: "an element of an array of arrays",
			src:  arraysCoreIR,
			want: []string{
				`%element.0.stride = mul i64 %element.0.wide, 2`,
				`%element.0.offset = call i64 asm "$0 *= $2", "=r,0,r"(i64 7, i64 %element.0.stride)`,
				`%1 = getelementptr i8, ptr %0, i64 %element.0.offset, !dbg !22`,
				`%element.1.size = call i32 @llvm.bpf.preserve.type.info(i32 1, i64 1), !llvm.preserve.access.index !31`,
				`%element.1.offset = call i64 asm "$0 *= $2", "=r,0,r"(i64 1, i64 %element.1.stride)`,
				`%4 = getelementptr i8, ptr %1, i64 %element.1.offset, !dbg !22`,
			},
			absent: []string{"preserve.array"},
		},
		{
			name: "accesses through variables of two flavors of one layout",
			src:  flavorCoreIR,
			want: []string{
				`%0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.36) %t, i32 0, i32 0), !dbg !32, !llvm.preserve.access.index !36`,
				`%2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.37) %t, i32 0, i32 0), !dbg !34, !llvm.preserve.access.index !37`,
			},
		},
		{
			name:    "access through a conversion to one of two flavors of one layout",
			src:     strings.Replace(flavorCoreIR, "    #dbg_value(ptr %t, !13, !DIExpression(), !33)\n", "", 1),
			wantErr: "field access reads a kernel struct through neither a variable nor a struct field of its type",
		},
		{
			name: "access through a conversion the compile step recorded, at its field's name",
			src: strings.NewReplacer("#dbg_value(ptr %t, !13, !DIExpression(), !33)", "#dbg_value(ptr %t, !13, !DIExpression(), !34)",
				`!DILocalVariable(name: "o", `, "!DILocalVariable(").Replace(flavorCoreIR),
			want: []string{
				`%2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.37) %t, i32 0, i32 0), !dbg !34, !llvm.preserve.access.index !37`,
			},
		},
		{
			name: "a whole bpfCore struct read with bpf.CoreRead",
			src: strings.Replace(flavorCoreIR, "  ret i64 %3\n", `  %4 = call %runtime.stringIterator @"`+bpfPackage+
				`.CoreRead[named:main.bpfCoreTaskStruct___new]"(ptr %t, ptr undef)`+"\n  ret i64 %3\n", 1),
			wantErr: "bpf.CoreRead reads the whole of a bpfCoreTaskStruct___new, whose layout is Go's, not the kernel's",
		},
		{
			name:    "an element of a slice of bpfCore structs, through a pointer variable to it",
			src:     strings.Replace(elementCoreIR, "ELEMENT", "%runtime.timespec, ptr %ctx, i64 2", 1),
			wantErr: "a field access reads a bpfCoreTaskStruct the program holds, whose layout is Go's",
		},
		{
			name:    "an element of an array a pointer points to",
			src:     strings.Replace(elementCoreIR, "ELEMENT", "[4 x %runtime.timespec], ptr %ctx, i32 0, i64 2", 1),
			wantErr: "a field access reads a bpfCoreTaskStruct the program holds, whose layout is Go's",
		},
		{
			name: "an element of an array of arrays a pointer's field is",
			src: strings.Replace(elementCoreIR, "%t = getelementptr inbounds ELEMENT",
				"%f = getelementptr inbounds { i64, [4 x [2 x %runtime.timespec]] }, ptr %ctx, i32 0, i32 1\n"+
					"  %e = getelementptr inbounds [4 x [2 x %runtime.timespec]], ptr %f, i32 0, i64 3\n"+
					"  %t = getelementptr inbounds [2 x %runtime.timespec], ptr %e, i32 0, i64 1", 1),
			want: []string{
				`%0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.22) %t, i32 1, i32 1), !dbg !21, !llvm.preserve.access.index !22`,
			},
		},
		{
			name:    "a struct in a struct the program holds",
			src:     strings.Replace(elementCoreIR, "ELEMENT", "%main.held, ptr %h, i32 0, i32 0", 1),
			wantErr: "a field access reads a bpfCoreTaskStruct the program holds, whose layout is Go's",
		},
		{
			name: "a buffer in a struct the program holds, of a kernel struct's bytes",
			src:  strings.Replace(elementCoreIR, "ELEMENT", "%main.held, ptr %h, i32 0, i32 1", 1),
			want: []string{
				`%0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.22) %t, i32 1, i32 1), !dbg !21, !llvm.preserve.access.index !22`,
			},
		},
		{
			name:    "a field of a bpfCore struct the program holds, through a pointer variable to it",
			src:     heldCoreIR,
			wantErr: "a field access reads a bpfCoreTaskStruct the program holds, whose layout is Go's",
		},
		{
			name:    "a field of a bpfCore struct the program holds, as a variable or composite literal",
			src:     strings.Replace(heldCoreIR, "    #dbg_value(ptr %t, !11, !DIExpression(), !20)\n", "", 1),
			wantErr: "a field access reads a bpfCoreTaskStruct the program holds, whose layout is Go's",
		},
		{
			name:    "a field of a bpfCore struct the program holds, whose IR type has another struct's name",
			src:     strings.ReplaceAll(heldCoreIR, "%main.bpfCoreTaskStruct", "%runtime.timespec"),
			wantErr: "a field access reads a bpfCoreTaskStruct the program holds, whose layout is Go's",
		},
		{
			name: "pointer arithmetic on a bpfCore struct",
			src: strings.NewReplacer("INNER", "%main.bpfCoreSockCommon", "MEMBER", "!28",
				"%main.bpfCoreSock, ptr %1, i32 0, i32 0", "%main.bpfCoreSock, ptr %1, i64 1").Replace(nestedCoreIR),
			wantErr: "an access to a bpfCore struct is not to one field",
		},
		{
			name: "nested struct whose debug type has another layout",
			src: strings.NewReplacer("INNER", "{ i32, i32, [16 x i8] }", "MEMBER", "!21",
				"%main.bpfCoreSockCommon = type { i32, i16, [16 x i8] }", "%main.bpfCoreSockCommon = type { i32, i32, [12 x i8] }",
			).Replace(nestedCoreIR),
			wantErr: "has no debug type of the same layout, so it cannot be relocated",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			err = rewriteCoreAccessModule(m)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in:\n%s", want, out)
				}
			}
			for _, absent := range tt.absent {
				if strings.Contains(out, absent) {
					t.Errorf("unexpected %q in:\n%s", absent, out)
				}
			}
		})
	}
}
