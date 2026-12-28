package transform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T) (ctx context.Context, in, out string, opts Options)
		wantErr string
	}{
		{
			name: "read error",
			setup: func(t *testing.T) (context.Context, string, string, Options) {
				t.Helper()
				return context.Background(), testutil.BadPath("input.ll"), filepath.Join(t.TempDir(), "out.ll"), Options{}
			},
			wantErr: "read input:",
		},
		{
			name: "write error",
			setup: func(t *testing.T) (context.Context, string, string, Options) {
				t.Helper()
				tmp := t.TempDir()
				input := testutil.WriteFile(t, tmp, "in.ll", "define i32 @my_func(ptr %ctx) {\nentry:\n  ret i32 0\n}\n")
				return context.Background(), input, filepath.Join(input, "out.ll"), Options{Programs: myFuncSections}
			},
			wantErr: "write",
		},
		{
			name: "cancelled context",
			setup: func(t *testing.T) (context.Context, string, string, Options) {
				t.Helper()
				tmp := t.TempDir()
				input := testutil.WriteFile(t, tmp, "in.ll", "target triple = \"x86_64\"\ndefine i32 @f(ptr %ctx) {\nentry:\n  ret i32 0\n}\n")
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, input, filepath.Join(tmp, "out.ll"), Options{}
			},
			wantErr: "context canceled",
		},
		{
			name: "IR it cannot read",
			setup: func(t *testing.T) (context.Context, string, string, Options) {
				t.Helper()
				tmp := t.TempDir()
				input := testutil.WriteFile(t, tmp, "in.ll", "define i32 @f(\n")
				return context.Background(), input, filepath.Join(tmp, "out.ll"), Options{}
			},
			wantErr: "hint: check that the input IR was produced by TinyGo",
		},
		{
			name: "a stage's error that is no diagnosis of the program",
			setup: func(t *testing.T) (context.Context, string, string, Options) {
				t.Helper()
				tmp := t.TempDir()
				input := testutil.WriteFile(t, tmp, "in.ll", "define i32 @my_func(ptr %ctx) {\nentry:\n  ret i32 0\n}\n")
				opt := func(string, ...string) (string, error) { return "", errors.New("opt crashed") }
				return context.Background(), input, filepath.Join(tmp, "out.ll"), Options{Programs: myFuncSections, Opt: opt}
			},
			wantErr: "extract-programs: opt crashed\nhint: " + fail.BugHint,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, in, out, opts := tt.setup(t)
			if opts.Opt == nil {
				opts.Opt = testOpt(t)
			}
			err := Run(ctx, in, out, opts)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected %q in error, got: %v", tt.wantErr, err)
			}
			if !errors.Is(err, context.Canceled) && !diag.IsStage(err, diag.StageTransform) {
				t.Errorf("error %v is not the transform stage's", err)
			}
		})
	}
}

// myFuncSections places the program my_func that most test inputs define.
var myFuncSections = map[string]string{"my_func": "kprobe/sys_open"}

func TestRunStages(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		opts     Options
		contains []string
		absent   []string
		wantErr  string
	}{
		{
			name: "retarget triple",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`target triple = "bpf"`},
			absent:   []string{`x86_64`},
		},
		{
			name: "strip attributes",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) #0 {
entry:
  ret i32 0
}

attributes #0 = { "target-cpu"="generic" "target-features"="+neon" }`,
			opts:   Options{Programs: myFuncSections},
			absent: []string{`target-cpu`, `target-features`},
		},
		{
			name: "helper rewrite",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  %0 = call i64 @main.bpfGetCurrentPidTgid(ptr undef)
  ret i32 0
}

declare i64 @main.bpfGetCurrentPidTgid(ptr)`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"inttoptr (i64 14 to ptr)"},
			absent:   []string{"@main.bpfGetCurrentPidTgid"},
		},
		{
			name: "alloc replacement",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  %buf = call align 4 dereferenceable(16) ptr @runtime.alloc(i64 16, ptr null, ptr undef)
  ret i32 0
}

declare ptr @runtime.alloc(i64, ptr, ptr)`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"alloca [16 x i8]", "llvm.memset.p0.i64"},
			absent:   []string{"@runtime.alloc"},
		},
		{
			name: "a copied array stays whole beside a loop that is unrolled to allocate",
			input: `target triple = "x86_64-unknown-linux-gnu"

@from = global [64 x i8] zeroinitializer
@to = global [64 x i8] zeroinitializer

define i32 @my_func(ptr %ctx) {
entry:
  %local = alloca [64 x i8], align 1
  %all = load [64 x i8], ptr @from, align 1
  store [64 x i8] %all, ptr %local, align 1
  %copy = load [64 x i8], ptr %local, align 1
  store [64 x i8] %copy, ptr @to, align 1
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %last = phi ptr [ @from, %entry ], [ %p, %loop ]
  %p = call align 8 ptr @runtime.alloc(i64 8, ptr null, ptr undef)
  %v = load volatile i64, ptr %last, align 1
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 4
  br i1 %more, label %loop, label %done

done:
  ret i32 0
}

declare ptr @runtime.alloc(i64, ptr, ptr)`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"call void @llvm.memmove.p0.p0.i64(ptr align 1 @to, ptr align 1 %", "i64 64, i1 false)"},
			absent:   []string{"phi ptr", "@runtime.alloc", "load i8"},
		},
		{
			name: "array of maps",
			input: `target triple = "x86_64-unknown-linux-gnu"

%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }

@main.x = global [2 x %"github.com/kyleseneker/tinybpf/bpf.MapDef"] zeroinitializer, align 4, !dbg !14

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}
` + closedWorldMeta,
			opts:    Options{Programs: myFuncSections},
			wantErr: "variable main.x holds maps, but is not a map (prog.go:12)",
		},
		{
			name: "data section assignment",
			input: `target triple = "x86_64-unknown-linux-gnu"

@main.myData = internal global i32 42, align 4

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`section ".data"`},
		},
		{
			name: "bss section for zeroinitializer",
			input: `target triple = "x86_64-unknown-linux-gnu"

@main.myBSS = internal global [16 x i8] zeroinitializer, align 4

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`section ".bss"`},
		},
		{
			name: "program section assignment",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: map[string]string{"my_func": "kprobe/sys_open"}},
			contains: []string{`section "kprobe/sys_open"`},
		},
		{
			name: "license added",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`section "license"`, `c"GPL\00"`},
		},
		{
			name: "license kept",
			input: `target triple = "x86_64-unknown-linux-gnu"

@LICENSE = internal global [13 x i8] c"Dual MIT/GPL\00", section "license", align 1

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`@LICENSE = global [13 x i8] c"Dual MIT/GPL\00", section "license"`},
			absent:   []string{`c"GPL\00"`},
		},
		{
			name: "runtime functions removed",
			input: `target triple = "x86_64-unknown-linux-gnu"

define void @runtime.runMain() {
entry:
  ret void
}

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:   Options{Programs: myFuncSections},
			absent: []string{"@runtime.runMain"},
		},
		{
			name: "map BTF rewrite",
			input: `target triple = "x86_64-unknown-linux-gnu"

%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }

@main.events = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 27, i32 0, i32 0, i32 16777216, i32 0, i32 0 }, align 4

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`section ".maps"`},
		},
		{
			name: "explicit programs filter",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @handler_a(ptr %ctx) {
entry:
  ret i32 0
}

define i32 @handler_b(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: map[string]string{"handler_a": "xdp"}},
			contains: []string{"@handler_a"},
		},
		{
			name: "explicit programs not found",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:    Options{Programs: map[string]string{"nonexistent": "xdp"}},
			wantErr: "program nonexistent is not an exported function of the package; its exported functions are my_func",
		},
		{
			name: "verbose mode prints",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Verbose: true, Programs: myFuncSections},
			contains: []string{`target triple = "bpf"`},
		},
		{
			name: "unknown helper error",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  %0 = call i64 @main.bpfFakeHelper(ptr undef)
  ret i32 0
}

declare i64 @main.bpfFakeHelper(ptr)`,
			opts:    Options{Programs: myFuncSections},
			wantErr: "unknown BPF helper",
		},
		{
			name: "strip map prefix",
			input: `target triple = "x86_64-unknown-linux-gnu"

%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }

@main.events = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 27, i32 0, i32 0, i32 16777216, i32 0, i32 0 }, align 4

define i32 @my_func(ptr %ctx) {
entry:
  %0 = load ptr, ptr @main.events
  ret i32 0
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"@events"},
			absent:   []string{"@main.events"},
		},
		{
			name: "core access rewrite",
			input: `target triple = "x86_64-unknown-linux-gnu"

%main.bpfCoreTaskStruct = type { i32, i32 }

define i32 @my_func(ptr %ctx) !dbg !10 {
entry:
    #dbg_value(ptr %ctx, !11, !DIExpression(), !14)
  %0 = getelementptr %main.bpfCoreTaskStruct, ptr %ctx, i32 0, i32 1, !dbg !15
  %1 = load i32, ptr %0
  ret i32 %1
}

!0 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreTaskStruct", size: 64, elements: !1)
!1 = !{}
!10 = distinct !DISubprogram(name: "my_func", type: !16, unit: !100, spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "task", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !0, size: 64)
!14 = !DILocation(line: 1, column: 5, scope: !10)
!15 = !DILocation(line: 1, column: 10, scope: !10)
!16 = !DISubroutineType(types: !{})` + debugUnit,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"llvm.preserve.struct.access.index"},
		},
		{
			name: "core field exists rewrite",
			input: `target triple = "x86_64-unknown-linux-gnu"

%main.bpfCoreTaskStruct = type { i32, i32 }

define i32 @my_func(ptr %ctx) !dbg !10 {
entry:
    #dbg_value(ptr %ctx, !11, !DIExpression(), !14)
  %0 = getelementptr inbounds %main.bpfCoreTaskStruct, ptr %ctx, i32 0, i32 1, !dbg !15
  %1 = call i32 @"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists"(ptr %0, ptr undef)
  ret i32 %1
}

declare i32 @"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists"(ptr, ptr)

!0 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !1)
!1 = !{!2, !3}
!2 = !DIDerivedType(tag: DW_TAG_member, name: "Pid", baseType: !4, size: 32, offset: 0)
!3 = !DIDerivedType(tag: DW_TAG_member, name: "Tgid", baseType: !4, size: 32, offset: 32)
!4 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!10 = distinct !DISubprogram(name: "my_func", type: !16, unit: !100, spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "task", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !0)
!14 = !DILocation(line: 1, column: 5, scope: !10)
!15 = !DILocation(line: 1, column: 10, scope: !10)
!16 = !DISubroutineType(types: !{})` + debugUnit,
			opts: Options{Programs: myFuncSections},
			contains: []string{
				"call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%core.16) %ctx, i32 1, i32 1)",
				"call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 2)",
			},
			absent: []string{"bpf.CoreFieldExists"},
		},
		{
			name: "core type exists rewrite",
			input: `target triple = "x86_64-unknown-linux-gnu"

%main.bpfCoreTaskStruct = type { i32, i32 }

define i32 @my_func(ptr %ctx) {
entry:
  %0 = call i32 @"github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[named:main.bpfCoreTaskStruct]"(ptr undef)
  ret i32 %0
}

define internal i32 @"github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[named:main.bpfCoreTaskStruct]"(ptr %context) !dbg !10 {
entry:
  %0 = call i32 @"github.com/kyleseneker/tinybpf/bpf.coreTypeInfo"(i64 0, ptr undef), !dbg !15
  ret i32 %0
}

declare i32 @"github.com/kyleseneker/tinybpf/bpf.coreTypeInfo"(i64, ptr)

!10 = distinct !DISubprogram(name: "CoreTypeExists", type: !18, unit: !100, retainedNodes: !17, spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "t", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !16)
!15 = !DILocation(line: 1, scope: !10)
!16 = !{}
!17 = !{!11}
!18 = !DISubroutineType(types: !{})` + debugUnit,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"call i32 @llvm.bpf.preserve.type.info(i32 0, i64 0)", "!llvm.preserve.access.index !11", `!11 = !DICompositeType(tag: DW_TAG_structure_type, name: "task_struct"`},
			absent:   []string{"bpf.coreTypeInfo"},
		},
		{
			name: "rodata section for constant",
			input: `target triple = "x86_64-unknown-linux-gnu"

@main.myConst = internal constant [4 x i8] c"test", align 1

define i32 @my_func(ptr %ctx) {
entry:
  %c = load i8, ptr @main.myConst, align 1
  %r = zext i8 %c to i32
  ret i32 %r
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`section ".rodata"`},
		},
		{
			name: "core field exists on a byte offset",
			input: `target triple = "x86_64-unknown-linux-gnu"

%main.bpfCoreTaskStruct = type { i32, i32 }

define i32 @my_func(ptr %ctx) {
entry:
  %0 = getelementptr i8, ptr %ctx, i64 4
  %1 = call i32 @"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists"(ptr %0, ptr undef)
  ret i32 %1
}

declare i32 @"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists"(ptr, ptr)`,
			opts:    Options{Programs: myFuncSections},
			wantErr: "bpf.CoreFieldExists needs the address of a field of a bpfCore struct",
		},
		{
			name: "core field exists on a pointer that is not a field's address",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  %1 = call i32 @"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists"(ptr %ctx, ptr undef)
  ret i32 %1
}

declare i32 @"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists"(ptr, ptr)`,
			opts:    Options{Programs: myFuncSections},
			wantErr: "bpf.CoreFieldExists needs the address of a field of a bpfCore struct",
		},
		{
			name: "per-cpu hash map BTF rewrite",
			input: `target triple = "x86_64-unknown-linux-gnu"

%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }

@main.counters = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 9, i32 4, i32 8, i32 1024, i32 0, i32 0 }, align 4

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`section ".maps"`, `@counters`},
			absent:   []string{`@main.counters`},
		},
		{
			name: "ringbuf reserve and submit helpers",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  %0 = call ptr @main.bpfRingbufReserve(ptr %ctx, i64 16, i64 0, ptr undef)
  call void @main.bpfRingbufSubmit(ptr %0, i64 0, ptr undef)
  ret i32 0
}

declare ptr @main.bpfRingbufReserve(ptr, i64, i64, ptr)
declare void @main.bpfRingbufSubmit(ptr, i64, ptr)`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"inttoptr (i64 131 to ptr)", "inttoptr (i64 132 to ptr)"},
			absent:   []string{"@main.bpfRingbufReserve", "@main.bpfRingbufSubmit"},
		},
		{
			name: "tail call helper rewrite",
			input: `target triple = "x86_64-unknown-linux-gnu"

%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }

@main.jmp_table = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 3, i32 4, i32 4, i32 8, i32 0, i32 0 }, align 4

define i32 @dispatcher(ptr %ctx) {
entry:
  call void @main.bpfTailCall(ptr %ctx, ptr @main.jmp_table, i32 0, ptr undef)
  ret i32 0
}

declare void @main.bpfTailCall(ptr, ptr, i32, ptr)`,
			opts:     Options{Programs: map[string]string{"dispatcher": "kprobe/sys_open"}},
			contains: []string{"inttoptr (i64 12 to ptr)", `section ".maps"`, "@jmp_table"},
			absent:   []string{"@main.bpfTailCall"},
		},
		{
			name: "spinlock helper rewrite",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  call void @main.bpfSpinLock(ptr %ctx, ptr undef)
  call void @main.bpfSpinUnlock(ptr %ctx, ptr undef)
  ret i32 0
}

declare void @main.bpfSpinLock(ptr, ptr)
declare void @main.bpfSpinUnlock(ptr, ptr)`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"inttoptr (i64 93 to ptr)", "inttoptr (i64 94 to ptr)"},
			absent:   []string{"@main.bpfSpinLock", "@main.bpfSpinUnlock"},
		},
		{
			name: "LSM section assignment",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @lsm_check(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: map[string]string{"lsm_check": "lsm/bprm_check_security"}},
			contains: []string{`section "lsm/bprm_check_security"`},
		},
		{
			name: "kfunc preserved as extern, in .ksyms",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  call void @main.bpfKfuncBpfCastToKernCtx(ptr %ctx, ptr undef)
  ret i32 0
}

declare !dbg !0 void @main.bpfKfuncBpfCastToKernCtx(ptr, ptr)

!llvm.module.flags = !{!1}
!0 = !DISubprogram(name: "bpf_cast_to_kern_ctx", type: !2, flags: DIFlagPrototyped, spFlags: 0)
!1 = !{i32 2, !"Debug Info Version", i32 3}
!2 = !DISubroutineType(types: !{!3, !3})
!3 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{`void @bpf_cast_to_kern_ctx(ptr) section ".ksyms"`, `!DISubprogram(name: "bpf_cast_to_kern_ctx"`},
			absent:   []string{"inttoptr", "@main.bpfKfuncBpfCastToKernCtx", "@bpfKfuncBpfCastToKernCtx"},
		},
		{
			name: "multi-program extraction with sections",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @prog_a(ptr %ctx) {
entry:
  ret i32 0
}

define i32 @prog_b(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Programs: map[string]string{"prog_a": "xdp", "prog_b": "tc"}},
			contains: []string{`section "xdp"`, `section "tc"`, "@prog_a", "@prog_b"},
		},
		{
			name: "program without a section",
			input: `define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:    Options{},
			wantErr: "program my_func has no section",
		},
		{
			name:    "tail-call target Programs leaves out",
			input:   progArraySrc(`{ ptr @"main$alloc.1", i64 2, i64 2 }`, "@main.parse", "ptr %context"),
			opts:    Options{Programs: map[string]string{"tracker": "xdp"}},
			wantErr: "program parse has no section",
		},
		{
			name:     "tail-call target Programs names",
			input:    progArraySrc(`{ ptr @"main$alloc.1", i64 2, i64 2 }`, "@main.parse", "ptr %context"),
			opts:     Options{Programs: map[string]string{"tracker": "xdp", "parse": "xdp"}},
			contains: []string{`define i32 @parse(ptr %ctx) unnamed_addr #0 section "xdp"`, "[ptr null, ptr @parse]"},
		},
		{
			name: "subprogram that can panic inlined",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  %r = call i32 @main.helper(i32 1, ptr undef)
  ret i32 %r
}

define internal i32 @main.helper(i32 %i, ptr %context) {
entry:
  %ok = icmp ult i32 %i, 4
  br i1 %ok, label %in, label %out

in:
  ret i32 %i

out:
  call void @runtime.lookupPanic(ptr undef)
  unreachable
}

declare void @runtime.lookupPanic(ptr)`,
			opts: Options{Programs: myFuncSections},
			contains: []string{
				`define i32 @my_func(ptr %ctx) #1 section "kprobe/sys_open" {`,
				`define internal i32 @main.helper(i32 %i, ptr %context) #2 section ".text" {`,
				`attributes #2 = { alwaysinline "no-jump-tables"="true" }`,
				"call void @tinybpf.panic()\n  unreachable",
			},
		},
		{
			name: "struct_ops member typed as a pointer to its function's prototype, return type included",
			input: strings.NewReplacer("FUNC", "@main.countRunning", "PARAMS", "ptr %context", "OTHER", "@main.ops").
				Replace(structOpsFuncsIR),
			contains: []string{
				`!5 = !DIDerivedType(tag: DW_TAG_member, name: "running", baseType: !6,`,
				`!6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !7, size: 64, align: 64)`,
				"!7 = !DISubroutineType(types: !8)\n!8 = !{!9}\n" +
					`!9 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)`,
				`!21 = distinct !DISubprogram(name: "countRunning", linkageName: "countRunning", scope: !2, file: !2, type: !7,`,
			},
		},
		{
			name: "dump dir writes snapshots",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts: Options{Programs: myFuncSections},
		},
		{
			name: "a variable that the program reads and startup code sets, by its address as a number",
			input: `@lib.x = internal global i32 7, align 4

define i32 @my_func(ptr %ctx) {
entry:
  %v = load i32, ptr @lib.x, align 4
  ret i32 %v
}

define internal void @runtime.initAll(ptr %context) {
entry:
  %a = call i64 @lib.address(ptr @lib.x, ptr undef)
  %p = inttoptr i64 %a to ptr
  store i32 9, ptr %p, align 4
  ret void
}

define internal i64 @lib.address(ptr %p, ptr %context) {
entry:
  %a = ptrtoint ptr %p to i64
  ret i64 %a
}`,
			opts:    Options{Programs: myFuncSections},
			wantErr: "lib.x, which may be set when the program starts, is not supported in BPF programs",
		},
		{
			name: "a variable that the program and startup code read",
			input: `@lib.x = internal global i32 7, align 4
@lib.y = internal global i32 0, align 4

define i32 @my_func(ptr %ctx) {
entry:
  %v = load i32, ptr @lib.x, align 4
  ret i32 %v
}

define internal void @runtime.initAll(ptr %context) {
entry:
  %v = load i32, ptr @lib.x, align 4
  store i32 %v, ptr @lib.y, align 4
  ret void
}`,
			opts:     Options{Programs: myFuncSections},
			contains: []string{"@lib_x = internal global i32 7", "load i32, ptr @lib_x"},
			absent:   []string{"lib_y", "initAll"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines := strings.Split(tt.input, "\n")
			got, err := transformLines(t, context.Background(), lines, tt.opts)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected %q in error, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(got, "\n")
			for _, s := range tt.contains {
				if !strings.Contains(text, s) {
					t.Errorf("missing %q in output:\n%s", s, text)
				}
			}
			for _, s := range tt.absent {
				if strings.Contains(text, s) {
					t.Errorf("should not contain %q in output", s)
				}
			}
		})
	}
}

func TestRunPostOpt(t *testing.T) {
	tests := []struct {
		name    string
		ir      string
		dump    bool
		badDump bool // a directory it cannot write snapshots to
		want    string
		wantErr string
	}{
		{
			name: "unreachable terminator",
			ir:   "define i32 @prog() section \"xdp\" {\nentry:\n  unreachable\n}\n",
			want: "ret i32 zeroinitializer",
		},
		{
			name: "snapshots numbered after the pre-opt stages'",
			ir:   "define i32 @prog() section \"xdp\" {\nentry:\n  ret i32 0\n}\n",
			dump: true,
			want: "ret i32 0",
		},
		{
			name:    "snapshots it cannot write",
			ir:      "define i32 @prog() section \"xdp\" {\nentry:\n  ret i32 0\n}\n",
			badDump: true,
			wantErr: "writing a --dump-ir snapshot: mkdir",
		},
		{
			name: "helper given a variable",
			ir: mapArgumentsGlobals + "define i32 @prog(ptr %key) section \"xdp\" {\nentry:\n" +
				"  %0 = call ptr inttoptr (i64 1 to ptr)(ptr @total, ptr %key)\n  unreachable\n}\n",
			wantErr: "bpf_map_lookup_elem is given variable total, not a map",
		},
		{
			name: "subprogram that can panic, as one it calls did before opt inlined it",
			ir: panicDeclare + "\n\ndefine i32 @prog(ptr %ctx) section \"xdp\" {\nentry:\n" +
				"  %0 = call i32 @main.canRecord(ptr %ctx)\n  ret i32 %0\n}\n\n" +
				"define internal i32 @main.canRecord(ptr %ctx) section \".text\" {\nentry:\n" +
				"  %0 = load i32, ptr %ctx, align 4\n  %1 = icmp ult i32 %0, 4\n" +
				"  br i1 %1, label %ok, label %panic\n\nok:\n  ret i32 %0\n\n" +
				"panic:\n  call void @tinybpf.panic()\n  unreachable\n}\n",
			want: "ret i32 zeroinitializer",
		},
		{
			name: "source file named by its directory's absolute path",
			ir: "define i32 @prog() section \"xdp\" !dbg !2 {\nentry:\n  ret i32 0\n}\n\n" +
				"!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, emissionKind: FullDebug)\n" +
				"!1 = !DIFile(filename: \"prog.go\", directory: \"/nonexistent/src/example.com/m/bpf\")\n" +
				"!2 = distinct !DISubprogram(name: \"main.prog\", scope: !1, file: !1, unit: !0, spFlags: DISPFlagDefinition)\n",
			want: `!DIFile(filename: "prog.go", directory: "example.com/m/bpf")`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := testutil.WriteFile(t, dir, "optimized.ll", tt.ir)
			opts := Options{Opt: testOpt(t), OptRuns: llvm.OptRuns("", "verifier-safe", nil)}
			if tt.dump {
				opts.DumpDir = filepath.Join(dir, "dump-ir")
				if err := os.Mkdir(opts.DumpDir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if tt.badDump {
				opts.DumpDir = testutil.BadPath("dump-ir")
			}
			err := RunPostOpt(context.Background(), path, path, opts)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("RunPostOpt() = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(out), tt.want) {
				t.Errorf("RunPostOpt() output lacks %q:\n%s", tt.want, out)
			}
			if tt.dump {
				first := fmt.Sprintf("%02d-inline-remaining.ll", len(preOptStages(opts))+1)
				snapshots, err := os.ReadDir(opts.DumpDir)
				if err != nil || len(snapshots) != len(postOptStages(opts)) || snapshots[0].Name() != first {
					t.Errorf("snapshots = %v, %v, want %d starting with %s", snapshots, err, len(postOptStages(opts)), first)
				}
			}
		})
	}
}

func TestDumpModule(t *testing.T) {
	m, err := ir.Parse("define i32 @f() {\nentry:\n  ret i32 0\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		path    func(t *testing.T) string
		verbose bool
		wantLog string
		wantErr string
	}{
		{name: "snapshot", path: snapshotPath, verbose: true, wantLog: "[dump-ir] 01-x.ll (5 lines)\n"},
		{name: "snapshot without verbose", path: snapshotPath},
		{name: "directory that does not exist", path: func(*testing.T) string { return testutil.BadPath("01-x.ll") },
			wantErr: "not a directory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			path := tt.path(t)
			err := dumpModule(m, path, Options{Verbose: tt.verbose, Stdout: &log})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("dumpModule() = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(log.String(), tt.wantLog) || tt.wantLog == "" && log.Len() > 0 {
				t.Errorf("log = %q, want it to start with %q", log.String(), tt.wantLog)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != ir.Serialize(m) {
				t.Errorf("snapshot = %q, %v, want the module", data, err)
			}
		})
	}
}

func TestOptModule(t *testing.T) {
	const body = "define i32 @f() {\nentry:\n  ret i32 0\n}\n"
	tests := []struct {
		name    string
		in      string
		optOut  string
		optErr  error
		want    string
		wantErr string
	}{
		{
			name:   "module named for its input file",
			in:     "; ModuleID = 'llvm-link'\nsource_filename = \"llvm-link\"\n" + body,
			optOut: "; ModuleID = '/work/transform-opt-in.ll'\nsource_filename = \"llvm-link\"\n" + body,
			want:   "; ModuleID = 'llvm-link'\nsource_filename = \"llvm-link\"\n" + body,
		},
		{
			name:   "module without an ID",
			in:     body,
			optOut: "; ModuleID = '/work/transform-opt-in.ll'\n" + body,
			want:   body,
		},
		{
			name:    "opt fails",
			in:      body,
			optErr:  errors.New("opt failed"),
			wantErr: "opt failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			var gotArgs []string
			opt := func(text string, args ...string) (string, error) {
				if text != ir.Serialize(m) {
					t.Errorf("opt given %q, want the module", text)
				}
				gotArgs = args
				return tt.optOut, tt.optErr
			}
			err = optModule(m, opt, "-passes=globaldce")
			if tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("optModule error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if !slices.Equal(gotArgs, []string{"-passes=globaldce"}) {
				t.Errorf("opt args = %q, want [-passes=globaldce]", gotArgs)
			}
			if got := ir.Serialize(m); got != tt.want {
				t.Errorf("module = %q, want %q", got, tt.want)
			}
		})
	}
}

// snapshotPath returns the path of a snapshot in a new directory.
func snapshotPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "01-x.ll")
}

// debugUnit is a compile unit, !100, of the file prog.go, !102, and the debug info version, which TinyGo's modules
// have, and without which opt drops a module's debug info. A fixture's subprograms name the unit and the file.
const debugUnit = `
!llvm.dbg.cu = !{!100}
!llvm.module.flags = !{!101}
!100 = distinct !DICompileUnit(language: DW_LANG_Go, file: !102, producer: "TinyGo", emissionKind: FullDebug)
!101 = !{i32 2, !"Debug Info Version", i32 3}
!102 = !DIFile(filename: "prog.go", directory: "/src")
`

// testOpt returns an Options.Opt that runs the opt a build finds, for the stages that run LLVM's passes.
func testOpt(tb testing.TB) func(string, ...string) (string, error) {
	tb.Helper()
	opt := llvmtest.Tools(tb).Opt
	dir := tb.TempDir()
	return func(text string, args ...string) (string, error) {
		in, out := filepath.Join(dir, "in.ll"), filepath.Join(dir, "out.ll")
		if err := os.WriteFile(in, []byte(text), 0o600); err != nil {
			return "", err
		}
		res, err := llvm.Run(context.Background(), time.Minute, nil, opt, append(args, "-S", in, "-o", out)...)
		if err != nil {
			return "", fmt.Errorf("%w: %s", err, res.Stderr)
		}
		if res.Stderr != "" { // opt drops what it finds invalid, such as debug info, with a warning
			return "", fmt.Errorf("opt warned: %s", res.Stderr)
		}
		data, err := os.ReadFile(out)
		return string(data), err
	}
}

// transformLines runs the transform on lines of IR text, as Run does on a file.
func transformLines(tb testing.TB, ctx context.Context, lines []string, opts Options) ([]string, error) {
	tb.Helper()
	if opts.Opt == nil {
		opts.Opt = testOpt(tb)
	}
	module, err := ir.Parse(strings.Join(lines, "\n"))
	if err != nil {
		return nil, fmt.Errorf("parse IR: %w", err)
	}
	if err := runStages(ctx, module, preOptStages(opts), 0, opts, diag.StageTransform); err != nil {
		return nil, err
	}
	return strings.Split(ir.Serialize(module), "\n"), nil
}
