package transform

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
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
				input := filepath.Join(tmp, "in.ll")
				os.WriteFile(input, []byte("define i32 @my_func(ptr %ctx) {\nentry:\n  ret i32 0\n}\n"), 0o600)
				return context.Background(), input, filepath.Join(input, "out.ll"), Options{Sections: myFuncSections}
			},
			wantErr: "write",
		},
		{
			name: "cancelled context",
			setup: func(t *testing.T) (context.Context, string, string, Options) {
				t.Helper()
				tmp := t.TempDir()
				input := filepath.Join(tmp, "in.ll")
				os.WriteFile(input, []byte("target triple = \"x86_64\"\ndefine i32 @f(ptr %ctx) {\nentry:\n  ret i32 0\n}\n"), 0o600)
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, input, filepath.Join(tmp, "out.ll"), Options{}
			},
			wantErr: "context canceled",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, in, out, opts := tt.setup(t)
			err := Run(ctx, in, out, opts)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected %q in error, got: %v", tt.wantErr, err)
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
			opts:     Options{Sections: myFuncSections},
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
			opts:   Options{Sections: myFuncSections},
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
			opts:     Options{Sections: myFuncSections},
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
			opts:     Options{Sections: myFuncSections},
			contains: []string{"alloca [16 x i8]", "llvm.memset.p0.i64"},
			absent:   []string{"@runtime.alloc"},
		},
		{
			name: "data section assignment",
			input: `target triple = "x86_64-unknown-linux-gnu"

@my_data = global i32 42, align 4

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Sections: myFuncSections},
			contains: []string{`section ".data"`},
		},
		{
			name: "bss section for zeroinitializer",
			input: `target triple = "x86_64-unknown-linux-gnu"

@my_bss = global [16 x i8] zeroinitializer, align 4

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Sections: myFuncSections},
			contains: []string{`section ".bss"`},
		},
		{
			name: "program section assignment",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Sections: map[string]string{"my_func": "kprobe/sys_open"}},
			contains: []string{`section "kprobe/sys_open"`},
		},
		{
			name: "license added",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Sections: myFuncSections},
			contains: []string{`section "license"`, `c"GPL\00"`},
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
			opts:   Options{Sections: myFuncSections},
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
			opts:     Options{Sections: myFuncSections},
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
			opts:     Options{Programs: []string{"handler_a"}, Sections: map[string]string{"handler_a": "xdp"}},
			contains: []string{"@handler_a"},
		},
		{
			name: "explicit programs not found",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:    Options{Programs: []string{"nonexistent"}},
			wantErr: "program nonexistent is not a function of the package; its exported functions are my_func",
		},
		{
			name: "verbose mode prints",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Verbose: true, Sections: myFuncSections},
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
			opts:    Options{Sections: myFuncSections},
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
			opts:     Options{Sections: myFuncSections},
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
!10 = distinct !DISubprogram(name: "my_func", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "task", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !0, size: 64)
!14 = !DILocation(line: 1, column: 5, scope: !10)
!15 = !DILocation(line: 1, column: 10, scope: !10)`,
			opts:     Options{Sections: myFuncSections},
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
  %1 = call i32 @main.bpfCoreFieldExists(ptr %0, ptr undef)
  ret i32 %1
}

declare i32 @main.bpfCoreFieldExists(ptr, ptr)

!0 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !1)
!1 = !{!2, !3}
!2 = !DIDerivedType(tag: DW_TAG_member, name: "Pid", size: 32, offset: 0)
!3 = !DIDerivedType(tag: DW_TAG_member, name: "Tgid", size: 32, offset: 32)
!10 = distinct !DISubprogram(name: "my_func", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "task", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !0)
!14 = !DILocation(line: 1, column: 5, scope: !10)
!15 = !DILocation(line: 1, column: 10, scope: !10)`,
			opts: Options{Sections: myFuncSections},
			contains: []string{
				"call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreTaskStruct) %ctx, i32 1, i32 1)",
				"call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 2)",
			},
			absent: []string{"@main.bpfCoreFieldExists"},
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

!10 = distinct !DISubprogram(name: "CoreTypeExists", spFlags: DISPFlagDefinition)
!11 = !DILocalVariable(name: "t", scope: !10, type: !12)
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !13, size: 64)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !16)
!15 = !DILocation(line: 1, scope: !10)
!16 = !{}`,
			opts:     Options{Sections: myFuncSections},
			contains: []string{"call i32 @llvm.bpf.preserve.type.info(i32 0, i64 0)", "!llvm.preserve.access.index !14", `name: "task_struct"`},
			absent:   []string{"bpf.coreTypeInfo"},
		},
		{
			name: "rodata section for constant",
			input: `target triple = "x86_64-unknown-linux-gnu"

@my_const = constant [4 x i8] c"test", align 1

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:     Options{Sections: myFuncSections},
			contains: []string{`section ".rodata"`},
		},
		{
			name: "core field exists on a byte offset",
			input: `target triple = "x86_64-unknown-linux-gnu"

%main.bpfCoreTaskStruct = type { i32, i32 }

define i32 @my_func(ptr %ctx) {
entry:
  %0 = getelementptr i8, ptr %ctx, i64 4
  %1 = call i32 @main.bpfCoreFieldExists(ptr %0, ptr undef)
  ret i32 %1
}

declare i32 @main.bpfCoreFieldExists(ptr, ptr)`,
			opts:    Options{Sections: myFuncSections},
			wantErr: "bpfCoreFieldExists needs the address of a field of a bpfCore struct",
		},
		{
			name: "core field exists on a pointer that is not a field's address",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  %1 = call i32 @main.bpfCoreFieldExists(ptr %ctx, ptr undef)
  ret i32 %1
}

declare i32 @main.bpfCoreFieldExists(ptr, ptr)`,
			opts:    Options{Sections: myFuncSections},
			wantErr: "bpfCoreFieldExists needs the address of a field of a bpfCore struct",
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
			opts:     Options{Sections: myFuncSections},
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
			opts:     Options{Sections: myFuncSections},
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
			opts:     Options{Sections: map[string]string{"dispatcher": "kprobe/sys_open"}},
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
			opts:     Options{Sections: myFuncSections},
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
			opts:     Options{Sections: map[string]string{"lsm_check": "lsm/bprm_check_security"}},
			contains: []string{`section "lsm/bprm_check_security"`},
		},
		{
			name: "kfunc preserved as extern",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  call void @main.bpfKfuncBpfCastToKernCtx(ptr %ctx, ptr undef)
  ret i32 0
}

declare void @main.bpfKfuncBpfCastToKernCtx(ptr, ptr)`,
			opts:     Options{Sections: myFuncSections},
			contains: []string{"@bpf_cast_to_kern_ctx"},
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
			opts: Options{
				Programs: []string{"prog_a", "prog_b"},
				Sections: map[string]string{"prog_a": "xdp", "prog_b": "tc"},
			},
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
			name: "section for a function the package lacks",
			input: `define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts:    Options{Sections: map[string]string{"my_func": "xdp", "my_fnuc": "kprobe/sys_open"}},
			wantErr: "section kprobe/sys_open is mapped to my_fnuc, which is not a function of the program's package",
		},
		{
			name: "section for a program left out by Programs",
			input: `define i32 @handler_a(ptr %ctx) {
entry:
  ret i32 0
}

define i32 @handler_b(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts: Options{
				Programs: []string{"handler_a"},
				Sections: map[string]string{"handler_a": "xdp", "handler_b": "tc"},
			},
			contains: []string{`define i32 @handler_a(ptr %ctx) section "xdp"`},
			absent:   []string{"@handler_b"},
		},
		{
			name:    "tail-call target left out by Programs, without a section",
			input:   progArraySrc(`{ ptr @"main$alloc.1", i64 2, i64 2 }`, "@main.parse", "ptr %context"),
			opts:    Options{Programs: []string{"tracker"}, Sections: map[string]string{"tracker": "xdp"}},
			wantErr: "program parse has no section",
		},
		{
			name:  "tail-call target left out by Programs, with a section",
			input: progArraySrc(`{ ptr @"main$alloc.1", i64 2, i64 2 }`, "@main.parse", "ptr %context"),
			opts: Options{
				Programs: []string{"tracker"},
				Sections: map[string]string{"tracker": "xdp", "parse": "xdp"},
			},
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
			opts: Options{Sections: myFuncSections},
			contains: []string{
				`define i32 @my_func(ptr %ctx) section "kprobe/sys_open" {`,
				`define internal i32 @main.helper(i32 %i, ptr %context) alwaysinline section ".text" {`,
				"out:\n  call void @tinybpf.panic()\n  unreachable",
			},
		},
		{
			name:  "struct_ops member typed as a pointer to its function's prototype, return type included",
			input: strings.NewReplacer("FUNC", "@main.countRunning", "PARAMS", "ptr %context").Replace(structOpsFuncsIR),
			contains: []string{
				`!5 = !DIDerivedType(tag: DW_TAG_member, name: "running", baseType: !24,`,
				`!20 = distinct !DISubprogram(name: "countRunning", linkageName: "countRunning", scope: !9, file: !9, type: !23,`,
				`!23 = !DISubroutineType(types: !{!22})`,
				`!24 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !23, size: 64, align: 64)`,
			},
		},
		{
			name: "dump dir writes snapshots",
			input: `target triple = "x86_64-unknown-linux-gnu"

define i32 @my_func(ptr %ctx) {
entry:
  ret i32 0
}`,
			opts: Options{Sections: myFuncSections},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines := strings.Split(tt.input, "\n")
			got, err := transformLines(context.Background(), lines, tt.opts)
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
		want    string
		wantErr string
	}{
		{
			name: "unreachable terminator",
			ir:   "define i32 @prog() section \"xdp\" {\nentry:\n  unreachable\n}\n",
			want: "ret i32 0",
		},
		{
			name: "snapshots numbered after the pre-opt stages'",
			ir:   "define i32 @prog() section \"xdp\" {\nentry:\n  ret i32 0\n}\n",
			dump: true,
			want: "ret i32 0",
		},
		{
			name: "helper given a variable",
			ir: mapArgumentsGlobals + "define i32 @prog(ptr %key) section \"xdp\" {\nentry:\n" +
				"  %0 = call ptr inttoptr (i64 1 to ptr)(ptr @total, ptr %key)\n  unreachable\n}\n",
			wantErr: "bpf_map_lookup_elem is given variable total, not a map",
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
			path := filepath.Join(dir, "optimized.ll")
			if err := os.WriteFile(path, []byte(tt.ir), 0o600); err != nil {
				t.Fatal(err)
			}
			var opts Options
			if tt.dump {
				opts.DumpDir = filepath.Join(dir, "dump-ir")
				if err := os.Mkdir(opts.DumpDir, 0o700); err != nil {
					t.Fatal(err)
				}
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
				first := fmt.Sprintf("%02d-map-arguments.ll", len(preOptStages(opts))+1)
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
	}{
		{name: "snapshot", path: snapshotPath, verbose: true, wantLog: "[dump-ir] 01-x.ll (5 lines)\n"},
		{name: "snapshot without verbose", path: snapshotPath},
		{name: "directory that does not exist", path: func(*testing.T) string { return testutil.BadPath("01-x.ll") },
			verbose: true, wantLog: "[dump-ir] failed to write"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			path := tt.path(t)
			dumpModule(m, path, Options{Verbose: tt.verbose, Stdout: &log})
			if !strings.HasPrefix(log.String(), tt.wantLog) || tt.wantLog == "" && log.Len() > 0 {
				t.Errorf("log = %q, want it to start with %q", log.String(), tt.wantLog)
			}
			if data, err := os.ReadFile(path); err == nil && string(data) != ir.Serialize(m) {
				t.Errorf("snapshot = %q, want the module", data)
			}
		})
	}
}

// snapshotPath returns the path of a snapshot in a new directory.
func snapshotPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "01-x.ll")
}

// transformLines runs the transform on lines of IR text, as Run does on a file.
func transformLines(ctx context.Context, lines []string, opts Options) ([]string, error) {
	module, err := ir.Parse(strings.Join(lines, "\n"))
	if err != nil {
		return nil, fmt.Errorf("parse IR: %w", err)
	}
	if err := runStages(ctx, module, preOptStages(opts), 0, opts); err != nil {
		return nil, err
	}
	return strings.Split(ir.Serialize(module), "\n"), nil
}
