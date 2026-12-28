package pipeline

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
	"github.com/kyleseneker/tinybpf/internal/transform/transformtest"
)

func TestRunE2E(t *testing.T) {
	// fixture returns the path of the fixture name in testdata.
	fixture := func(name string) func(testing.TB) string {
		return func(testing.TB) string { return testutil.Fixture(name) }
	}
	// inlinedTwice is a program that calls a function that must be inlined twice, whose 300-byte variable would take more
	// than BPF's 512 bytes of stack twice.
	inlinedTwice := func(tb testing.TB) string {
		tb.Helper()
		return testutil.WriteFile(tb, tb.TempDir(), "prog.ll", `target triple = "bpf"

define i64 @xdp_prog(ptr %ctx) section "xdp" {
entry:
  %0 = call { i64, i1 } @main.read(ptr %ctx)
  %1 = call { i64, i1 } @main.read(ptr %ctx)
  %2 = extractvalue { i64, i1 } %1, 0
  ret i64 %2
}

define internal { i64, i1 } @main.read(ptr %ctx) {
entry:
  %buf = alloca [300 x i8], align 8
  %0 = call i64 inttoptr (i64 4 to ptr)(ptr %buf, i32 300, ptr %ctx)
  %1 = load i64, ptr %buf, align 8
  %2 = insertvalue { i64, i1 } { i64 undef, i1 true }, i64 %1, 0
  ret { i64, i1 } %2
}
`)
	}
	// stackPointer is a program that calls a function that returns a pointer to the program's stack.
	stackPointer := func(tb testing.TB) string {
		tb.Helper()
		return testutil.WriteFile(tb, tb.TempDir(), "prog.ll", `target triple = "bpf"

define i64 @kprobe_prog(ptr %ctx) section "kprobe/do_exit" {
entry:
  %data = alloca [24 x i8], align 8
  %0 = call ptr @main.path(ptr %data)
  %1 = call i64 inttoptr (i64 4 to ptr)(ptr %0, i32 16, ptr %ctx)
  %2 = call ptr @main.path(ptr %data)
  %3 = load i64, ptr %2, align 8
  ret i64 %3
}

define internal ptr @main.path(ptr %data) {
entry:
  %0 = getelementptr i8, ptr %data, i64 8
  ret ptr %0
}
`)
	}
	// dualLicense is a program with a license, as clang declares C's.
	dualLicense := func(tb testing.TB) string {
		tb.Helper()
		return testutil.WriteFile(tb, tb.TempDir(), "prog.ll", `target triple = "bpf"

@LICENSE = dso_local global [13 x i8] c"Dual MIT/GPL\00", section "license", align 1
@llvm.compiler.used = appending global [1 x ptr] [ptr @LICENSE], section "llvm.metadata"

define dso_local i32 @xdp_prog(ptr %ctx) section "xdp" {
entry:
  ret i32 2
}
`)
	}
	// manyCases is a program with a switch of more cases than llc compiles to comparisons, if it can make a jump table.
	manyCases := func(tb testing.TB) string {
		tb.Helper()
		var cases, blocks strings.Builder
		for i := range 20 {
			fmt.Fprintf(&cases, "    i64 %d, label %%case.%d\n", i, i)
			fmt.Fprintf(&blocks, "case.%d:\n  store volatile i64 %d, ptr %%v, align 8\n  br label %%done\n", i, i*i*7)
		}
		return testutil.WriteFile(tb, tb.TempDir(), "prog.ll", `target triple = "bpf"

define i64 @xdp_prog(ptr %ctx) section "xdp" {
entry:
  %v = alloca i64, align 8
  %n = load volatile i64, ptr %ctx, align 8
  switch i64 %n, label %done [
`+cases.String()+"  ]\n"+blocks.String()+`done:
  ret i64 2
}
`)
	}
	// branchingLoop is a program with a loop, its condition at its start, whose body branches.
	branchingLoop := func(tb testing.TB) string {
		tb.Helper()
		return testutil.WriteFile(tb, tb.TempDir(), "prog.ll", `target triple = "bpf"

define i64 @kprobe_prog(ptr %ctx) section "kprobe/do_exit" {
entry:
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %next, %latch ]
  %sum = phi i64 [ 0, %entry ], [ %total, %latch ]
  %n = load volatile i64, ptr %ctx, align 8
  %limit = and i64 %n, 7
  %more = icmp ult i64 %i, %limit
  br i1 %more, label %body, label %done

body:
  %time = call i64 inttoptr (i64 5 to ptr)()
  %low = icmp ult i64 %time, 1000
  br i1 %low, label %latch, label %high

high:
  %random = call i64 inttoptr (i64 7 to ptr)()
  br label %latch

latch:
  %v = phi i64 [ %time, %body ], [ %random, %high ]
  %total = add i64 %sum, %v
  %next = add i64 %i, 1
  br label %loop

done:
  ret i64 %sum
}
`)
	}
	tests := []struct {
		name      string
		input     func(tb testing.TB) string // the path of the IR to build
		programs  map[string]string
		progType  string
		profile   string // the default one if ""
		cpu       string // v3 if ""
		pipeline  string
		wantErr   bool
		wantStage diag.Stage
		manifest  string // the fixture in testdata that is the object's manifest, if any
		check     func(t *testing.T, spec *ebpf.CollectionSpec)
	}{
		{name: "smoke", input: fixture("minimal.ll")},
		{name: "invalid IR", input: fixture("invalid.ll"), wantErr: true, wantStage: diag.StageLink},
		{name: "a program of the program type", input: fixture("minimal.ll"), progType: "xdp"},
		{name: "a program of another type", input: fixture("minimal.ll"), progType: "tc", wantErr: true,
			wantStage: diag.StageTransform},
		{
			name:     "every feature of the bpf package",
			input:    transformtest.KitchenSink,
			programs: testutil.KitchenSinkSections,
			manifest: "kitchensink.manifest",
		},
		{
			name:     "every feature with the verifier-safe profile",
			input:    transformtest.KitchenSink,
			programs: testutil.KitchenSinkSections,
			profile:  "verifier-safe",
		},
		{
			name:    "inlined copies of a function share its stack with the verifier-safe profile",
			input:   inlinedTwice,
			profile: "verifier-safe",
		},
		{
			name:    "function a BPF call can call inlined with the verifier-safe profile",
			input:   stackPointer,
			profile: "verifier-safe",
			check: func(t *testing.T, spec *ebpf.CollectionSpec) {
				t.Helper()
				insns := spec.Programs["kprobe_prog"].Instructions
				if slices.ContainsFunc(insns, func(ins asm.Instruction) bool { return ins.IsFunctionCall() }) {
					t.Errorf("kprobe_prog calls main.path, which returns a pointer to its stack:\n%v", insns)
				}
			},
		},
		{
			name:    "loop that ends with its condition with the verifier-safe profile",
			input:   branchingLoop,
			profile: "verifier-safe",
			check: func(t *testing.T, spec *ebpf.CollectionSpec) {
				t.Helper()
				insns := spec.Programs["kprobe_prog"].Instructions
				if i := fallthroughBackEdge(insns); i >= 0 {
					t.Errorf("instruction %d falls through to the start of its loop, which Linux 6.1 rejects:\n%v", i, insns)
				}
			},
		},
		{name: "a switch without a jump table, which loaders can't read, for CPU v4", input: manyCases, cpu: "v4"},
		{
			name:  "a license",
			input: dualLicense,
			check: func(t *testing.T, spec *ebpf.CollectionSpec) {
				t.Helper()
				if got := spec.Programs["xdp_prog"].License; got != "Dual MIT/GPL" {
					t.Errorf("license = %q, want Dual MIT/GPL", got)
				}
			},
		},
		{
			name:     "every feature with a pass pipeline that has no default pipeline",
			input:    transformtest.KitchenSink,
			programs: testutil.KitchenSinkSections,
			pipeline: "sroa,loop(loop-rotate),instcombine<no-verify-fixpoint>,simplifycfg",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "prog.o")
			cfg := testConfig(output, tt.input(t))
			cfg.Programs, cfg.ProgramType, cfg.Tools = tt.programs, tt.progType, llvmtest.Tools(t)
			cfg.OptProfile, cfg.PassPipeline, cfg.CPU = cmp.Or(tt.profile, cfg.OptProfile), tt.pipeline, cmp.Or(tt.cpu, cfg.CPU)
			artifacts, err := Run(context.Background(), cfg)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if tt.wantStage != "" && !diag.IsStage(err, tt.wantStage) {
					t.Fatalf("expected stage %v, got: %v", tt.wantStage, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if artifacts == nil {
				t.Fatal("expected artifacts")
			}
			spec, err := ebpf.LoadCollectionSpec(output)
			if err != nil {
				t.Fatal(err)
			}
			if tt.manifest != "" {
				testutil.Golden(t, testutil.Fixture(tt.manifest), testutil.Manifest(spec))
			}
			if tt.check != nil {
				tt.check(t, spec)
			}
		})
	}
}

// fallthroughBackEdge returns the index of an instruction of insns, a program without 16-byte instructions, that is not
// a jump and that falls through to the start of a loop it is in, or -1 if there is none. It walks the program depth
// first, as the verifier's check_cfg does, which in Linux 6.1 and older rejects such an instruction as a back-edge.
func fallthroughBackEdge(insns asm.Instructions) int {
	const onPath, done = 1, 2
	state := make([]int, len(insns))
	var walk func(i int) int
	walk = func(i int) int {
		state[i] = onPath
		op, next := insns[i].OpCode.JumpOp(), []int{i + 1}
		jumps := op != asm.InvalidJumpOp && op != asm.Call
		switch {
		case op == asm.Exit:
			next = nil
		case op == asm.Ja:
			next = []int{i + 1 + int(insns[i].Offset)}
		case jumps:
			next = append(next, i+1+int(insns[i].Offset))
		}
		for _, n := range next {
			if state[n] == onPath && !jumps {
				return i
			}
			if state[n] == 0 {
				if found := walk(n); found >= 0 {
					return found
				}
			}
		}
		state[i] = done
		return -1
	}
	return walk(0)
}

func TestRunCORERelocations(t *testing.T) {
	output := filepath.Join(t.TempDir(), "core.o")
	cfg := testConfig(output, transformtest.Core(t))
	cfg.Programs = map[string]string{
		"handle_exec": "tracepoint/sched/sched_process_exec",
		"handle_exit": "tracepoint/sched/sched_process_exit",
	}
	cfg.Tools = llvmtest.Tools(t)
	_, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(output)
	if err != nil {
		t.Fatal(err)
	}
	var relocs []string
	for _, prog := range spec.Programs {
		for i := range prog.Instructions {
			if rel := btf.CORERelocationMetadata(&prog.Instructions[i]); rel != nil {
				relocs = append(relocs, rel.String())
			}
		}
	}
	for _, want := range []string{
		`byte_off, Struct:"task_struct"[0:0]`,
		`byte_off, Struct:"task_struct"[0:1]`,
		`byte_off, Struct:"task_struct"[0:2]`,
		`byte_off, Struct:"trace_event_raw_sched_process_exec"[0:0]`,
	} {
		if !slices.ContainsFunc(relocs, func(r string) bool { return strings.Contains(r, want) }) {
			t.Errorf("missing CO-RE relocation %s; got %v", want, relocs)
		}
	}
	var task *btf.Struct
	if err := spec.Types.TypeByName("task_struct", &task); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range task.Members {
		names = append(names, m.Name)
	}
	if strings.Join(names, ",") != "exit_code,tgid,real_parent" {
		t.Errorf("task_struct members = %v, want [exit_code tgid real_parent]", names)
	}
}
