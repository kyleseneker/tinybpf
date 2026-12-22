package pipeline

import (
	"cmp"
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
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
	tests := []struct {
		name      string
		input     func(tb testing.TB) string // the path of the IR to build
		programs  map[string]string
		profile   string // the default one if ""
		pipeline  string
		wantErr   bool
		wantStage diag.Stage
		manifest  string // the fixture in testdata that is the object's manifest, if any
	}{
		{name: "smoke", input: fixture("minimal.ll")},
		{name: "invalid IR", input: fixture("invalid.ll"), wantErr: true, wantStage: diag.StageLink},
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
			cfg.Programs, cfg.Tools = tt.programs, llvmtest.Tools(t)
			cfg.OptProfile, cfg.PassPipeline = cmp.Or(tt.profile, cfg.OptProfile), tt.pipeline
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
			if tt.manifest == "" {
				return
			}
			spec, err := ebpf.LoadCollectionSpec(output)
			if err != nil {
				t.Fatal(err)
			}
			testutil.Golden(t, testutil.Fixture(tt.manifest), testutil.Manifest(spec))
		})
	}
}

func TestRunCORERelocations(t *testing.T) {
	output := filepath.Join(t.TempDir(), "core.o")
	cfg := testConfig(output, testutil.Fixture("tinygo_core.ll"))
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
