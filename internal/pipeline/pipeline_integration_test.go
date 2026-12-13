package pipeline

import (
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
	tests := []struct {
		name      string
		input     func(tb testing.TB) string // the path of the IR to build
		programs  map[string]string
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "prog.o")
			cfg := testConfig(output, tt.input(t))
			cfg.Programs, cfg.Tools = tt.programs, llvmtest.Tools(t)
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
