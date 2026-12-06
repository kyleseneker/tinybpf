// Package pipelinetest builds IR fixtures into BPF objects through the pipeline, for the tests of packages that read
// objects, such as the loader generator's.
package pipelinetest

import (
	"context"
	"io"
	"maps"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/internal/pipeline"
)

// KitchenSinkSections are the sections of the kitchen-sink fixture's programs. Its other functions aren't programs:
// struct_ops gives countRunning its section, and double, which handle_exec calls, is exported without being one.
var KitchenSinkSections = map[string]string{
	"handle_exec": "tracepoint/sched/sched_process_exec",
	"tail_target": "tracepoint/sched/sched_process_exec",
	"kprobe_open": "kprobe/do_sys_openat2",
	"xdp_count":   "xdp",
}

// KitchenSinkIR returns the path of internal/ir/testdata/tinygo_kitchensink.ll, real TinyGo output that uses every
// feature of the bpf package. It skips t without llvm-link, opt, and llc, which building it runs.
func KitchenSinkIR(t *testing.T) string {
	t.Helper()
	for _, tool := range []string{"llvm-link", "opt", "llc"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("missing %s", tool)
		}
	}
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "ir", "testdata", "tinygo_kitchensink.ll")
}

// KitchenSink builds KitchenSinkIR into an object in a temporary directory of t, and returns its path.
func KitchenSink(t *testing.T) string {
	t.Helper()
	input := KitchenSinkIR(t)
	output := filepath.Join(t.TempDir(), "kitchensink.bpf.o")
	_, err := pipeline.Run(context.Background(), pipeline.Config{
		Inputs:   []string{input},
		Output:   output,
		Programs: slices.Sorted(maps.Keys(KitchenSinkSections)),
		Sections: KitchenSinkSections,
		Timeout:  time.Minute,
		Stdout:   io.Discard,
		Stderr:   io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	return output
}
