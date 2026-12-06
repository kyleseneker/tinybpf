package pipelinetest

import (
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func TestKitchenSinkIR(t *testing.T) {
	ir, err := os.ReadFile(KitchenSinkIR(t))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		want string
	}{
		// make fixtures builds it for amd64, and compat for each lane's architecture.
		{"TinyGo's output for Linux", `-unknown-linux`},
		{"of the kitchen-sink source", `filename: "kitchensink.go"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(string(ir), tt.want) {
				t.Errorf("tinygo_kitchensink.ll does not contain %q", tt.want)
			}
		})
	}
}

func TestKitchenSink(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec(KitchenSink(t))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		program string
		want    string
	}{
		{"handle_exec", "tracepoint/sched/sched_process_exec"},
		{"tail_target", "tracepoint/sched/sched_process_exec"},
		{"kprobe_open", "kprobe/do_sys_openat2"},
		{"xdp_count", "xdp"},
		{"countRunning", "struct_ops/countRunning"},
	}
	for _, tt := range tests {
		t.Run(tt.program, func(t *testing.T) {
			p := spec.Programs[tt.program]
			if p == nil {
				t.Fatalf("the object has no program %s", tt.program)
			}
			if p.SectionName != tt.want {
				t.Errorf("program %s is in section %s, want %s", tt.program, p.SectionName, tt.want)
			}
		})
	}
	if len(spec.Programs) != len(tests) {
		t.Errorf("the object has %d programs, want %d", len(spec.Programs), len(tests))
	}
}
