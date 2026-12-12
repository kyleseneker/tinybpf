package pipeline

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/diag"
)

func TestRunE2E(t *testing.T) {
	for _, tool := range []string{"llvm-link", "opt", "llc"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("missing %s", tool)
		}
	}

	wd, _ := os.Getwd()

	tests := []struct {
		name      string
		fixture   string
		programs  []string
		sections  map[string]string
		wantErr   bool
		wantStage diag.Stage
		want      []string // what the object holds, as objectSummary lists it
	}{
		{name: "smoke", fixture: "minimal.ll"},
		{name: "invalid IR", fixture: "invalid.ll", wantErr: true, wantStage: diag.StageLink},
		{
			name:    "every feature of the bpf package",
			fixture: "tinygo_kitchensink.ll",
			// double is exported, as a program's function, but is no program.
			programs: []string{"handle_exec", "tail_target", "kprobe_open", "xdp_count"},
			sections: map[string]string{
				"handle_exec": "tracepoint/sched/sched_process_exec",
				"tail_target": "tracepoint/sched/sched_process_exec",
				"kprobe_open": "kprobe/do_sys_openat2",
				"xdp_count":   "xdp",
			},
			want: []string{
				"map .bss Array 4/16/1",
				"map .data Array 4/24/1",
				"map .rodata.str1.1 Array 4/8/1",
				"map Hits Array 4/8/1",
				"map counters ArrayOfMaps 4/4/2 of PerCPUArray, holding 0:perCPU",
				"map events RingBuf 0/0/65536",
				"map jumps ProgramArray 4/4/1, holding 0:tail_target",
				"map perCPU PerCPUArray 4/8/1",
				"map sched StructOpsMap 4/136/1",
				"map stats Hash 4/16/64",
				"program countRunning struct_ops/countRunning",
				"program handle_exec tracepoint/sched/sched_process_exec, calling bpf_task_from_pid bpf_task_release " +
					`bpf_rbtree_add_impl, relocating byte_off Struct:"task_struct"[0:0]; byte_off Struct:"task_struct"[0:1]; ` +
					`byte_off Struct:"task_struct"[0:2]; field_exists Struct:"task_struct"[0:1]; type_exists Struct:"task_struct"[0]`,
				"program kprobe_open kprobe/do_sys_openat2",
				"program tail_target tracepoint/sched/sched_process_exec",
				`program xdp_count xdp, relocating byte_off Struct:"xdp_md"[0:0]; byte_off Struct:"xdp_md"[0:1]`,
				"variable lastPid .bss",
				"variable marker .bss",
				"variable threshold .data",
				"variable weights .data",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := filepath.Join(wd, "..", "ir", "testdata", tt.fixture)
			if _, err := os.Stat(input); err != nil {
				t.Fatalf("missing test fixture: %v", err)
			}
			output := filepath.Join(t.TempDir(), "prog.o")
			artifacts, err := Run(context.Background(), Config{
				Inputs: []string{input}, Output: output, Programs: tt.programs, Sections: tt.sections,
				Timeout: 30 * time.Second,
			})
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
			if tt.want == nil {
				return
			}
			spec, err := ebpf.LoadCollectionSpec(output)
			if err != nil {
				t.Fatal(err)
			}
			if got := objectSummary(spec); !slices.Equal(got, tt.want) {
				t.Errorf("object holds:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

// reLocalID matches the local type ID in a CO-RE relocation's description, which differs between LLVM versions.
var reLocalID = regexp.MustCompile(`, local_id=\d+`)

// objectSummary lists what spec holds, sorted: each map with its type, key, value, and entry sizes, the map type of
// the maps it holds, and what it holds at load; each program with its section, the symbols it calls, such as kfuncs,
// which a loader without kernel BTF for them takes for calls of functions, and its CO-RE relocations; and each
// variable with its section.
func objectSummary(spec *ebpf.CollectionSpec) []string {
	var lines []string
	for name, m := range spec.Maps {
		line := fmt.Sprintf("map %s %v %d/%d/%d", name, m.Type, m.KeySize, m.ValueSize, m.MaxEntries)
		if m.InnerMap != nil {
			line += fmt.Sprintf(" of %v", m.InnerMap.Type)
		}
		var held []string
		for _, kv := range m.Contents {
			if v, ok := kv.Value.(string); ok {
				held = append(held, fmt.Sprintf("%v:%s", kv.Key, v))
			}
		}
		if len(held) > 0 {
			line += ", holding " + strings.Join(held, " ")
		}
		lines = append(lines, line)
	}
	for name, p := range spec.Programs {
		line := fmt.Sprintf("program %s %s", name, p.SectionName)
		var calls, relocs []string
		for i := range p.Instructions {
			ins := &p.Instructions[i]
			if ins.OpCode.JumpOp() == asm.Call && ins.Reference() != "" {
				calls = append(calls, ins.Reference())
			}
			if rel := btf.CORERelocationMetadata(ins); rel != nil {
				desc := strings.TrimSuffix(strings.TrimPrefix(reLocalID.ReplaceAllString(rel.String(), ""), "CORERelocation("), ")")
				relocs = append(relocs, strings.Replace(desc, ", ", " ", 1))
			}
		}
		if len(calls) > 0 {
			line += ", calling " + strings.Join(calls, " ")
		}
		if len(relocs) > 0 {
			slices.Sort(relocs)
			line += ", relocating " + strings.Join(relocs, "; ")
		}
		lines = append(lines, line)
	}
	for name, v := range spec.Variables {
		lines = append(lines, fmt.Sprintf("variable %s %s", name, v.SectionName))
	}
	slices.Sort(lines)
	return lines
}

func TestRunCORERelocations(t *testing.T) {
	for _, tool := range []string{"llvm-link", "opt", "llc"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("missing %s", tool)
		}
	}
	wd, _ := os.Getwd()
	output := filepath.Join(t.TempDir(), "core.o")
	_, err := Run(context.Background(), Config{
		Inputs: []string{filepath.Join(wd, "..", "ir", "testdata", "tinygo_core.ll")},
		Output: output,
		Sections: map[string]string{
			"handle_exec": "tracepoint/sched/sched_process_exec",
			"handle_exit": "tracepoint/sched/sched_process_exit",
		},
		Timeout: 30 * time.Second,
	})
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
