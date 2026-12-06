package tinybpf_test

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/config"
	"github.com/kyleseneker/tinybpf/internal/pipeline/pipelinetest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestBuild(t *testing.T) {
	tests := []struct {
		name         string
		req          func(t *testing.T) tinybpf.Request
		wantPrograms []string
		wantMaps     []string
	}{
		{
			name: "programs and maps as cilium/ebpf loads them, without the exported function in .text",
			req: func(t *testing.T) tinybpf.Request {
				t.Helper()
				return tinybpf.Request{
					Inputs:   []string{pipelinetest.KitchenSinkIR(t)},
					Programs: slices.Sorted(maps.Keys(pipelinetest.KitchenSinkSections)),
					Sections: pipelinetest.KitchenSinkSections,
				}
			},
			wantPrograms: []string{"countRunning", "handle_exec", "kprobe_open", "tail_target", "xdp_count"},
			wantMaps:     []string{"Hits", "counters", "events", "jumps", "perCPU", "sched", "stats"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.req(t)
			req.Output = filepath.Join(t.TempDir(), "prog.bpf.o")
			req.Stdout, req.Stderr = io.Discard, io.Discard
			result, err := tinybpf.Build(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(result.Programs, tt.wantPrograms) {
				t.Errorf("Programs = %v, want %v", result.Programs, tt.wantPrograms)
			}
			if !slices.Equal(result.Maps, tt.wantMaps) {
				t.Errorf("Maps = %v, want %v", result.Maps, tt.wantMaps)
			}
		})
	}
}

func TestBuildValidation(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		req    tinybpf.Request
		goarch string
		want   string
	}{
		{
			name: "neither Package nor Inputs",
			req:  tinybpf.Request{},
			want: "exactly one of Package or Inputs",
		},
		{
			name: "both Package and Inputs",
			req: tinybpf.Request{
				Package: "./bpf",
				Inputs:  []string{"a.ll"},
			},
			want: "exactly one of Package or Inputs",
		},
		{
			name: "unknown opt profile",
			req: tinybpf.Request{
				Package:    "./bpf",
				OptProfile: "fast",
			},
			want: `unknown optimization profile "fast"`,
		},
		{
			name: "unsupported architecture",
			req:  tinybpf.Request{Package: "./bpf", Arch: "386"},
			want: "tinybpf builds objects for amd64 and arm64 kernels, not 386",
		},
		{
			name:   "unsupported GOARCH",
			req:    tinybpf.Request{Package: "./bpf"},
			goarch: "arm",
			want:   "tinybpf builds objects for amd64 and arm64 kernels, not arm",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOARCH", tt.goarch)
			_, err := tinybpf.Build(ctx, tt.req)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q should contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestBuildTinyGoFailureHint(t *testing.T) {
	const flags = "tinygo build -gc=none -scheduler=none -panic=trap -opt=0 ./bpf"
	tests := []struct {
		name   string
		arch   string
		goarch string
		goos   string
		stderr string
		want   string
	}{
		{
			name:   "unsupported Go toolchain",
			arch:   "amd64",
			stderr: "requires go version 1.19 through 1.25, got go1.26",
			want:   "does not support the Go toolchain on PATH",
		},
		{
			name:   "compile error",
			arch:   "amd64",
			stderr: "bpf/main.go:3:2: undefined: x",
			want:   "fix the Go errors above; tinybpf compiles the package with: GOOS=linux GOARCH=amd64 " + flags,
		},
		{
			name:   "goroutine",
			arch:   "amd64",
			stderr: "bpf/probe.go:19:2: attempted to start a goroutine without a scheduler",
			want:   "a BPF program has no scheduler, so it cannot start a goroutine",
		},
		{
			name:   "TinyGo failed without a Go error",
			arch:   "amd64",
			stderr: "error: could not find wasm-opt",
			want:   "ensure TinyGo is installed and the package compiles with: GOOS=linux GOARCH=amd64 " + flags,
		},
		{
			name:   "TinyGo compiles for Linux on the architecture",
			arch:   "arm64",
			goos:   "darwin",
			stderr: "target $GOOS/$GOARCH",
			want:   "target linux/arm64",
		},
		{
			name:   "architecture from GOARCH",
			goarch: "arm64",
			stderr: "error",
			want:   "with: GOOS=linux GOARCH=arm64 " + flags,
		},
		{
			name:   "Arch over GOARCH",
			arch:   "arm64",
			goarch: "amd64",
			stderr: "error",
			want:   "with: GOOS=linux GOARCH=arm64 " + flags,
		},
		{
			name:   "host architecture",
			stderr: "error",
			want:   "with: GOOS=linux GOARCH=" + runtime.GOARCH + " " + flags,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOARCH", tt.goarch)
			t.Setenv("GOOS", tt.goos)
			tinygo := testutil.MakeFakeTool(t, t.TempDir(), "tinygo", "echo \""+tt.stderr+"\" >&2\nexit 1\n")
			// Timeout and Stdout stay unset to exercise the request defaults.
			_, err := tinybpf.Build(context.Background(), tinybpf.Request{
				Package:   "./bpf",
				Arch:      tt.arch,
				Output:    filepath.Join(t.TempDir(), "out.o"),
				Verbose:   true,
				Toolchain: tinybpf.Toolchain{TinyGo: tinygo},
			})
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q should contain %q", err.Error(), tt.want)
			}
		})
	}
}

// exampleObject is what an example's object holds: each program's section, each map's type with its key size, value
// size, and maximum entries, and the variables a loader can set.
type exampleObject struct {
	programs  map[string]string
	maps      map[string]string
	variables []string
}

// exampleObjects is what each example in examples/ builds.
var exampleObjects = map[string]exampleObject{
	"attach-types": {
		programs: map[string]string{
			"fentry_bprm_check":   "fentry/security_bprm_check",
			"kprobe_bprm_check":   "kprobe/security_bprm_check",
			"kprobe_sys_execve":   "ksyscall/execve",
			"raw_tp_exec":         "raw_tp/sched_process_exec",
			"tp_btf_exec":         "tp_btf/sched_process_exec",
			"tp_sys_enter_execve": "tp/syscalls/sys_enter_execve",
		},
		maps: map[string]string{".rodata": "Array 4/63/1", ".rodata.str1.1": "Array 4/113/1", "output": "PerfEventArray 4/4/0"},
	},
	"bootstrap": {
		programs:  map[string]string{"handle_exec": "tracepoint/sched/sched_process_exec", "handle_exit": "tracepoint/sched/sched_process_exit"},
		maps:      map[string]string{".bss": "Array 4/8/1", "execStart": "Hash 4/8/8192", "rb": "RingBuf 0/0/262144"},
		variables: []string{"minDurationNs"},
	},
	"cgroup_skb": {
		programs: map[string]string{"count_egress_packets": "cgroup_skb/egress"},
		maps:     map[string]string{"pktCount": "Array 4/8/1"},
	},
	"execsnoop": {
		programs: map[string]string{"execve_enter": "tracepoint/syscalls/sys_enter_execve", "execve_exit": "tracepoint/syscalls/sys_exit_execve"},
		maps: map[string]string{
			".bss": "Array 4/7720/1", ".data": "Array 4/12/1", "events": "PerfEventArray 4/4/0", "execs": "Hash 4/7720/10240",
		},
		variables: []string{"emptyEvent", "ignoreFailed", "maxArgs", "targUID"},
	},
	"fentry": {
		programs: map[string]string{"do_unlinkat": "fentry/filename_unlinkat", "do_unlinkat_exit": "fexit/filename_unlinkat"},
		maps:     map[string]string{".rodata.str1.1": "Array 4/76/1", "names": "Hash 4/256/10240"},
	},
	"flows": {
		programs: map[string]string{"obi_egress_flow_parse": "tc", "obi_ingress_flow_parse": "tc"},
		maps: map[string]string{
			".bss": "Array 4/6/1", ".rodata.str1.1": "Array 4/99/1", "aggregatedFlows": "Hash 44/40/5000",
			"connInitiators": "LRUHash 36/1/5000", "directFlows": "RingBuf 0/0/1048576", "flowDirections": "LRUHash 44/1/5000",
			"flowPacketStats": "PerCPUArray 4/24/1",
		},
		variables: []string{"portGuessing", "sampling", "traceMessages"},
	},
	"kfunc-task": {
		programs: map[string]string{"trace_openat2": "fentry/do_sys_openat2"},
		maps:     map[string]string{"events": "RingBuf 0/0/16777216"},
	},
	"kprobe": {
		programs: map[string]string{"do_unlinkat": "kprobe/do_unlinkat", "do_unlinkat_exit": "kretprobe/do_unlinkat"},
		maps:     map[string]string{".rodata.str1.1": "Array 4/72/1"},
	},
	"lsm": {
		programs: map[string]string{"lsm_bpf": "lsm/bpf", "lsm_bpf_kernel": "lsm/bpf"},
		maps:     map[string]string{".rodata.str1.1": "Array 4/24/1"},
	},
	"minimal": {
		programs:  map[string]string{"handle_tp": "tp/syscalls/sys_enter_write"},
		maps:      map[string]string{".bss": "Array 4/4/1", ".rodata.str1.1": "Array 4/28/1"},
		variables: []string{"myPid"},
	},
	"off_cpu": {
		programs: map[string]string{"on_newtask": "tp_btf/task_newtask", "on_switch": "tp_btf/sched_switch"},
		maps: map[string]string{
			".bss": "Array 4/32/1", ".data": "Array 4/2/1", "cgroupFilter": "Hash 8/1/1", "cpuFilter": "Hash 4/1/1",
			"offCPU": "Hash 24/8/102400", "offcpuOutput": "PerfEventArray 4/4/4096", "offcpuPayload": "PerCPUArray 4/296/1",
			"stacks": "StackTrace 4/256/102400", "taskFilter": "Hash 4/1/1", "tstamp": "TaskStorage 4/272/0",
		},
		variables: []string{"enabled", "hasCPU", "hasCgroup", "hasPrevState", "hasTask", "needsCgroup", "offcpuThreshNs", "usesTgid"},
	},
	"profile": {
		programs: map[string]string{"profile": "perf_event"},
		maps:     map[string]string{"events": "RingBuf 0/0/262144"},
	},
	"rdns": {
		programs: map[string]string{"dns_response_tracker": "xdp", "parse_dns_response": "xdp"},
		maps: map[string]string{
			".rodata": "Array 4/1/1", ".rodata.str1.1": "Array 4/263/1", "dataOffStorage": "PerCPUArray 4/4/1",
			"rdnsXdpProgs": "ProgramArray 4/4/1", "ringBuffer": "RingBuf 0/0/262144",
		},
		variables: []string{"bpfDebug"},
	},
	"sched_ext": {
		maps: map[string]string{"minimalSched": "StructOpsMap 4/128/1"},
	},
	"sched_ext_counter": {
		programs: map[string]string{"countRunning": "struct_ops/countRunning"},
		maps:     map[string]string{"countingSched": "StructOpsMap 4/136/1", "stats": "Array 4/16/1"},
	},
	"sockfilter": {
		programs: map[string]string{"socket_handler": "socket"},
		maps:     map[string]string{"rb": "RingBuf 0/0/262144"},
	},
	"tc": {
		programs: map[string]string{"tc_ingress": "tc"},
		maps:     map[string]string{".rodata.str1.1": "Array 4/36/1"},
	},
	"uprobe": {
		programs: map[string]string{"uprobe_add": "uprobe", "uprobe_sub": "uprobe", "uretprobe_add": "uprobe", "uretprobe_sub": "uprobe"},
		maps:     map[string]string{".rodata.str1.1": "Array 4/128/1"},
	},
	"xdp": {
		programs: map[string]string{"xdp_prog_func": "xdp"},
		maps:     map[string]string{"xdpStatsMap": "LRUHash 4/4/16"},
	},
}

// TestBuildExamples builds every example with its tinybpf.json, as `tinybpf build` does in its directory, and checks
// the object's programs, maps, and variables. It needs TinyGo and LLVM, so it runs only with TINYBPF_EXAMPLES=1.
func TestBuildExamples(t *testing.T) {
	if os.Getenv("TINYBPF_EXAMPLES") == "" {
		t.Skip("set TINYBPF_EXAMPLES=1 to build every example; it needs TinyGo and LLVM")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := filepath.Glob(filepath.Join(root, "examples", "*", "tinybpf.json"))
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[string]bool)
	for _, path := range dirs {
		dir := filepath.Dir(path)
		name := filepath.Base(dir)
		found[name] = true
		t.Run(name, func(t *testing.T) {
			want, ok := exampleObjects[name]
			if !ok {
				t.Fatalf("examples/%s has no entry in exampleObjects", name)
			}
			got := buildExample(t, dir)
			for _, c := range []struct {
				what      string
				got, want []string
			}{
				{"programs", got.programsList(), want.programsList()},
				{"maps", got.mapsList(), want.mapsList()},
				{"variables", got.variables, want.variables},
			} {
				if strings.Join(c.got, "\n") != strings.Join(c.want, "\n") {
					t.Errorf("%s:\n%s\nwant:\n%s", c.what, strings.Join(c.got, "\n"), strings.Join(c.want, "\n"))
				}
			}
		})
	}
	for name := range exampleObjects {
		if !found[name] {
			t.Errorf("exampleObjects has %s, which is not an example", name)
		}
	}
}

// buildExample builds the example in dir from its tinybpf.json, and returns what its object holds.
func buildExample(t *testing.T, dir string) exampleObject {
	t.Helper()
	t.Chdir(dir)
	cfg, err := config.Load(config.Filename)
	if err != nil {
		t.Fatal(err)
	}
	req := config.ToRequest(cfg)
	req.Package = "./bpf"
	req.Output = filepath.Join(t.TempDir(), "out.o")
	if _, err := tinybpf.Build(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(req.Output)
	if err != nil {
		t.Fatal(err)
	}
	obj := exampleObject{programs: map[string]string{}, maps: map[string]string{}}
	for name, p := range spec.Programs {
		obj.programs[name] = p.SectionName
	}
	for name, m := range spec.Maps {
		obj.maps[name] = fmt.Sprintf("%v %d/%d/%d", m.Type, m.KeySize, m.ValueSize, m.MaxEntries)
	}
	obj.variables = slices.Sorted(maps.Keys(spec.Variables))
	return obj
}

// programsList returns o's programs as sorted "name=section" lines.
func (o exampleObject) programsList() []string {
	return sortedPairs(o.programs)
}

// mapsList returns o's maps as sorted "name=type sizes" lines.
func (o exampleObject) mapsList() []string {
	return sortedPairs(o.maps)
}

// sortedPairs returns m as "key=value" lines sorted by key.
func sortedPairs(m map[string]string) []string {
	lines := make([]string, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		lines = append(lines, k+"="+m[k])
	}
	return lines
}
