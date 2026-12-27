package progtype

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
)

// kernelContexts maps each of the kernel's program types to the name of its context's struct in Linux's
// include/linux/bpf_types.h, or to "" for one whose context is no struct there.
var kernelContexts = map[ebpf.ProgramType]string{
	ebpf.SocketFilter:          "__sk_buff",
	ebpf.SchedCLS:              "__sk_buff",
	ebpf.SchedACT:              "__sk_buff",
	ebpf.XDP:                   "xdp_md",
	ebpf.CGroupSKB:             "__sk_buff",
	ebpf.CGroupSock:            "bpf_sock",
	ebpf.CGroupSockAddr:        "bpf_sock_addr",
	ebpf.LWTIn:                 "__sk_buff",
	ebpf.LWTOut:                "__sk_buff",
	ebpf.LWTXmit:               "__sk_buff",
	ebpf.LWTSeg6Local:          "__sk_buff",
	ebpf.SockOps:               "bpf_sock_ops",
	ebpf.SkSKB:                 "__sk_buff",
	ebpf.SkMsg:                 "sk_msg_md",
	ebpf.FlowDissector:         "__sk_buff",
	ebpf.Kprobe:                "bpf_user_pt_regs_t",
	ebpf.TracePoint:            "",
	ebpf.PerfEvent:             "bpf_perf_event_data",
	ebpf.RawTracepoint:         "bpf_raw_tracepoint_args",
	ebpf.RawTracepointWritable: "bpf_raw_tracepoint_args",
	ebpf.Tracing:               "",
	ebpf.CGroupDevice:          "bpf_cgroup_dev_ctx",
	ebpf.CGroupSysctl:          "bpf_sysctl",
	ebpf.CGroupSockopt:         "bpf_sockopt",
	ebpf.LircMode2:             "",
	ebpf.SkReuseport:           "sk_reuseport_md",
	ebpf.SkLookup:              "bpf_sk_lookup",
	ebpf.Extension:             "",
	ebpf.LSM:                   "",
	ebpf.StructOps:             "",
	ebpf.Syscall:               "",
	ebpf.Netfilter:             "bpf_nf_ctx",
}

// TestTypes checks each program type tinybpf builds against cilium/ebpf, which generated loaders load objects with
// and which skips a program whose section names no type it knows: a program in the type's section must get a type, whose
// context is the kernel's; what follows the section's name must be its target if the type takes one; and a section below
// another type's, such as xdp/devmap, must get another attach type, as cilium/ebpf takes a misspelled one for the other.
func TestTypes(t *testing.T) {
	names := slices.Sorted(maps.Keys(Types))
	var ir strings.Builder
	for i, name := range names {
		fmt.Fprintf(&ir, "define i32 @p%d(ptr %%ctx) section %q {\n  ret i32 0\n}\n", 2*i, name)
		fmt.Fprintf(&ir, "define i32 @p%d(ptr %%ctx) section %q {\n  ret i32 0\n}\n", 2*i+1, name+"/x")
	}
	spec, err := ebpf.LoadCollectionSpec(llvmtest.Object(t, ir.String()))
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		t.Run(name, func(t *testing.T) {
			p, below := spec.Programs[fmt.Sprintf("p%d", 2*i)], spec.Programs[fmt.Sprintf("p%d", 2*i+1)]
			typ := p.Type
			// A struct_ops program's target is only a name, which libbpf and cilium/ebpf ignore.
			if got := below.AttachTo == "x"; got != Types[name].Target && typ != ebpf.StructOps {
				t.Errorf("cilium/ebpf gives %s/x the target %q, but Target is %v", name, below.AttachTo, Types[name].Target)
			}
			if parent := slices.Index(names, path.Dir(name)); parent >= 0 &&
				p.AttachType == spec.Programs[fmt.Sprintf("p%d", 2*parent)].AttachType {
				t.Errorf("cilium/ebpf gives %s the attach type of %s, %s", name, names[parent], p.AttachType)
			}
			want, ok := kernelContexts[typ]
			if !ok {
				t.Fatalf("cilium/ebpf gives sections %s and %s/x program type %s", name, name, typ)
			}
			if got := Types[name].Context; got != want {
				t.Errorf("the context of %s is %q, want %q, that of %s programs", name, got, want, typ)
			}
		})
	}
}

func TestOf(t *testing.T) {
	tests := []struct {
		section string
		want    string
	}{
		{"kprobe/do_sys_openat2", "kprobe"},
		{"kretprobe/do_sys_openat2", "kretprobe"},
		{"uprobe", "uprobe"},
		{"uretprobe//proc/self/exe:uprobed_sub", "uretprobe"},
		{"tracepoint/syscalls/sys_enter_connect", "tracepoint"},
		{"xdp", "xdp"},
		{"tc", "tc"},
		{"lsm/bprm_check_security", "lsm"},
		{"lsm.s/bprm_check_security", "lsm.s"},
		{"fentry/do_sys_openat2", "fentry"},
		{"cgroup/connect4", "cgroup/connect4"},
		{"classifier/ingress", ""},
		{"cgroup_skb/egress", "cgroup_skb/egress"},
		{"netkit/primary", "netkit/primary"},
		{"tp.s/sched/sched_switch", ""},
		{"fentry.multi/do_*", ""},
		{"cgroup/sock_create", "cgroup/sock_create"},
		{"tp_btf/sched_switch", "tp_btf"},
		{"raw_tp/sched_switch", "raw_tp"},
		{"tp/syscalls/sys_enter_execve", "tp"},
		{"kprobe.multi/do_*", "kprobe.multi"},
		{"fentry.s/do_sys_openat2", "fentry.s"},
		{"tcx/ingress", "tcx/ingress"},
		{"tcx/ingres", ""},
		{"tcx", ""},
		{"xdp/devmp", ""},
		{"sk_reuseport/migrate", "sk_reuseport/migrate"},
		{"sk_reuseport/migrte", ""},
		{"iter/task", "iter"},
		{"iter.s/task_file", "iter.s"},
		{"xdp.frags/devmap", "xdp.frags/devmap"},
		{"struct_ops/running", "struct_ops"},
		{"struct_ops.s/init", "struct_ops.s"},
		{"sk_skb/stream_parser", "sk_skb/stream_parser"},
		{"sk_skb", "sk_skb"},
		{"unknown_thing", ""},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			if got := Of(tt.section); got != tt.want {
				t.Errorf("Of(%q) = %q, want %q", tt.section, got, tt.want)
			}
		})
	}
}

func TestMatches(t *testing.T) {
	tests := []struct {
		section     string
		programType string
		want        bool
	}{
		{"xdp", "xdp", true},
		{"kprobe/do_unlinkat", "kprobe", true},
		{"cgroup/connect4", "cgroup/connect4", true},
		{"kprobe.multi/do_*", "kprobe", false},
		{"kprobe", "kprobe/do_unlinkat", false},
		{"xdp/devmap", "xdp", true},
		{"tc", "xdp", false},
	}
	for _, tt := range tests {
		t.Run(tt.section+" of "+tt.programType, func(t *testing.T) {
			if got := Matches(tt.section, tt.programType); got != tt.want {
				t.Errorf("Matches(%q, %q) = %v, want %v", tt.section, tt.programType, got, tt.want)
			}
		})
	}
}

func TestContextOf(t *testing.T) {
	tests := []struct {
		section string
		want    string
	}{
		{"xdp", "xdp_md"},
		{"kprobe/do_unlinkat", "bpf_user_pt_regs_t"},
		{"fentry/do_unlinkat", ""},
		{"iter/task", "bpf_iter__task"},
		{"iter.s/bpf_map_elem", "bpf_iter__bpf_map_elem"},
		{"iter", ""},
		{"unknown_thing", ""},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			if got := ContextOf(tt.section); got != tt.want {
				t.Errorf("ContextOf(%q) = %q, want %q", tt.section, got, tt.want)
			}
		})
	}
}

func TestArgumentsOf(t *testing.T) {
	tests := []struct {
		section string
		want    Arguments
	}{
		{"xdp", NoArguments},
		{"tp/syscalls/sys_enter_execve", NoArguments},
		{"usdt", NoArguments},
		{"fentry/do_unlinkat", Slots},
		{"fexit.s/do_unlinkat", Slots},
		{"raw_tp/sys_enter", Slots},
		{"lsm/bpf", Slots},
		{"iter/task", Slots},
		{"struct_ops/running", Slots},
		{"struct_ops.s/init", Slots},
		{"kprobe/do_unlinkat", Registers},
		{"uprobe.multi.s//bin/sh:main", Registers},
		{"ksyscall/execve", SyscallRegisters},
		{"kretsyscall/execve", Result},
		{"uretprobe", Result},
		{"freplace/hook", Parameters},
		{"unknown_thing", NoArguments},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			if got := ArgumentsOf(tt.section); got != tt.want {
				t.Errorf("ArgumentsOf(%q) = %d, want %d", tt.section, got, tt.want)
			}
		})
	}
}

func TestIsStructOps(t *testing.T) {
	tests := []struct {
		section string
		want    bool
	}{
		{"struct_ops/running", true},
		{"struct_ops.s/init", true},
		{"struct_ops.s", true},
		{".struct_ops.link", false},
		{"fentry.s/do_unlinkat", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			if got := IsStructOps(tt.section); got != tt.want {
				t.Errorf("IsStructOps(%q) = %v, want %v", tt.section, got, tt.want)
			}
		})
	}
}
