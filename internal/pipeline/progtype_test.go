package pipeline

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// TestKnownProgramTypes checks each program type tinybpf accepts against cilium/ebpf, which generated loaders load
// objects with and which skips a program whose section names no type it knows: a program in the type's section, or in
// a section below it for a type that takes a target, as kprobe/<function> does, must get a type.
func TestKnownProgramTypes(t *testing.T) {
	names := slices.Sorted(maps.Keys(knownProgramTypes))
	var ir strings.Builder
	for i, name := range names {
		fmt.Fprintf(&ir, "define i32 @p%d(ptr %%ctx) section %q {\n  ret i32 0\n}\n", 2*i, name)
		fmt.Fprintf(&ir, "define i32 @p%d(ptr %%ctx) section %q {\n  ret i32 0\n}\n", 2*i+1, name+"/x")
	}
	spec, err := ebpf.LoadCollectionSpec(testutil.LLCObject(t, ir.String()))
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		t.Run(name, func(t *testing.T) {
			exact, below := spec.Programs[fmt.Sprintf("p%d", 2*i)], spec.Programs[fmt.Sprintf("p%d", 2*i+1)]
			if exact.Type == ebpf.UnspecifiedProgram && below.Type == ebpf.UnspecifiedProgram {
				t.Errorf("cilium/ebpf gives sections %s and %s/x no program type", name, name)
			}
		})
	}
}

func TestInferProgramType(t *testing.T) {
	tests := []struct {
		name     string
		sections map[string]string
		want     string
	}{
		{
			"empty sections",
			nil,
			"",
		},
		{
			"single kprobe section",
			map[string]string{"prog": "kprobe/do_sys_openat2"},
			"kprobe",
		},
		{
			"single xdp section",
			map[string]string{"prog": "xdp"},
			"xdp",
		},
		{
			"kprobe pair has no single type",
			map[string]string{
				"entry":  "kprobe/do_sys_openat2",
				"return": "kretprobe/do_sys_openat2",
			},
			"",
		},
		{
			"fentry pair has no single type",
			map[string]string{
				"entry": "fentry/do_unlinkat",
				"exit":  "fexit/do_unlinkat",
			},
			"",
		},
		{
			"multiple kprobe sections agree",
			map[string]string{
				"open":  "kprobe/do_sys_openat2",
				"close": "kprobe/do_sys_close",
			},
			"kprobe",
		},
		{
			"tracepoint section",
			map[string]string{"prog": "tracepoint/syscalls/sys_enter_connect"},
			"tracepoint",
		},
		{
			"lsm section",
			map[string]string{"check": "lsm/bprm_check_security"},
			"lsm",
		},
		{
			"lsm sleepable section",
			map[string]string{"check": "lsm.s/bprm_check_security"},
			"lsm.s",
		},
		{
			"fentry section",
			map[string]string{"trace": "fentry/do_sys_openat2"},
			"fentry",
		},
		{
			"unknown section name returns empty",
			map[string]string{"prog": "custom_section"},
			"",
		},
		{
			"cgroup connect section",
			map[string]string{"check": "cgroup/connect4"},
			"cgroup/connect4",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := InferProgramType(tt.sections); got != tt.want {
				t.Errorf("InferProgramType() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProgramTypeFromSection(t *testing.T) {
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
		{"classifier/ingress", "classifier"},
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
		{"tcx/ingress", "tcx"},
		{"xdp.frags/devmap", "xdp.frags"},
		{"sk_skb/stream_parser", "sk_skb/stream_parser"},
		{"sk_skb", "sk_skb"},
		{"unknown_thing", ""},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			if got := programTypeFromSection(tt.section); got != tt.want {
				t.Errorf("programTypeFromSection(%q) = %q, want %q", tt.section, got, tt.want)
			}
		})
	}
}

func TestValidateProgramType(t *testing.T) {
	tests := []struct {
		name        string
		programType string
		sections    map[string]string
		wantErr     string
	}{
		{"empty type skips type matching", "", map[string]string{"prog": "kprobe/do_sys_openat2"}, ""},
		{"matching kprobe", "kprobe", map[string]string{"prog": "kprobe/do_sys_openat2"}, ""},
		{"matching xdp", "xdp", map[string]string{"prog": "xdp"}, ""},
		{"matching tracepoint", "tracepoint", map[string]string{"prog": "tracepoint/syscalls/sys_enter_connect"}, ""},
		{"matching cgroup/connect4", "cgroup/connect4", map[string]string{"check": "cgroup/connect4"}, ""},
		{"matching fentry", "fentry", map[string]string{"trace": "fentry/do_sys_openat2"}, ""},
		{"matching classifier", "classifier", map[string]string{"cls": "classifier/ingress"}, ""},
		{"matching lsm", "lsm", map[string]string{"check": "lsm/bprm_check_security"}, ""},
		{"matching lsm sleepable", "lsm.s", map[string]string{"check": "lsm.s/bprm_check_security"}, ""},
		{
			"mismatched type", "xdp", map[string]string{"prog": "kprobe/do_sys_openat2"},
			`section "kprobe/do_sys_openat2" for program "prog" does not match --program-type "xdp"`,
		},
		{
			"unknown program type", "bogus", map[string]string{"prog": "kprobe/do_sys_openat2"},
			`unknown --program-type "bogus"; known types: ` + knownTypeList(),
		},
		{"nil sections with valid type", "xdp", nil, ""},
		{"iter program-type rejected", "iter", nil, `--program-type "iter": ` + iterReason},
		{"iter section rejected", "", map[string]string{"prog": "iter/task"}, `section "iter/task" for program "prog": ` + iterReason},
		{
			"sleepable iter section rejected", "", map[string]string{"prog": "iter.s/task_file"},
			`section "iter.s/task_file" for program "prog": ` + iterReason,
		},
		{
			"struct_ops section rejected", "", map[string]string{"sched_init": "struct_ops/sched_init"},
			`section "struct_ops/sched_init" for program "sched_init": a struct_ops program's section comes from ` +
				"the bpf.StructOps variable that holds it, so it takes no mapping",
		},
		{
			"sleepable struct_ops section rejected", "", map[string]string{"sched_init": "struct_ops.s/sched_init"},
			`section "struct_ops.s/sched_init" for program "sched_init": sleepable struct_ops programs are not supported`,
		},
		{
			"misspelled type", "", map[string]string{"prog": "tracepiont/syscalls/sys_enter_write"},
			`section "tracepiont/syscalls/sys_enter_write" for program "prog" is not the section of a BPF program ` +
				`type; did you mean "tracepoint/syscalls/sys_enter_write"?`,
		},
		{
			"misspelled type of two segments", "", map[string]string{"prog": "cgroup/skbb"},
			`section "cgroup/skbb" for program "prog" is not the section of a BPF program type; did you mean "cgroup/skb"?`,
		},
		{
			"section that names no type", "", map[string]string{"prog": "license"},
			`section "license" for program "prog" is not the section of a BPF program type`,
		},
		{
			"first bad section by program name", "", map[string]string{"b": "kprob/x", "a": "xpd"},
			`section "xpd" for program "a" is not the section of a BPF program type; did you mean "xdp"?`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateProgramType(tt.programType, tt.sections)
			got := ""
			if err != nil {
				got = err.Error()
			}
			if got != tt.wantErr {
				t.Errorf("ValidateProgramType(%q, %v) = %q, want %q", tt.programType, tt.sections, got, tt.wantErr)
			}
		})
	}
}

func TestSuggestSection(t *testing.T) {
	tests := []struct {
		section string
		want    string
	}{
		{"kprob/do_unlinkat", `; did you mean "kprobe/do_unlinkat"?`},
		{"kprobe.mutli/do_*", `; did you mean "kprobe.multi/do_*"?`},
		{"fentyr/tcp_connect", `; did you mean "fentry/tcp_connect"?`},
		{"raw_tracepont/sched_switch", `; did you mean "raw_tracepoint/sched_switch"?`},
		{"sk_skbb/stream_parser", `; did you mean "sk_skb/stream_parser"?`},
		{"xx/foo", ""},
		{"license", ""},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			if got := suggestSection(tt.section); got != tt.want {
				t.Errorf("suggestSection(%q) = %q, want %q", tt.section, got, tt.want)
			}
		})
	}
}

func TestEditDistance(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"xdp", "xdp", 0},
		{"", "xdp", 3},
		{"kprob", "kprobe", 1},
		{"xpd", "xdp", 1},
		{"tracepiont", "tracepoint", 1},
		{"tc", "tp", 1},
		{"cgroup", "lsm", 6},
	}
	for _, tt := range tests {
		t.Run(tt.a+"/"+tt.b, func(t *testing.T) {
			if got := editDistance(tt.a, tt.b); got != tt.want {
				t.Errorf("editDistance(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}
