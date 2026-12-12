package tinybpf

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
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
	spec, err := ebpf.LoadCollectionSpec(llvmtest.Object(t, ir.String()))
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

func TestCheckPrograms(t *testing.T) {
	tests := []struct {
		name        string
		programType string
		programs    map[string]string
		want        []string
	}{
		{name: "no type, no programs"},
		{name: "a type, no programs", programType: "xdp"},
		{name: "each section of the type", programType: "kprobe",
			programs: map[string]string{"a": "kprobe/do_sys_openat2", "b": "kprobe/do_unlinkat", "c": ""}},
		{name: "a type tinybpf builds no program of", programType: "bogus",
			programs: map[string]string{"prog": "kprobe/do_sys_openat2"},
			want:     []string{`Config.ProgramType "bogus" is not a BPF program type; the types are ` + knownTypeList()}},
		{name: "a type tinybpf rejects", programType: "iter", want: []string{`Config.ProgramType "iter": ` + iterReason}},
		{name: "every program's error, by name", programType: "xdp",
			programs: map[string]string{"c": "kprobe/x", "b": "xpd", "a": "xdp"},
			want: []string{
				`section "xpd" for program "b" is not the section of a BPF program type; did you mean "xdp"?`,
				`section "kprobe/x" for program "c" is not of Config.ProgramType "xdp"`,
			}},
		{name: "no type match against a type that is wrong", programType: "bogus",
			programs: map[string]string{"prog": "xdp"},
			want:     []string{`Config.ProgramType "bogus" is not a BPF program type; the types are ` + knownTypeList()}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, err := range checkPrograms(tt.programs, tt.programType) {
				got = append(got, err.Error())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("checkPrograms(%v, %q) =\n%q\nwant\n%q", tt.programs, tt.programType, got, tt.want)
			}
		})
	}
}

func TestCheckSection(t *testing.T) {
	tests := []struct {
		name        string
		section     string
		programType string
		wantErr     string
	}{
		{name: "no section", section: ""},
		{name: "no section, of a type", section: "", programType: "xdp"},
		{name: "a kprobe", section: "kprobe/do_sys_openat2"},
		{name: "matching kprobe", section: "kprobe/do_sys_openat2", programType: "kprobe"},
		{name: "matching xdp", section: "xdp", programType: "xdp"},
		{name: "matching tracepoint", section: "tracepoint/syscalls/sys_enter_connect", programType: "tracepoint"},
		{name: "matching cgroup/connect4", section: "cgroup/connect4", programType: "cgroup/connect4"},
		{name: "matching fentry", section: "fentry/do_sys_openat2", programType: "fentry"},
		{name: "matching classifier", section: "classifier/ingress", programType: "classifier"},
		{name: "matching lsm", section: "lsm/bprm_check_security", programType: "lsm"},
		{name: "matching lsm sleepable", section: "lsm.s/bprm_check_security", programType: "lsm.s"},
		{name: "mismatched type", section: "kprobe/do_sys_openat2", programType: "xdp",
			wantErr: `section "kprobe/do_sys_openat2" for program "prog" is not of Config.ProgramType "xdp"`},
		{name: "the program's own name", section: "prog",
			wantErr: `program "prog" is placed in a section of the same name, which llc cannot emit`},
		{name: "iter section rejected", section: "iter/task",
			wantErr: `section "iter/task" for program "prog": ` + iterReason},
		{name: "sleepable iter section rejected", section: "iter.s/task_file",
			wantErr: `section "iter.s/task_file" for program "prog": ` + iterReason},
		{name: "struct_ops section rejected", section: "struct_ops/sched_init",
			wantErr: `section "struct_ops/sched_init" for program "prog": a struct_ops program's section comes from ` +
				"the bpf.StructOps variable that holds it, so it takes no mapping"},
		{name: "sleepable struct_ops section rejected", section: "struct_ops.s/sched_init",
			wantErr: `section "struct_ops.s/sched_init" for program "prog": sleepable struct_ops programs are not supported`},
		{name: "misspelled type", section: "tracepiont/syscalls/sys_enter_write",
			wantErr: `section "tracepiont/syscalls/sys_enter_write" for program "prog" is not the section of a BPF ` +
				`program type; did you mean "tracepoint/syscalls/sys_enter_write"?`},
		{name: "misspelled type of two segments", section: "cgroup/skbb",
			wantErr: `section "cgroup/skbb" for program "prog" is not the section of a BPF program type; did you mean "cgroup/skb"?`},
		{name: "section that names no type", section: "license",
			wantErr: `section "license" for program "prog" is not the section of a BPF program type`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkSection("prog", tt.section, tt.programType)
			got := ""
			if err != nil {
				got = err.Error()
			}
			if tt.wantErr == "" && got != "" || !strings.HasPrefix(got, tt.wantErr) {
				t.Errorf("checkSection(prog, %q, %q) = %q, want %q", tt.section, tt.programType, got, tt.wantErr)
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
