package tinybpf

import (
	"slices"
	"strings"
	"testing"
)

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
		{name: "matching classifier", section: "classifier", programType: "classifier"},
		{name: "a variant of the type", section: "xdp/devmap", programType: "xdp"},
		{name: "matching lsm", section: "lsm/bprm_check_security", programType: "lsm"},
		{name: "matching lsm sleepable", section: "lsm.s/bprm_check_security", programType: "lsm.s"},
		{name: "mismatched type", section: "kprobe/do_sys_openat2", programType: "xdp",
			wantErr: `section "kprobe/do_sys_openat2" for program "prog" is not of Config.ProgramType "xdp"`},
		{name: "the program's own name", section: "prog",
			wantErr: `program "prog" is placed in a section of the same name, which llc cannot emit`},
		{name: "matching iter", section: "iter/task", programType: "iter"},
		{name: "matching iter sleepable", section: "iter.s/task_file", programType: "iter.s"},
		{name: "matching struct_ops", section: "struct_ops/sched_init", programType: "struct_ops"},
		{name: "matching struct_ops sleepable", section: "struct_ops.s/sched_init", programType: "struct_ops.s"},
		{name: "misspelled type", section: "tracepiont/syscalls/sys_enter_write",
			wantErr: `section "tracepiont/syscalls/sys_enter_write" for program "prog" is not the section of a BPF ` +
				`program type; did you mean "tracepoint/syscalls/sys_enter_write"?`},
		{name: "misspelled type of two segments", section: "cgroup/skbb",
			wantErr: `section "cgroup/skbb" for program "prog" is not the section of a BPF program type; did you mean "cgroup/skb"?`},
		{name: "misspelled variant", section: "tcx/ingres",
			wantErr: `section "tcx/ingres" for program "prog" is not the section of a BPF program type; did you mean "tcx/ingress"?`},
		{name: "a target of a type that takes none", section: "socket/http",
			wantErr: `section "socket/http" for program "prog" is not the section of a BPF program type; did you mean "socket"?`},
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
		{"xdp/devmp", `; did you mean "xdp/devmap"?`},
		{"sk_reuseport/migrte", `; did you mean "sk_reuseport/migrate"?`},
		{"tc/filter", `; did you mean "tc"?`},
		{"netkit/pear", `; did you mean "netkit/peer"?`},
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
