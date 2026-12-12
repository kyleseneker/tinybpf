package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCamelToSnake(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"TaskStruct", "task_struct"},
		{"Pid", "pid"},
		{"LoginUid", "login_uid"},
		{"CredStruct", "cred_struct"},
		{"pid", "pid"},
		{"A", "a"},
		{"ABCDef", "abc_def"},
		{"PID", "pid"},
		{"RealParentPID", "real_parent_pid"},
		{"LoginUID", "login_uid"},
		{"BpfTaskFromPID", "bpf_task_from_pid"},
		{"SkcV6Daddr", "skc_v6_daddr"},
		{"__data_loc_filename", "__data_loc_filename"},
		{"Exit_Code", "exit_code"},
		{"Bpf_x_y", "bpf_x_y"},
	}
	for _, tt := range tests {
		if got := camelToSnake(tt.in); got != tt.want {
			t.Errorf("camelToSnake(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSanitizeCoreFieldNamesModule(t *testing.T) {
	nestedNames := []string{`name: "sock"`, `name: "__sk_common"`, `name: "sk_mark"`, `name: "skc_daddr"`,
		`name: "skc_dport"`, `name: "skc_v6_daddr"`}
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{
			name: "bpfCore struct, other struct unchanged",
			src:  coreTypedefIR,
			want: []string{`name: "task_struct"`, `name: "pid"`, `name: "tgid"`, `name: "real_parent"`, `name: "main.otherStruct"`},
		},
		{
			name: "named bpfCore struct nested in another",
			src:  strings.NewReplacer("INNER", "%main.bpfCoreSockCommon", "MEMBER", "!28").Replace(nestedCoreIR),
			want: append([]string{`name: "sock_common"`}, nestedNames...),
		},
		{
			name: "anonymous struct nested in a bpfCore struct",
			src:  strings.NewReplacer("INNER", "{ i32, i16, [16 x i8] }", "MEMBER", "!21").Replace(nestedCoreIR),
			want: nestedNames,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			coreTypeMeta(m)
			sanitizeCoreFieldNamesModule(m)
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %s in:\n%s", want, out)
				}
			}
		})
	}
}

func TestKernelTypeName(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"main.bpfCoreTaskStruct", "task_struct"},
		{"main.bpfCoreTaskStruct___old", "task_struct___old"},
		{"main.bpfCore__SkBuff", "__sk_buff"},
		{"example.com/vmlinux.bpfCoreXdpMd", "xdp_md"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := kernelTypeName(tt.name); got != tt.want {
				t.Errorf("kernelTypeName(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}
