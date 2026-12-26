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

// enumMembersIR is TinyGo's output for a bpfCore struct with members of a bpfCore integer type, and a struct of the
// program's with the same members, of which LLVM makes one node.
const enumMembersIR = `%main.bpfCoreScxExitInfo = type { i32, [2 x i32], i32 }
!0 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreScxExitInfo", baseType: !1)
!1 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreScxExitInfo", size: 128, elements: !3)
!2 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.event", size: 128, elements: !3)
!3 = !{!4, !5, !6}
!4 = !DIDerivedType(tag: DW_TAG_member, name: "Kind", baseType: !7, size: 32, align: 32)
!5 = !DIDerivedType(tag: DW_TAG_member, name: "Kinds", baseType: !8, size: 64, align: 32, offset: 32)
!6 = !DIDerivedType(tag: DW_TAG_member, name: "flags", baseType: !9, size: 32, align: 32, offset: 96)
!7 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreScxExitKind", baseType: !9)
!8 = !DICompositeType(tag: DW_TAG_array_type, baseType: !7, size: 64, align: 32, elements: !10)
!9 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!10 = !{!DISubrange(count: 2)}
`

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
		{
			// The struct the program sends has the same members, and keeps its integers.
			name: "members of bpfCore integer types, one an array's",
			src:  enumMembersIR,
			want: []string{
				`!3 = !{!4, !5, !6}`,
				`!4 = !DIDerivedType(tag: DW_TAG_member, name: "Kind", baseType: !7, size: 32, align: 32)`,
				`!5 = !DIDerivedType(tag: DW_TAG_member, name: "Kinds", baseType: !8, size: 64, align: 32, offset: 32)`,
				`!7 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreScxExitKind", baseType: !9)`,
				`!11 = !{}`,
				`!12 = !DICompositeType(tag: DW_TAG_enumeration_type, name: "scx_exit_kind", baseType: !9, size: 32, elements: !11)`,
				`!13 = !DIDerivedType(tag: DW_TAG_member, name: "kind", baseType: !12, size: 32, align: 32)`,
				`!14 = !DICompositeType(tag: DW_TAG_array_type, baseType: !12, size: 64, align: 32, elements: !10)`,
				`!15 = !DIDerivedType(tag: DW_TAG_member, name: "kinds", baseType: !14, size: 64, align: 32, offset: 32)`,
				`!16 = !{!13, !15, !6}`,
				`name: "scx_exit_info", size: 128, elements: !16)`,
				`name: "main.event", size: 128, elements: !3)`,
			},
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

func TestKernelStructName(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"main.bpfCoreTaskStruct", "task_struct"},
		{bpfPackage + ".BpfSockAddr", "bpf_sock_addr"},
		{bpfPackage + ".SkBuff", "__sk_buff"},
		{bpfPackage + ".BpfTimer", "bpf_timer"},
		{bpfPackage + ".PtRegs", ""},
		{"main.SkBuff", ""},
		{"main.event", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := kernelStructName(tt.name); got != tt.want {
				t.Errorf("kernelStructName(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}
