package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestKernelStructsModule(t *testing.T) {
	tests := []struct {
		name   string
		src    string
		want   []string
		absent []string
	}{
		{
			name: "spin lock in a map value",
			src: `!1 = !DIDerivedType(tag: DW_TAG_member, name: "Lock", baseType: !2, size: 32, align: 32)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfSpinLock", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, align: 32, elements: !4)
!4 = !{!5}
!5 = !DIDerivedType(tag: DW_TAG_member, name: "val", baseType: !6, size: 32, align: 32)
!6 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
!7 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !2, size: 64)`,
			want: []string{
				`!1 = !DIDerivedType(tag: DW_TAG_member, name: "Lock", baseType: !3, size: 32, align: 32)`,
				`!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "bpf_spin_lock", baseType: !3)`,
				`!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, align: 32, elements: !4, name: "bpf_spin_lock")`,
				// A pointer to the type, such as a method's receiver, keeps the typedef.
				`!7 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !2, size: 64)`,
			},
		},
		{
			name: "timer in a map value",
			src: `!1 = !DIDerivedType(tag: DW_TAG_member, name: "Timer", baseType: !2, size: 128, align: 64)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfTimer", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{})`,
			want: []string{
				`!1 = !DIDerivedType(tag: DW_TAG_member, name: "Timer", baseType: !3, size: 128, align: 64)`,
				`!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{}, name: "bpf_timer")`,
			},
		},
		{
			name: "work queue and task work in map values",
			src: `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfWq", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{})
!3 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfTaskWork", baseType: !4)
!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !{})`,
			want: []string{
				`!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{}, name: "bpf_wq")`,
				`!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !{}, name: "bpf_task_work")`,
			},
		},
		{
			name: "other bpf package types keep their names",
			src: `!1 = !DIDerivedType(tag: DW_TAG_member, name: "Regs", baseType: !2, size: 64)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.PtRegs", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !{})`,
			want:   []string{`baseType: !2, size: 64)`, `name: "github.com/kyleseneker/tinybpf/bpf.PtRegs"`},
			absent: []string{"bpf_spin_lock"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src + "\n")
			if err != nil {
				t.Fatal(err)
			}
			kernelStructsModule(m)
			out := ir.Serialize(m)
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			for _, a := range tt.absent {
				if strings.Contains(out, a) {
					t.Errorf("unexpected %q in:\n%s", a, out)
				}
			}
		})
	}
}
