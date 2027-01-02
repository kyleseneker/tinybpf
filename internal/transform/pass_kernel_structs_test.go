package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestKernelStructsModule(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		want    []string
		absent  []string
		wantErr string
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
				`!1 = !DIDerivedType(tag: DW_TAG_member, name: "Lock", baseType: !8, size: 32, align: 32)`,
				`!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "bpf_spin_lock", baseType: !8)`,
				`!8 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, align: 32, elements: !4, name: "bpf_spin_lock")`,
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
				`!1 = !DIDerivedType(tag: DW_TAG_member, name: "Timer", baseType: !4, size: 128, align: 64)`,
				`!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{}, name: "bpf_timer")`,
			},
		},
		{
			name: "work queue and task work in map values",
			src: `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfWq", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{})
!3 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfTaskWork", baseType: !4)
!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !{})`,
			want: []string{
				`!5 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{}, name: "bpf_wq")`,
				`!6 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !{}, name: "bpf_task_work")`,
			},
		},
		{
			name: "a program's context",
			src: `!1 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !2, size: 64)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.SkBuff", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 1536, align: 64, elements: !{})`,
			want: []string{
				`!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "__sk_buff", baseType: !4)`,
				`!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 1536, align: 64, elements: !{}, name: "__sk_buff")`,
			},
		},
		{
			name: "a program's struct with a spin lock's fields is not one",
			src: `!1 = !DIDerivedType(tag: DW_TAG_member, name: "Lock", baseType: !2, size: 32, align: 32)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfSpinLock", baseType: !4)
!3 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.mark", baseType: !4)
!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, align: 32, elements: !{})`,
			want: []string{
				`!1 = !DIDerivedType(tag: DW_TAG_member, name: "Lock", baseType: !5, size: 32, align: 32)`,
				`!3 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.mark", baseType: !4)`,
				`!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, align: 32, elements: !{})`,
				`!5 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, align: 32, elements: !{}, name: "bpf_spin_lock")`,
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
		{
			name: "a kernel pointer in a map value, in an array, and as a map value",
			src: `!1 = !DIDerivedType(tag: DW_TAG_member, name: "Task", baseType: !2, size: 64, align: 64)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Kptr[main.bpfCoreTaskStruct]", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !4)
!4 = !{!5}
!5 = !DIDerivedType(tag: DW_TAG_member, name: "ptr", baseType: !6, size: 64, align: 64)
!6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !7, size: 64, align: 64)
!7 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !8)
!8 = !DICompositeType(tag: DW_TAG_structure_type, name: "task_struct", size: 32, align: 32, elements: !{})
!9 = !DICompositeType(tag: DW_TAG_array_type, baseType: !2, size: 128, elements: !{})
!10 = !DIDerivedType(tag: DW_TAG_member, name: "value", baseType: !11, size: 64)
!11 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !2, size: 64)`,
			want: []string{
				`!1 = !DIDerivedType(tag: DW_TAG_member, name: "Task", baseType: !13, size: 64, align: 64)`,
				`!9 = !DICompositeType(tag: DW_TAG_array_type, baseType: !13, size: 128, elements: !{})`,
				`!13 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !7, size: 64, align: 64, annotations: !16)`,
				`!15 = !{!"btf_type_tag", !"kptr"}`,
				`!16 = !{!15}`,
				// The map's value is the struct, whose pointer is tagged.
				`!11 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !2, size: 64)`,
				`baseType: !12)`,
				`!14 = !DIDerivedType(tag: DW_TAG_member, name: "ptr", baseType: !13, size: 64, align: 64)`,
				// What other types have in common with it is as it was.
				`!5 = !DIDerivedType(tag: DW_TAG_member, name: "ptr", baseType: !6, size: 64, align: 64)`,
				`!6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !7, size: 64, align: 64)`,
			},
		},
		{
			name: "a timer in a struct in an array in a map value",
			src: `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.value", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 256, align: 64, elements: !3)
!3 = !{!4, !11}
!4 = !DIDerivedType(tag: DW_TAG_member, name: "Slots", baseType: !5, size: 256, align: 64)
!5 = !DICompositeType(tag: DW_TAG_array_type, baseType: !6, size: 256, elements: !{})
!6 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.slot", baseType: !7)
!7 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !8)
!8 = !{!9}
!9 = !DIDerivedType(tag: DW_TAG_member, name: "Timer", baseType: !10, size: 128, align: 64)
!10 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfTimer", baseType: !12)
!11 = !DIDerivedType(tag: DW_TAG_member, name: "Other", baseType: !13, size: 64, align: 64)
!12 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{})
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.other", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !15)
!15 = !{!16}
!16 = !DIDerivedType(tag: DW_TAG_member, name: "Next", baseType: !17, size: 64, align: 64)
!17 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64)`,
			want: []string{
				`!5 = !DICompositeType(tag: DW_TAG_array_type, baseType: !7, size: 256, elements: !{})`,
				`!9 = !DIDerivedType(tag: DW_TAG_member, name: "Timer", baseType: !18, size: 128, align: 64)`,
				`!18 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{}, name: "bpf_timer")`,
				// The struct's own typedef is as it was, for the types that point to it.
				`!6 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.slot", baseType: !7)`,
				// A struct that only points to one keeps its typedef.
				`!11 = !DIDerivedType(tag: DW_TAG_member, name: "Other", baseType: !13, size: 64, align: 64)`,
				`!17 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64)`,
			},
		},
		{
			name: "a timer in an array of a type with a name",
			src: `!1 = !DIDerivedType(tag: DW_TAG_member, name: "Slots", baseType: !2, size: 256, align: 64)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.slots", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 256, elements: !{})
!4 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.BpfTimer", baseType: !5)
!5 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{})`,
			want: []string{
				`!1 = !DIDerivedType(tag: DW_TAG_member, name: "Slots", baseType: !3, size: 256, align: 64)`,
				`!3 = !DICompositeType(tag: DW_TAG_array_type, baseType: !6, size: 256, elements: !{})`,
				`!6 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !{}, name: "bpf_timer")`,
			},
		},
		{
			name: "a kernel pointer to a program's struct",
			src: `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Kptr[main.stats]", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !3)
!3 = !{!4}
!4 = !DIDerivedType(tag: DW_TAG_member, name: "ptr", baseType: !5, size: 64, align: 64)
!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64, align: 64)
!6 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.stats", baseType: !7)
!7 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, align: 32, elements: !{})`,
			wantErr: "bpf.Kptr[main.stats] is of a type that is not a kernel struct",
		},
		{
			name: "a kernel pointer to a kernel enum",
			src: `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Kptr[main.bpfCoreCgroupSubsysID]", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !3)
!3 = !{!4}
!4 = !DIDerivedType(tag: DW_TAG_member, name: "ptr", baseType: !5, size: 64, align: 64)
!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64, align: 64)
!6 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreCgroupSubsysID", baseType: !7)
!7 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)`,
			wantErr: "bpf.Kptr[main.bpfCoreCgroupSubsysID] is of a type that is not a kernel struct",
		},
		{
			name: "a kernel pointer to an array",
			src: `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Kptr[main.bpfCoreWords]", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, align: 64, elements: !3)
!3 = !{!4}
!4 = !DIDerivedType(tag: DW_TAG_member, name: "ptr", baseType: !5, size: 64, align: 64)
!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64, align: 64)
!6 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreWords", baseType: !7)
!7 = !DICompositeType(tag: DW_TAG_array_type, baseType: !8, size: 128, elements: !{})
!8 = !DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)`,
			wantErr: "bpf.Kptr[main.bpfCoreWords] is of a type that is not a kernel struct",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src + "\n")
			if err != nil {
				t.Fatal(err)
			}
			err = kernelStructsModule(m)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("kernelStructsModule() = %v, want %q", err, tt.wantErr)
			}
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
