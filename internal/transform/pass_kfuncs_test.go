package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestStripKfuncPrefixModule(t *testing.T) {
	const (
		twoPackages = `declare !dbg !10 ptr @"example.com/kfuncs.bpfKfuncBpfTaskFromPid"(i32, ptr)
declare !dbg !11 ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)
`
		prototypes = `
!10 = !DISubprogram(name: "bpf_task_from_pid", file: !18, line: 7, type: !12)
!11 = !DISubprogram(name: "bpf_task_from_pid", file: !19, line: 9, type: !14)
!12 = !DISubroutineType(types: !{!17, !16})
!13 = !{!17, !16}
!14 = distinct !DISubroutineType(types: !13)
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!16 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!17 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !20, size: 64)
!18 = !DIFile(filename: "kfuncs.go", directory: "/src")
!19 = !DIFile(filename: "main.go", directory: "/src")
!20 = !DICompositeType(tag: DW_TAG_structure_type, name: "task_struct", size: 32, elements: !{})
`
	)
	tests := []struct {
		name       string
		ir         string
		want       []string
		wantAbsent []string
		wantErr    string
	}{
		{
			name: "renames a kfunc and strips the context argument",
			ir: "declare !dbg !5 ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr) #0\n\n" +
				"define i32 @prog(ptr %ctx) {\nentry:\n" +
				"  %0 = call ptr @main.bpfKfuncBpfTaskFromPid(i32 42, ptr undef), !dbg !5\n  ret i32 0\n}\n",
			want: []string{`declare !dbg !5 ptr @bpf_task_from_pid(i32) #0 section ".ksyms"`,
				"call ptr @bpf_task_from_pid(i32 42), !dbg !5"},
			wantAbsent: []string{"main.bpfKfunc", "undef"},
		},
		{
			name: "kfunc of another package",
			ir: `declare !dbg !5 ptr @"example.com/kfuncs.bpfKfuncBpfTaskFromPid"(i32, ptr)` + "\n\n" +
				"define i32 @prog(ptr %ctx) {\nentry:\n" +
				`  %0 = call ptr @"example.com/kfuncs.bpfKfuncBpfTaskFromPid"(i32 42, ptr undef)` + "\n  ret i32 0\n}\n",
			want:       []string{`declare !dbg !5 ptr @bpf_task_from_pid(i32) section ".ksyms"`, "call ptr @bpf_task_from_pid(i32 42)"},
			wantAbsent: []string{"bpfKfunc", "undef"},
		},
		{
			name: "kfunc that two packages declare, and one checks for",
			ir: `declare !dbg !5 ptr @"example.com/kfuncs.bpfKfuncBpfTaskFromPid"(i32, ptr)` + "\n" +
				"declare !dbg !5 extern_weak ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)\n\n" +
				"define i32 @prog(ptr %ctx) {\nentry:\n" +
				`  %0 = call ptr @"example.com/kfuncs.bpfKfuncBpfTaskFromPid"(i32 42, ptr undef)` + "\n" +
				"  %1 = icmp ne ptr @main.bpfKfuncBpfTaskFromPid, null\n" +
				"  %2 = call ptr @main.bpfKfuncBpfTaskFromPid(i32 43, ptr undef)\n  ret i32 0\n}\n",
			want: []string{`declare !dbg !5 extern_weak ptr @bpf_task_from_pid(i32) section ".ksyms"`,
				"call ptr @bpf_task_from_pid(i32 42)", "icmp ne ptr @bpf_task_from_pid, null", "call ptr @bpf_task_from_pid(i32 43)"},
			wantAbsent: []string{"bpfKfunc", "undef", `declare !dbg !5 ptr`},
		},
		{
			name:       "kfunc that two packages declare with the same types",
			ir:         twoPackages + prototypes,
			want:       []string{`declare !dbg !10 ptr @bpf_task_from_pid(i32) section ".ksyms"`},
			wantAbsent: []string{"bpfKfunc", "declare !dbg !11"},
		},
		{
			name: "kfunc that two packages declare with other types",
			ir:   twoPackages + strings.Replace(prototypes, "types: !13)", "types: !{!15, !16})", 1),
			wantErr: "kfunc bpf_task_from_pid is declared as struct task_struct * (int32) (kfuncs.go:7) and as void * (int32) " +
				"(main.go:9)",
		},
		{
			name: "kfunc of five parameters",
			ir: "declare !dbg !5 void @main.bpfKfuncScxBpfDsqInsertVtime(ptr, i64, i64, i64, i64, ptr)\n\n" +
				"define i32 @prog(ptr %p) {\nentry:\n" +
				"  call void @main.bpfKfuncScxBpfDsqInsertVtime(ptr %p, i64 1, i64 2, i64 3, i64 4, ptr undef)\n" +
				"  ret i32 0\n}\n",
			want: []string{
				`declare !dbg !5 void @scx_bpf_dsq_insert_vtime(ptr, i64, i64, i64, i64) section ".ksyms"`,
				"call void @scx_bpf_dsq_insert_vtime(ptr %p, i64 1, i64 2, i64 3, i64 4)",
			},
			wantAbsent: []string{"undef"},
		},
		{
			name: "kfunc called twice",
			ir: "declare !dbg !5 void @main.bpfKfuncBpfTaskRelease(ptr, ptr)\n\n" +
				"define i32 @prog(ptr %t) {\nentry:\n  call void @main.bpfKfuncBpfTaskRelease(ptr %t, ptr undef)\n" +
				"  call void @main.bpfKfuncBpfTaskRelease(ptr %t, ptr undef)\n  ret i32 0\n}\n",
			want: []string{`declare !dbg !5 void @bpf_task_release(ptr) section ".ksyms"`,
				"call void @bpf_task_release(ptr %t)\n  call void @bpf_task_release(ptr %t)"},
			wantAbsent: []string{"undef"},
		},
		{
			name: "no kfuncs",
			ir: "declare ptr @main.bpfMapLookupElem(ptr, ptr)\n\n" +
				"define i32 @prog(ptr %p) {\nentry:\n  %0 = call ptr @main.bpfMapLookupElem(ptr %p, ptr undef)\n" +
				"  ret i32 0\n}\n",
			want: []string{"declare ptr @main.bpfMapLookupElem(ptr, ptr)", "call ptr @main.bpfMapLookupElem(ptr %p, ptr undef)"},
		},
		{
			name: "kfunc with the name of another symbol",
			ir: "declare !dbg !5 ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)\n\n" +
				"define ptr @bpf_task_from_pid(i32 %pid) {\nentry:\n  ret ptr null\n}\n\n" +
				"define i32 @prog(ptr %ctx) {\nentry:\n" +
				"  %0 = call ptr @main.bpfKfuncBpfTaskFromPid(i32 42, ptr undef)\n  ret i32 0\n}\n",
			wantErr: "kfunc main.bpfKfuncBpfTaskFromPid and bpf_task_from_pid would both be named bpf_task_from_pid in " +
				"the object",
		},
		{
			name: "kfunc without a prototype",
			ir: "declare ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)\n\n" +
				"define i32 @prog(ptr %ctx) {\nentry:\n" +
				"  %0 = call ptr @main.bpfKfuncBpfTaskFromPid(i32 42, ptr undef)\n  ret i32 0\n}\n",
			wantErr: "kfunc bpfKfuncBpfTaskFromPid has no prototype",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + "\n!5 = !{}\n")
			if err != nil {
				t.Fatal(err)
			}
			if err := stripKfuncPrefixModule(m); (err != nil) != (tt.wantErr != "") ||
				err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("stripKfuncPrefixModule() error = %v, want one containing %q", err, tt.wantErr)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			for _, absent := range tt.wantAbsent {
				if strings.Contains(out, absent) {
					t.Errorf("output has %q:\n%s", absent, out)
				}
			}
		})
	}
}

func TestKernelKfuncName(t *testing.T) {
	tests := []struct {
		goName string
		want   string
	}{
		{"bpfKfuncBpfTaskFromPid", "bpf_task_from_pid"},
		{"bpfKfuncBpfRbtreeAddImpl", "bpf_rbtree_add_impl"},
		{"bpfKfuncScxBpfDsqInsertVtime", "scx_bpf_dsq_insert_vtime"},
	}
	for _, tt := range tests {
		t.Run(tt.goName, func(t *testing.T) {
			if got := kernelKfuncName(tt.goName); got != tt.want {
				t.Errorf("kernelKfuncName(%q) = %q, want %q", tt.goName, got, tt.want)
			}
		})
	}
}
