package transform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// closedWorldMeta is the debug information of the calls and variables in the closed-world tests: !5 is line 9 of
// prog.go, !6 line 11, and !7, an integer, !10, a map, !14, an array of maps, and !18, a struct with a map, are variables
// declared on line 12.
const closedWorldMeta = `
!3 = !DISubroutineType(types: !{})
!4 = distinct !DISubprogram(name: "main.probe", scope: !102, file: !102, type: !3, unit: !100, spFlags: DISPFlagDefinition)
!5 = !DILocation(line: 9, column: 5, scope: !4)
!6 = !DILocation(line: 11, column: 5, scope: !4)
!7 = !DIGlobalVariableExpression(var: !8, expr: !DIExpression())
!8 = distinct !DIGlobalVariable(name: "main.x", scope: !102, file: !102, line: 12, type: !9, isLocal: true, isDefinition: true)
!9 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
!10 = !DIGlobalVariableExpression(var: !11, expr: !DIExpression())
!11 = distinct !DIGlobalVariable(name: "main.x", scope: !102, file: !102, line: 12, type: !12, isLocal: true, isDefinition: true)
!12 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.MapDef", baseType: !13)
!13 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !{})
!14 = !DIGlobalVariableExpression(var: !15, expr: !DIExpression())
!15 = distinct !DIGlobalVariable(name: "main.shards", scope: !102, file: !102, line: 12, type: !16, isLocal: true, isDefinition: true)
!16 = !DICompositeType(tag: DW_TAG_array_type, baseType: !12, size: 384, elements: !{!17})
!17 = !DISubrange(count: 2, lowerBound: 0)
!18 = !DIGlobalVariableExpression(var: !19, expr: !DIExpression())
!19 = distinct !DIGlobalVariable(name: "main.stats", scope: !102, file: !102, line: 12, type: !20, isLocal: true, isDefinition: true)
!20 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !{!21})
!21 = !DIDerivedType(tag: DW_TAG_member, name: "counts", baseType: !12, size: 192)
` + debugUnit

func TestClosedWorldModule(t *testing.T) {
	const unclaimedCall = "declare i1 @main.bpfCoreFieldExist(ptr)\n\n" +
		"define i32 @probe(ptr %ctx) {\nentry:\n  %0 = call i1 @main.bpfCoreFieldExist(ptr %ctx)\n  ret i32 0\n}\n"
	tests := []struct {
		name     string
		ir       string
		wantErrs int
		wantHint []string
	}{
		{
			name: "every call claimed",
			ir: "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\n\n" +
				"define i32 @probe(ptr %ctx) {\nentry:\n" +
				"  call void @llvm.memset.p0.i64(ptr %ctx, i8 0, i64 8, i1 false)\n  ret i32 0\n}\n",
		},
		{
			name:     "unclaimed call",
			ir:       unclaimedCall,
			wantErrs: 1,
			wantHint: []string{"bpfKfuncBpfTaskFromPid"},
		},
		{
			name: "helper used as a function value",
			ir: "declare i64 @main.bpfKtimeGetNs(ptr)\n\ndefine i32 @probe(ptr %ctx) {\nentry:\n" +
				"  store ptr @main.bpfKtimeGetNs, ptr %ctx, align 8\n  ret i32 0\n}\n",
			wantErrs: 1,
			wantHint: []string{"func() uint64 { return bpf.KtimeGetNs() }"},
		},
		{
			name: "unclaimed call and helper used as a function value",
			ir: "declare i64 @main.bpfKtimeGetNs(ptr)\n\ndefine void @f(ptr %p) {\nentry:\n" +
				"  store ptr @main.bpfKtimeGetNs, ptr %p, align 8\n  ret void\n}\n\n" + unclaimedCall,
			wantErrs: 2,
			wantHint: []string{"bpfKfuncBpfTaskFromPid", "func() uint64 { return bpf.KtimeGetNs() }"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + closedWorldMeta)
			if err != nil {
				t.Fatal(err)
			}
			err = closedWorldModule(m)
			if tt.wantErrs == 0 {
				if err != nil {
					t.Fatalf("closedWorldModule() = %v, want nil", err)
				}
				return
			}
			var errs *diag.Errors
			if !errors.As(err, &errs) {
				t.Fatalf("closedWorldModule() = %v, want diag.Errors", err)
			}
			if errs.Stage != diag.StageTransform || len(errs.Errs) != tt.wantErrs {
				t.Errorf("stage, errors = %v, %d, want transform, %d", errs.Stage, len(errs.Errs), tt.wantErrs)
			}
			for _, want := range tt.wantHint {
				if !strings.Contains(errs.Hint, want) {
					t.Errorf("hint = %q, want it to contain %q", errs.Hint, want)
				}
			}
		})
	}
}

func TestUnclaimedUses(t *testing.T) {
	tests := []struct {
		name        string
		ir          string
		want        []string
		wantHelpers []string
	}{
		{
			name: "defined function",
			ir: "define i32 @probe(ptr %ctx) {\nentry:\n  %0 = call i32 @main.count(ptr undef)\n  ret i32 %0\n}\n\n" +
				"define internal i32 @main.count(ptr %context) {\nentry:\n  ret i32 1\n}\n",
		},
		{
			name: "helper by number",
			ir:   "define i32 @probe(ptr %ctx) {\nentry:\n  %0 = call i64 inttoptr (i64 14 to ptr)()\n  ret i32 0\n}\n",
		},
		{
			name: "call through a value, with a variable for an argument",
			ir: "@main.x = internal global i32 0, align 4\n\n" +
				"define i32 @probe(ptr %ctx, ptr %fp) {\nentry:\n  %0 = call i32 %fp(ptr @main.x)\n  ret i32 %0\n}\n",
		},
		{
			name: "LLVM intrinsic, panic, and kfunc",
			ir: "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\ndeclare void @tinybpf.panic()\n" +
				"declare ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)\n\n" +
				"define i32 @probe(ptr %ctx) {\nentry:\n" +
				"  call void @llvm.memset.p0.i64(ptr %ctx, i8 0, i64 8, i1 false)\n" +
				"  %0 = call ptr @main.bpfKfuncBpfTaskFromPid(i32 1, ptr undef)\n" +
				"  call void @tinybpf.panic()\n  ret i32 0\n}\n",
		},
		{
			name: "misspelled CO-RE intrinsic, reported once at its first call",
			ir: "declare i1 @main.bpfCoreFieldExist(ptr)\n\n" +
				"define i32 @probe(ptr %ctx) !dbg !4 {\nentry:\n" +
				"  %0 = call i1 @main.bpfCoreFieldExist(ptr %ctx), !dbg !5\n" +
				"  %1 = call i1 @main.bpfCoreFieldExist(ptr %ctx), !dbg !6\n  ret i32 0\n}\n",
			want: []string{"bpfCoreFieldExist has no body, and is not a BPF helper, a kfunc, or an LLVM intrinsic (prog.go:9)"},
		},
		{
			name: "helper of a forked bpf package",
			ir: "declare i64 @\"example.com/fork/bpf.GetCurrentPidTgid\"(ptr)\n\n" +
				"define i32 @probe(ptr %ctx) {\nentry:\n" +
				"  %0 = call i64 @\"example.com/fork/bpf.GetCurrentPidTgid\"(ptr undef)\n  ret i32 0\n}\n",
			want: []string{"example.com/fork/bpf.GetCurrentPidTgid has no body, and is not a BPF helper, a kfunc, or an " +
				"LLVM intrinsic"},
		},
		{
			name: "helper given to a function, and one stored, each reported once",
			ir: "declare i64 @\"github.com/kyleseneker/tinybpf/bpf.KtimeGetNs\"(ptr)\ndeclare i32 @main.bpfGetPrandomU32(ptr)\n\n" +
				"define i32 @probe(ptr %ctx) !dbg !4 {\nentry:\n" +
				"  %0 = call i64 @main.run(ptr undef, ptr @\"github.com/kyleseneker/tinybpf/bpf.KtimeGetNs\"), !dbg !5\n" +
				"  store ptr @main.bpfGetPrandomU32, ptr %ctx, align 8, !dbg !6\n" +
				"  store ptr @main.bpfGetPrandomU32, ptr %ctx, align 8, !dbg !6\n  ret i32 0\n}\n\n" +
				"define internal i64 @main.run(ptr %context, ptr %f) {\nentry:\n  %0 = call i64 %f(ptr %context)\n  ret i64 %0\n}\n",
			wantHelpers: []string{"bpf.KtimeGetNs is used other than by a call (prog.go:9); call it",
				"bpfGetPrandomU32 is used other than by a call (prog.go:11); call it"},
		},
		{
			name: "function without a body used as a value",
			ir: "declare i64 @main.missing(ptr)\n\ndefine i32 @probe(ptr %ctx) !dbg !4 {\nentry:\n" +
				"  store ptr @main.missing, ptr %ctx, align 8, !dbg !5\n  ret i32 0\n}\n",
			want: []string{"missing has no body, and is not a BPF helper, a kfunc, or an LLVM intrinsic (prog.go:9)"},
		},
		{
			name: "kfunc compared with nil, and one given to a function",
			ir: "declare ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)\n\ndefine i32 @probe(ptr %ctx) {\nentry:\n" +
				"  %0 = icmp ne ptr @main.bpfKfuncBpfTaskFromPid, null\n" +
				"  %1 = call i64 @main.run(ptr undef, ptr @main.bpfKfuncBpfTaskFromPid)\n  ret i32 0\n}\n\n" +
				"define internal i64 @main.run(ptr %context, ptr %f) {\nentry:\n  ret i64 0\n}\n",
		},
		{
			name: "helper that only a debug record names",
			ir: "declare i64 @main.bpfKtimeGetNs(ptr)\n\ndefine i32 @probe(ptr %ctx) !dbg !4 {\nentry:\n" +
				"    #dbg_value(ptr @main.bpfKtimeGetNs, !10, !DIExpression(), !5)\n  ret i32 0\n}\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + closedWorldMeta)
			if err != nil {
				t.Fatal(err)
			}
			texts := func(errs []error) []string {
				var s []string
				for _, e := range errs {
					s = append(s, e.Error())
				}
				return s
			}
			unclaimed, helpers := unclaimedUses(m)
			if got := texts(unclaimed); !slices.Equal(got, tt.want) {
				t.Errorf("unclaimedUses() = %q, want %q", got, tt.want)
			}
			if got := texts(helpers); !slices.Equal(got, tt.wantHelpers) {
				t.Errorf("unclaimedUses() helpers = %q, want %q", got, tt.wantHelpers)
			}
		})
	}
}

func TestIsClaimedDeclaration(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"llvm.memcpy.p0.p0.i64", true},
		{"tinybpf.panic", true},
		{"main.bpfKfuncBpfTaskFromPid", true},
		{"example.com/kfuncs.bpfKfuncBpfTaskFromPid", true},
		{"main.bpfCoreFieldExist", false},
		{"main.helper", false},
		{"example.com/fork/bpf.GetCurrentPidTgid", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isClaimedDeclaration(tt.name); got != tt.want {
				t.Errorf("isClaimedDeclaration(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}
