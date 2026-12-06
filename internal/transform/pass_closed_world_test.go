package transform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// closedWorldMeta is the debug information of the calls in TestUnclaimedCalls's cases: !5 is line 9 of prog.go, and
// !6 line 11.
const closedWorldMeta = `
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}

!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, emissionKind: FullDebug)
!1 = !DIFile(filename: "prog.go", directory: "/src")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DISubroutineType(types: !{})
!4 = distinct !DISubprogram(name: "main.probe", scope: !1, file: !1, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!5 = !DILocation(line: 9, column: 5, scope: !4)
!6 = !DILocation(line: 11, column: 5, scope: !4)
`

func TestClosedWorldModule(t *testing.T) {
	tests := []struct {
		name    string
		ir      string
		wantErr bool
	}{
		{
			name: "every call claimed",
			ir: "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\n\n" +
				"define i32 @probe(ptr %ctx) {\nentry:\n" +
				"  call void @llvm.memset.p0.i64(ptr %ctx, i8 0, i64 8, i1 false)\n  ret i32 0\n}\n",
		},
		{
			name: "unclaimed call",
			ir: "declare i1 @main.bpfCoreFieldExist(ptr)\n\n" +
				"define i32 @probe(ptr %ctx) {\nentry:\n  %0 = call i1 @main.bpfCoreFieldExist(ptr %ctx)\n  ret i32 0\n}\n",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir)
			if err != nil {
				t.Fatal(err)
			}
			err = closedWorldModule(m)
			if !tt.wantErr {
				if err != nil {
					t.Fatalf("closedWorldModule() = %v, want nil", err)
				}
				return
			}
			var errs *diag.Errors
			if !errors.As(err, &errs) {
				t.Fatalf("closedWorldModule() = %v, want diag.Errors", err)
			}
			if errs.Stage != diag.StageTransform || errs.PassName != "closed-world" {
				t.Errorf("stage, pass = %v, %q, want transform, closed-world", errs.Stage, errs.PassName)
			}
			if !strings.Contains(errs.Hint, "bpfKfuncBpfTaskFromPid") {
				t.Errorf("hint = %q", errs.Hint)
			}
		})
	}
}

func TestUnclaimedCalls(t *testing.T) {
	tests := []struct {
		name    string
		ir      string
		removed string // a function earlier passes removed
		want    []string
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
			name: "call in a removed function",
			ir: "declare void @main.missing()\n\n" +
				"define internal void @main.unused() {\nentry:\n  call void @main.missing()\n  ret void\n}\n",
			removed: "main.unused",
		},
		{
			name: "call of a removed function",
			ir: "define i32 @probe(ptr %ctx) {\nentry:\n  call void @main.unused()\n  ret i32 0\n}\n\n" +
				"define internal void @main.unused() {\nentry:\n  ret void\n}\n",
			removed: "main.unused",
			want:    []string{"unused has no body, and is not a BPF helper, a kfunc, or an LLVM intrinsic"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + closedWorldMeta)
			if err != nil {
				t.Fatal(err)
			}
			for _, fn := range m.Functions {
				fn.Removed = fn.Name == tt.removed
			}
			var got []string
			for _, e := range unclaimedCalls(m) {
				got = append(got, e.Error())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("unclaimedCalls() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCalleeName(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		want   string
		wantOK bool
	}{
		{"direct", "  call void @main.f()", "main.f", true},
		{"quoted", "  call void @\"example.com/pkg.f\"(ptr undef)", "example.com/pkg.f", true},
		{"indirect", "  call void %fp()", "", false},
		{"helper by number", "  %0 = call i64 inttoptr (i64 14 to ptr)()", "", false},
		{"not a call", "  %0 = load i32, ptr @main.x, align 4", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @g(ptr %fp) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			ir.EnsureBlocks(m.Functions[0])
			got, ok := calleeName(m.Functions[0].Blocks[0].Instructions[0])
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("calleeName() = %q, %v, want %q, %v", got, ok, tt.want, tt.wantOK)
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
