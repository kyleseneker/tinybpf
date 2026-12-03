package transform

import (
	"errors"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestReplaceAllocModule(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "keeps the call's alignment",
			body: "  %v = call align 8 ptr @runtime.alloc(i64 8, ptr null, ptr undef)",
			want: []string{
				"entry:\n  %tinybpf.alloca.0 = alloca [8 x i8], align 8\n",
				"  %v = getelementptr inbounds i8, ptr %tinybpf.alloca.0, i64 0\n" +
					"  call void @llvm.memset.p0.i64(ptr align 8 %tinybpf.alloca.0, i8 0, i64 8, i1 false)",
			},
		},
		{
			name: "keeps a smaller alignment",
			body: "  %v = call align 4 dereferenceable(16) ptr @runtime.alloc(i64 16, ptr null, ptr undef)",
			want: []string{
				"  %tinybpf.alloca.0 = alloca [16 x i8], align 4\n",
				"call void @llvm.memset.p0.i64(ptr align 4 %tinybpf.alloca.0, i8 0, i64 16, i1 false)",
			},
		},
		{
			name: "defaults to the largest access size",
			body: "  %v = call ptr @runtime.alloc(i64 8, ptr null, ptr undef)",
			want: []string{"  %tinybpf.alloca.0 = alloca [8 x i8], align 8\n"},
		},
		{
			// Hoisting %2's alloca above %0 and %1 under its own name would break LLVM's numbering of unnamed values.
			name: "numbered values defined after others stay in place",
			body: "  %0 = add i32 1, 2\n  %1 = add i32 %0, 3\n" +
				"  %2 = call align 4 ptr @runtime.alloc(i64 4, ptr null, ptr undef)\n  store i32 %1, ptr %2",
			want: []string{
				"entry:\n  %tinybpf.alloca.0 = alloca [4 x i8], align 4\n  %0 = add i32 1, 2\n  %1 = add i32 %0, 3\n" +
					"  %2 = getelementptr inbounds i8, ptr %tinybpf.alloca.0, i64 0\n",
				"  store i32 %1, ptr %2",
			},
		},
		{
			name: "allocs in different blocks",
			body: "  %a = call align 4 ptr @runtime.alloc(i64 4, ptr null, ptr undef)\n  br label %next\n\nnext:\n" +
				"  %b = call align 8 ptr @runtime.alloc(i64 8, ptr null, ptr undef)",
			want: []string{
				"entry:\n  %tinybpf.alloca.0 = alloca [4 x i8], align 4\n  %tinybpf.alloca.1 = alloca [8 x i8], align 8\n",
				"next:\n  %b = getelementptr inbounds i8, ptr %tinybpf.alloca.1, i64 0\n",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f() {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			if err := replaceAllocModule(m); err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output does not contain %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestReplaceAllocMultiError(t *testing.T) {
	tests := []struct {
		name      string
		bodyRaw   []string
		wantErrs  int
		wantError bool
	}{
		{
			name: "two bad patterns produce two errors",
			bodyRaw: []string{
				"entry:",
				"  call void @runtime.alloc(badpattern1)",
				"  call void @runtime.alloc(badpattern2)",
			},
			wantErrs:  2,
			wantError: true,
		},
		{
			name: "size known only at run time",
			bodyRaw: []string{
				"entry:",
				"  %buf = call align 1 ptr @runtime.alloc(i64 %n, ptr null, ptr undef)",
			},
			wantErrs:  1,
			wantError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{Name: "f", BodyRaw: tt.bodyRaw}
			m := &ir.Module{Functions: []*ir.Function{fn}}
			err := replaceAllocModule(m)
			if !tt.wantError {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			var merr *diag.Errors
			if !errors.As(err, &merr) {
				t.Fatalf("expected *diag.Errors, got %T", err)
			}
			if len(merr.Errs) != tt.wantErrs {
				t.Fatalf("expected %d errors, got %d", tt.wantErrs, len(merr.Errs))
			}
		})
	}
}

func TestHasMemsetDecl(t *testing.T) {
	tests := []struct {
		name string
		m    *ir.Module
		want bool
	}{
		{
			name: "in declares",
			m:    &ir.Module{Declares: []*ir.Declare{{Name: memsetIntrinsicName}}},
			want: true,
		},
		{
			name: "in entries raw",
			m: &ir.Module{Entries: []ir.TopLevelEntry{
				{Kind: ir.TopDeclare, Raw: "declare void @" + memsetIntrinsicName + "(ptr, i8, i64, i1)"},
			}},
			want: true,
		},
		{
			name: "removed declare ignored",
			m:    &ir.Module{Declares: []*ir.Declare{{Name: memsetIntrinsicName, Removed: true}}},
			want: false,
		},
		{
			name: "not present",
			m:    &ir.Module{},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasMemsetDecl(tt.m); got != tt.want {
				t.Errorf("hasMemsetDecl() = %v, want %v", got, tt.want)
			}
		})
	}
}

// Verify memsetIntrinsicName is accessible from this test file (defined in irutil.go).
func TestMemsetConstants(t *testing.T) {
	if !strings.Contains(memsetDecl, memsetIntrinsicName) {
		t.Error("memsetDecl should contain memsetIntrinsicName")
	}
}
