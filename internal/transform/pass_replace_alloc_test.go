package transform

import (
	"errors"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// allocHeader declares the allocator, for opt, and a variable.
const allocHeader = "@bound = global i64 0\n\ndeclare ptr @runtime.alloc(i64, ptr, ptr)\n\n"

func TestReplaceAllocModule(t *testing.T) {
	// pass returns a loop whose passes, while cond holds, make %p the value of a new int64 of its own, run body, and keep
	// %kept in %last for the next pass; the function then reads %last.
	pass := func(cond, body, kept string) string {
		return "  %n = load i64, ptr @bound, align 8\n  br label %loop\n\nloop:\n  %i = phi i64 [ 0, %entry ], [ %i.next, %body ]\n" +
			"  %last = phi ptr [ @bound, %entry ], [ " + kept + ", %body ]\n  " + cond + "\n  br i1 %more, label %body, label %done\n\n" +
			"body:\n  %i.next = add i64 %i, 1\n  %p = call align 8 ptr @runtime.alloc(i64 8, ptr null, ptr undef)\n" +
			"  store i64 %i, ptr %p, align 8\n" + body + "  br label %loop\n\n" +
			"done:\n  %v = load volatile i64, ptr %last, align 8"
	}
	const (
		alternate = "  %odd = trunc i64 %i to i1\n  %q = select i1 %odd, ptr %p, ptr %last\n"
		four      = "%more = icmp ult i64 %i, 4"
		upToThree = "%m = and i64 %n, 3\n  %more = icmp ult i64 %i, %m"
		unknown   = "%more = icmp ult i64 %i, %n"
	)
	tests := []struct {
		name    string
		body    string
		want    []string
		allocas int // how many the function has, if not 0
	}{
		{name: "loop that keeps one of its passes' memory, unrolled", body: pass(four, alternate, "%q"), allocas: 4},
		{name: "loop that keeps one of at most three passes' memory, unrolled", body: pass(upToThree, alternate, "%q"), allocas: 3},
		{
			name: "loop that keeps its passes' memory and has the only call of a function, unrolled",
			body: pass(four, "  %w = call i64 @weight(i64 %i)\n  store i64 %w, ptr %p, align 8\n"+alternate, "%q"), allocas: 4,
		},
		{name: "loop that keeps only the last pass's memory", body: pass(unknown, "", "%p"), allocas: 1},
		{
			name: "loop that keeps the memory in a variable only for its pass",
			body: "  %box = call align 8 ptr @runtime.alloc(i64 16, ptr null, ptr undef)\n" +
				pass(unknown, "  %f = getelementptr { i64, ptr }, ptr %box, i32 0, i32 1\n  store ptr %p, ptr %f, align 8\n"+
					"  %x = call i64 inttoptr (i64 6 to ptr)(ptr %box, i32 16)\n", "%last"),
			allocas: 2,
		},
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
			name: "an allocation of size zero",
			body: "  %new = call align 1 ptr @runtime.alloc_zero(i64 0, ptr inttoptr (i64 3 to ptr), ptr undef)",
			want: []string{"entry:\n  %new = getelementptr i8, ptr inttoptr (i64 16 to ptr), i64 0\n  ret void"},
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
			m, err := ir.Parse(allocHeader + "define void @f() {\nentry:\n" + tt.body + "\n  ret void\n}\n" +
				"define internal i64 @weight(i64 %i) {\n  %w = mul i64 %i, 3\n  ret i64 %w\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			if err := replaceAllocModule(m, testOpt(t)); err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output does not contain %q:\n%s", want, out)
				}
			}
			if n := strings.Count(out, " = alloca ["); tt.allocas > 0 && n != tt.allocas {
				t.Errorf("the function has %d allocas, want %d:\n%s", n, tt.allocas, out)
			}
			if strings.Contains(out, "call align 8 ptr @runtime.alloc(") {
				t.Errorf("output still allocates:\n%s", out)
			}
		})
	}
}

func TestIsAllocCall(t *testing.T) {
	tests := []struct {
		line string
		want bool
	}{
		{"  %v = call ptr @runtime.alloc(i64 8, ptr null, ptr undef)", true},
		{"  %v = call ptr @runtime.alloc_zero(i64 0, ptr null, ptr undef)", true},
		{"  %v = call ptr @runtime.allocate(i64 8)", false},
		{"  %v = load ptr, ptr @runtime.alloc", false},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			if got := isAllocCall(ir.ParseInstruction(tt.line)); got != tt.want {
				t.Errorf("isAllocCall(%q) = %v, want %v", tt.line, got, tt.want)
			}
		})
	}
}

func TestConstantAllocSize(t *testing.T) {
	tests := []struct {
		line   string
		want   string
		wantOK bool
	}{
		{"  %v = call ptr @runtime.alloc(i64 8, ptr null, ptr undef)", "8", true},
		{"  %v = call ptr @runtime.alloc_zero(i64 0, ptr null, ptr undef)", "0", true},
		{"  %v = call ptr @runtime.alloc(i64 %n, ptr null, ptr undef)", "%n", false},
		{"  %v = call ptr @runtime.alloc(i32 8, ptr null, ptr undef)", "8", false},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			if got, ok := constantAllocSize(ir.ParseInstruction(tt.line)); got != tt.want || ok != tt.wantOK {
				t.Errorf("constantAllocSize(%q) = %q, %v, want %q, %v", tt.line, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestReplaceZeroAllocs(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"a named allocation, with its location", "  %new = call ptr @runtime.alloc_zero(i64 0, ptr null, ptr undef), !dbg !5",
			"  %new = getelementptr i8, ptr inttoptr (i64 16 to ptr), i64 0, !dbg !5\n  ret void"},
		{"an unused allocation", "  call ptr @runtime.alloc_zero(i64 0, ptr null, ptr undef)", "entry:\n  ret void"},
		{"another call", "  %v = call ptr @runtime.alloc(i64 8, ptr null, ptr undef)",
			"  %v = call ptr @runtime.alloc(i64 8, ptr null, ptr undef)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f() {\nentry:\n" + tt.body + "\n  ret void\n}\n!5 = !{}\n")
			if err != nil {
				t.Fatal(err)
			}
			replaceZeroAllocs(m.Functions[0])
			if out := ir.Serialize(m); !strings.Contains(out, tt.want) {
				t.Errorf("output does not contain %q:\n%s", tt.want, out)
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
			name: "two calls without a size produce two errors",
			bodyRaw: []string{
				"entry:",
				"  call void @runtime.alloc(ptr null)",
				"  call void @runtime.alloc(ptr undef)",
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
		{
			name: "loop with no constant bound that keeps an earlier pass's memory",
			bodyRaw: []string{
				"entry:",
				"  br label %loop",
				"loop:",
				"  %i = phi i64 [ 0, %entry ], [ %i.next, %loop ]",
				"  %last = phi ptr [ @bound, %entry ], [ %p, %loop ]",
				"  %p = call align 8 ptr @runtime.alloc(i64 8, ptr null, ptr undef)",
				"  %v = load volatile i64, ptr %last, align 8",
				"  %i.next = add i64 %i, 1",
				"  %more = icmp ult i64 %i.next, %n",
				"  br i1 %more, label %loop, label %done",
				"done:",
				"  ret void",
			},
			wantErrs:  1,
			wantError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(allocHeader + "define void @f(i64 %n) {\n" + strings.Join(tt.bodyRaw, "\n") + "\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			err = replaceAllocModule(m, testOpt(t))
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

// Verify memsetIntrinsicName is accessible from this test file (defined in irutil.go).
func TestMemsetConstants(t *testing.T) {
	if !strings.Contains(memsetDecl, memsetIntrinsicName) {
		t.Error("memsetDecl should contain memsetIntrinsicName")
	}
}
