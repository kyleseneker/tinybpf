package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// loopIR returns the module of @f, which makes passes of body, the instructions of a block and any that follow it, the
// last of which branches to %next, and then runs after. It may use %last, a phi of carried, a value of body's, and
// %ps, an array of three addresses.
func loopIR(t *testing.T, body, carried, after string) *ir.Module {
	t.Helper()
	m, err := ir.Parse(`declare ptr @runtime.alloc(i64, ptr, ptr)

declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)

declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)

declare void @llvm.assume(i1)

define internal i64 @main.read(ptr %h) {
entry:
  %0 = load ptr, ptr %h, align 8
  %1 = load i64, ptr %0, align 8
  ret i64 %1
}

define i64 @f(i64 %n) {
entry:
  %ps = alloca [3 x ptr], align 8
  store [3 x ptr] zeroinitializer, ptr %ps, align 8
  br label %loop

loop:
  %last = phi ptr [ null, %entry ], [ ` + carried + `, %next ]
  %i = phi i64 [ 0, %entry ], [ %i.next, %next ]
  %more = icmp ult i64 %i, %n
  br i1 %more, label %body, label %done

body:
` + body + `

next:
  %i.next = add i64 %i, 1
  br label %loop

done:
` + after + `
}
`)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPointerFlowsKeptAllocations(t *testing.T) {
	const (
		p    = "  %p = call ptr @runtime.alloc(i64 8, ptr null, ptr undef)\n"
		next = "  br label %next"
		zero = "  ret i64 0"
	)
	tests := []struct {
		name    string
		body    string
		carried string // the value of %last in the next pass, or null if ""
		after   string
		want    string // the allocations kept
	}{
		{"used in its pass", p + "  store i64 %i, ptr %p, align 8\n  %v = load i64, ptr %p, align 8\n" + next, "", zero, ""},
		{"the last one, used after the loop", p + next, "%p", "  %v = load i64, ptr %last, align 8\n  ret i64 %v", ""},
		{"stored in an array", p + "  %e = getelementptr [3 x ptr], ptr %ps, i64 0, i64 %i\n  store ptr %p, ptr %e, align 8\n" + next, "",
			"  %q = load ptr, ptr %ps, align 8\n  %v = load i64, ptr %q, align 8\n  ret i64 %v", "%p"},
		{"the one before, read", p + "  %v = load i64, ptr %last, align 8\n  store i64 %v, ptr %p, align 8\n" + next, "%p", zero, "%p"},
		{"the one before, read before the pass allocates", "  %v = load i64, ptr %last, align 8\n" + p + next, "%p", zero, ""},
		{"the one before, written", p + "  store i64 1, ptr %last, align 8\n" + next, "%p", zero, "%p"},
		{"the one before, updated atomically", p + "  %v = atomicrmw add ptr %last, i64 1 seq_cst, align 8\n" + next, "%p", zero, "%p"},
		{"the one before, compared to this pass's", p + "  %v = icmp eq ptr %last, %p\n" + next, "%p", zero, "%p"},
		{"the one before, compared to nil", p + "  %v = icmp eq ptr %last, null\n" + next, "%p", zero, ""},
		{"the one before, copied from", p + "  call void @llvm.memcpy.p0.p0.i64(ptr %p, ptr %last, i64 8, i1 false)\n" + next, "%p", zero, "%p"},
		{"the one before, assumed not nil", p + "  call void @llvm.assume(i1 true) [ \"nonnull\"(ptr %last) ]\n" + next, "%p", zero, ""},
		{"the one before, given to a helper", p + "  %v = call i64 inttoptr (i64 6 to ptr)(ptr %last, i32 8)\n" + next, "%p", zero, "%p"},
		{"each holds the one before", "  %p = call ptr @runtime.alloc(i64 16, ptr null, ptr undef)\n" +
			"  %e = getelementptr { i64, ptr }, ptr %p, i32 0, i32 1\n  store ptr %last, ptr %e, align 8\n" + next, "%p",
			"  %e2 = getelementptr { i64, ptr }, ptr %last, i32 0, i32 1\n  %q = load ptr, ptr %e2, align 8\n" +
				"  %v = load i64, ptr %q, align 8\n  ret i64 %v", "%p"},
		{"kept by an allocation that is itself kept", p + "  %h = call ptr @runtime.alloc(i64 16, ptr null, ptr undef)\n" +
			"  store ptr %p, ptr %h, align 8\n  %e = getelementptr i8, ptr %h, i64 8\n  store ptr %last, ptr %e, align 8\n" + next, "%h",
			"  %e2 = getelementptr i8, ptr %last, i64 8\n  %h2 = load ptr, ptr %e2, align 8\n  %q = load ptr, ptr %h2, align 8\n" +
				"  %v = load i64, ptr %q, align 8\n  ret i64 %v", "%h %p"},
		{"kept on one way through the pass", p + "  %c = icmp eq i64 %i, 3\n  br i1 %c, label %match, label %join\n\nmatch:\n" +
			"  br label %join\n\njoin:\n  %best = phi ptr [ %last, %body ], [ %p, %match ]\n" + next, "%best",
			"  %v = load i64, ptr %last, align 8\n  ret i64 %v", "%p"},
		{"stored over the one before", p + "  store ptr %p, ptr %ps, align 8\n  %v = call i64 @main.read(ptr %ps)\n" + next, "", zero, ""},
		{"stored beside the one before", p + "  %e = getelementptr [3 x ptr], ptr %ps, i64 0, i64 %i\n  store ptr %p, ptr %e, align 8\n" +
			"  %v = call i64 @main.read(ptr %ps)\n" + next, "", zero, "%p"},
		{"held by memory zeroed since", "  call void @llvm.memset.p0.i64(ptr %ps, i8 0, i64 24, i1 false)\n" + p +
			"  %e = getelementptr [3 x ptr], ptr %ps, i64 0, i64 %i\n  store ptr %p, ptr %e, align 8\n" +
			"  %v = call i64 @main.read(ptr %ps)\n" + next, "", zero, ""},
		{"held by memory that is zeroed", p + "  call void @llvm.memset.p0.i64(ptr %ps, i8 0, i64 24, i1 false)\n" +
			"  store ptr %p, ptr %ps, align 8\n" + next, "", zero, ""},
		{"held by memory the pass allocated before it", "  %h = call ptr @runtime.alloc(i64 16, ptr null, ptr undef)\n" + p +
			"  store ptr %p, ptr %h, align 8\n  %v = call i64 @main.read(ptr %h)\n" + next, "", zero, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.carried == "" {
				tt.carried = "null"
			}
			m := loopIR(t, tt.body, tt.carried, tt.after)
			if got := newPointerFlows(m).keptAllocations(m.FunctionsByName()["f"], nil).text(); got != tt.want {
				t.Errorf("keptAllocations = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPointerFlowsKeepingLoops(t *testing.T) {
	// inner makes passes of its own in each of the loop's, which carry %best and end at %out.
	const inner = `  br label %inner

inner:
  %best = phi ptr [ %last, %body ], [ %p, %again ]
  %j = phi i64 [ 0, %body ], [ %j.next, %again ]
  %c = icmp ult i64 %j, 3
  br i1 %c, label %pass, label %out

pass:
  %p = call ptr @runtime.alloc(i64 8, ptr null, ptr undef)
`
	tests := []struct {
		name string
		body string // what follows inner, whose passes end at %again
		want string // the headers of the loops
	}{
		{"from one pass of the inner loop to the next", "  %v = icmp eq ptr %best, %p\n  br label %again\n\nagain:\n" +
			"  %j.next = add i64 %j, 1\n  br label %inner\n\nout:\n  br label %next", "inner"},
		{"from one pass of either to the next", "  %e = getelementptr [3 x ptr], ptr %ps, i64 0, i64 %i\n  store ptr %p, ptr %e, align 8\n" +
			"  br label %again\n\nagain:\n  %j.next = add i64 %j, 1\n  br label %inner\n\nout:\n  br label %next", "inner loop"},
		{"from one pass of the outer loop to the next", "  %c2 = icmp eq i64 %j, %i\n  br i1 %c2, label %found, label %again\n\nagain:\n" +
			"  %j.next = add i64 %j, 1\n  br label %inner\n\nfound:\n  %e = getelementptr [3 x ptr], ptr %ps, i64 0, i64 %i\n" +
			"  store ptr %p, ptr %e, align 8\n  br label %out\n\nout:\n  br label %next", "loop"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := loopIR(t, inner+tt.body, "null", "  %q = load ptr, ptr %ps, align 8\n  %r = load i64, ptr %q, align 8\n  ret i64 %r")
			fn := m.FunctionsByName()["f"]
			var got []string
			for _, block := range fn.Blocks {
				if block.Label == "pass" {
					for _, l := range newPointerFlows(m).keepingLoops(fn, "%p", loopsAround(fn, block)) {
						got = append(got, l.header.Label)
					}
				}
			}
			if got := strings.Join(got, " "); got != tt.want {
				t.Errorf("keepingLoops = %q, want %q", got, tt.want)
			}
		})
	}
}
