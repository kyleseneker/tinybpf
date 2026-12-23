package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestReleaseIteratorsModule(t *testing.T) {
	const (
		num = "declare i32 @bpf_iter_num_new(ptr, i32, i32)\ndeclare ptr @bpf_iter_num_next(ptr)\n" +
			"declare void @bpf_iter_num_destroy(ptr)\n"
		task = "declare i32 @bpf_iter_task_new(ptr, ptr, i32)\ndeclare void @bpf_iter_task_destroy(ptr)\n"
	)
	tests := []struct {
		name     string
		declares string
		body     string
		want     string // the body the stage leaves, or "" if it leaves body
	}{
		{
			name:     "a panic in a loop destroys its iterator",
			declares: num,
			body: `entry:
  %it = alloca [8 x i8], align 8
  %0 = call i32 @bpf_iter_num_new(ptr %it, i32 0, i32 9)
  br label %loop
loop:
  %v = call ptr @bpf_iter_num_next(ptr %it)
  %done = icmp eq ptr %v, null
  br i1 %done, label %exit, label %body
body:
  %i = load i32, ptr %v, align 4
  %ok = icmp ult i32 %i, 4
  br i1 %ok, label %loop, label %throw
throw:
  call void @tinybpf.panic(), !dbg !5
  unreachable
exit:
  call void @bpf_iter_num_destroy(ptr %it)
  ret i32 0`,
			want: `entry:
  %it = alloca [8 x i8], align 8
  %0 = call i32 @bpf_iter_num_new(ptr %it, i32 0, i32 9)
  br label %loop
loop:
  %v = call ptr @bpf_iter_num_next(ptr %it)
  %done = icmp eq ptr %v, null
  br i1 %done, label %exit, label %body
body:
  %i = load i32, ptr %v, align 4
  %ok = icmp ult i32 %i, 4
  br i1 %ok, label %loop, label %throw
throw:
  call void @bpf_iter_num_destroy(ptr %it), !dbg !5
  call void @tinybpf.panic(), !dbg !5
  unreachable
exit:
  call void @bpf_iter_num_destroy(ptr %it)
  ret i32 0`,
		},
		{
			name:     "nested iterators are destroyed innermost first, whatever their types",
			declares: num + task,
			body: `entry:
  %tasks = alloca [24 x i8], align 8
  %it = alloca [8 x i8], align 8
  %0 = call i32 @bpf_iter_task_new(ptr %tasks, ptr null, i32 0)
  %1 = call i32 @bpf_iter_num_new(ptr %it, i32 0, i32 9)
  call void @tinybpf.panic()
  unreachable`,
			want: `entry:
  %tasks = alloca [24 x i8], align 8
  %it = alloca [8 x i8], align 8
  %0 = call i32 @bpf_iter_task_new(ptr %tasks, ptr null, i32 0)
  %1 = call i32 @bpf_iter_num_new(ptr %it, i32 0, i32 9)
  call void @bpf_iter_num_destroy(ptr %it)
  call void @bpf_iter_task_destroy(ptr %tasks)
  call void @tinybpf.panic()
  unreachable`,
		},
		{
			name:     "a panic that checks inside and outside a loop share destroys its iterator on the way from inside",
			declares: num,
			body: `entry:
  %it = alloca [8 x i8], align 8
  br i1 %a, label %loop, label %throw
loop:
  %0 = call i32 @bpf_iter_num_new(ptr %it, i32 0, i32 9)
  switch i32 %b, label %exit [
    i32 1, label %throw
    i32 2, label %throw
  ]
exit:
  call void @bpf_iter_num_destroy(ptr %it)
  br i1 %c, label %done, label %throw
throw:
  %why = phi i32 [ 1, %entry ], [ 2, %exit ]
  call void @tinybpf.panic(), !dbg !5
  unreachable
done:
  ret i32 0`,
			want: `entry:
  %it = alloca [8 x i8], align 8
  br i1 %a, label %loop, label %throw
loop:
  %0 = call i32 @bpf_iter_num_new(ptr %it, i32 0, i32 9)
  switch i32 %b, label %exit [
    i32 1, label %tinybpf.edge.5
    i32 2, label %tinybpf.edge.5
  ]
exit:
  call void @bpf_iter_num_destroy(ptr %it)
  br i1 %c, label %done, label %throw
throw:
  %why = phi i32 [ 1, %entry ], [ 2, %exit ]
  call void @tinybpf.panic(), !dbg !5
  unreachable
done:
  ret i32 0
tinybpf.edge.5:
  call void @bpf_iter_num_destroy(ptr %it), !dbg !5
  br label %throw, !dbg !5`,
		},
		{
			name:     "an iterator in a struct is the one its address leads to",
			declares: num,
			body: `entry:
  %s = alloca [32 x i8], align 8
  %a = getelementptr inbounds i8, ptr %s, i64 8
  %b = getelementptr inbounds i8, ptr %s, i64 16
  %0 = call i32 @bpf_iter_num_new(ptr %a, i32 0, i32 9)
  %1 = call i32 @bpf_iter_num_new(ptr %b, i32 0, i32 9)
  br label %next
next:
  %again = getelementptr inbounds i8, ptr %s, i64 8
  call void @bpf_iter_num_destroy(ptr %again)
  call void @tinybpf.panic()
  unreachable`,
			want: `entry:
  %s = alloca [32 x i8], align 8
  %a = getelementptr inbounds i8, ptr %s, i64 8
  %b = getelementptr inbounds i8, ptr %s, i64 16
  %0 = call i32 @bpf_iter_num_new(ptr %a, i32 0, i32 9)
  %1 = call i32 @bpf_iter_num_new(ptr %b, i32 0, i32 9)
  br label %next
next:
  %again = getelementptr inbounds i8, ptr %s, i64 8
  call void @bpf_iter_num_destroy(ptr %again)
  call void @bpf_iter_num_destroy(ptr %b)
  call void @tinybpf.panic()
  unreachable`,
		},
		{
			name:     "a panic outside a loop is left",
			declares: num,
			body: `entry:
  %it = alloca [8 x i8], align 8
  %0 = call i32 @bpf_iter_num_new(ptr %it, i32 0, i32 9)
  call void @bpf_iter_num_destroy(ptr %it)
  call void @tinybpf.panic()
  unreachable`,
		},
		{
			name:     "an iterator the program cannot destroy is left",
			declares: "declare i32 @bpf_iter_num_new(ptr, i32, i32)\n",
			body: `entry:
  %it = alloca [8 x i8], align 8
  %0 = call i32 @bpf_iter_num_new(ptr %it, i32 0, i32 9)
  call void @tinybpf.panic()
  unreachable`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			module := func(body string) *ir.Module {
				m, err := ir.Parse(tt.declares + panicDeclare + "\n\ndefine i32 @prog(i1 %a, i32 %b, i1 %c) section \"xdp\" {\n" +
					body + "\n}\n")
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			if tt.want == "" {
				tt.want = tt.body
			}
			m := module(tt.body)
			releaseIteratorsModule(m)
			if got, want := ir.Serialize(m), ir.Serialize(module(tt.want)); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
