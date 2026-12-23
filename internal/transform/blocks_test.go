package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestPredecessors(t *testing.T) {
	m, err := ir.Parse(`define i32 @f(i32 %v) {
  switch i32 %v, label %"a b" [
    i32 1, label %c
    i32 2, label %c
  ]
"a b":
  br label %c
c:
  br i1 true, label %c, label %d
d:
  ret i32 0
}
`)
	if err != nil {
		t.Fatal(err)
	}
	fn := m.Functions[0]
	got := make(map[string]string)
	for to, preds := range predecessors(fn) {
		for _, from := range preds {
			got[to.Label] += "[" + from.Label + "]"
		}
	}
	want := map[string]string{`"a b"`: "[]", "c": `[]["a b"][c]`, "d": "[c]"}
	for _, block := range fn.Blocks {
		if got[block.Label] != want[block.Label] {
			t.Errorf("predecessors of %q = %s, want %s", block.Label, got[block.Label], want[block.Label])
		}
	}
}

func TestInsertBetween(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
		want string
	}{
		{
			name: "one way of a branch",
			from: "entry", to: "b",
			want: `define i32 @f(i1 %v) {
entry:
  br i1 %v, label %a, label %tinybpf.edge.3
a:
  br label %b
b:
  %x = phi i32 [ 1, %tinybpf.edge.3 ], [ 2, %a ]
  ret i32 %x
tinybpf.edge.3:
  call void @g(), !dbg !5
  br label %b, !dbg !5
}
`,
		},
		{
			name: "the only way",
			from: "a", to: "b",
			want: `define i32 @f(i1 %v) {
entry:
  br i1 %v, label %a, label %b
a:
  br label %tinybpf.edge.3
b:
  %x = phi i32 [ 1, %entry ], [ 2, %tinybpf.edge.3 ]
  ret i32 %x
tinybpf.edge.3:
  call void @g(), !dbg !5
  br label %b, !dbg !5
}
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(`define i32 @f(i1 %v) {
entry:
  br i1 %v, label %a, label %b
a:
  br label %b
b:
  %x = phi i32 [ 1, %entry ], [ 2, %a ]
  ret i32 %x
}
`)
			if err != nil {
				t.Fatal(err)
			}
			blocks := make(map[string]*ir.BasicBlock)
			for _, block := range m.Functions[0].Blocks {
				blocks[block.Label] = block
			}
			insertBetween(m.Functions[0], blocks[tt.from], blocks[tt.to],
				[]*ir.Instruction{ir.ParseInstruction("  call void @g(), !dbg !5")}, ", !dbg !5")
			want, err := ir.Parse(tt.want)
			if err != nil {
				t.Fatal(err)
			}
			if got := ir.Serialize(m); got != ir.Serialize(want) {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}
