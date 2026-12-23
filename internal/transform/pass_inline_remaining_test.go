package transform

import (
	"errors"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/llvm"
)

func TestInlineRemainingModule(t *testing.T) {
	const (
		prog = "define i32 @prog(ptr %ctx) section \"xdp\" {\nentry:\n  %i = load i32, ptr %ctx, align 4\n" +
			"  %0 = call i32 @main.outer(i32 %i)\n  ret i32 %0\n}\n\n"
		// checked, a function's body, calls panicCallee unless its argument is below 4.
		checked = " section \".text\" {\nentry:\n  %ok = icmp ult i32 %i, 4\n  br i1 %ok, label %in, label %out\n\n" +
			"in:\n  ret i32 %i\n\nout:\n  call void @tinybpf.panic()\n  unreachable\n}\n\n"
	)
	optFails := errors.New("opt failed")
	tests := []struct {
		name     string
		ir       string
		optErr   error
		wantRuns int      // two a round: the build's run of opt, and cleanup's
		want     []string // functions the module still defines
		absent   []string // functions it no longer defines
		wantErr  error
	}{
		{
			name:     "subprogram that can panic",
			ir:       prog + "define internal i32 @main.outer(i32 %i)" + checked,
			wantRuns: 2,
			want:     []string{"@prog("},
			absent:   []string{"@main.outer("},
		},
		{
			name: "subprogram that can panic only once the one it calls is inlined into it",
			ir: prog + "define internal i32 @main.outer(i32 %i) section \".text\" {\nentry:\n" +
				"  %0 = call i32 @main.inner(i32 %i)\n  ret i32 %0\n}\n\ndefine internal i32 @main.inner(i32 %i)" + checked,
			wantRuns: 4,
			want:     []string{"@prog("},
			absent:   []string{"@main.outer(", "@main.inner("},
		},
		{
			name: "function literal that returns several values, marked alwaysinline, whose call opt found late",
			ir: "define i32 @prog(ptr %ctx) section \"xdp\" {\nentry:\n" +
				"  %0 = call { i32, i1 } @\"main.each$1\"(ptr %ctx)\n  %1 = extractvalue { i32, i1 } %0, 0\n  ret i32 %1\n}\n\n" +
				"define internal { i32, i1 } @\"main.each$1\"(ptr %ctx) alwaysinline section \".text\" {\nentry:\n" +
				"  %0 = load i32, ptr %ctx, align 4\n  %1 = insertvalue { i32, i1 } { i32 undef, i1 true }, i32 %0, 0\n" +
				"  ret { i32, i1 } %1\n}\n",
			wantRuns: 2,
			want:     []string{"@prog("},
			absent:   []string{"main.each$1"},
		},
		{
			name: "subprogram that can panic, which more than its calls refers to when opt inlines it",
			ir: "define i32 @prog(ptr %ctx) section \"xdp\" {\nentry:\n  %i = load i32, ptr %ctx, align 4\n" +
				"  %unused = icmp eq ptr @main.outer, null\n  %0 = call i32 @main.outer(i32 %i)\n  ret i32 %0\n}\n\n" +
				"define internal i32 @main.outer(i32 %i)" + checked,
			wantRuns: 2,
			want:     []string{"@prog("},
			absent:   []string{"@main.outer"},
		},
		{
			name: "subprogram that need not be inlined",
			ir:   prog + "define internal i32 @main.outer(i32 %i) section \".text\" {\nentry:\n  ret i32 %i\n}\n",
			want: []string{"@prog(", "@main.outer("},
		},
		{
			name: "subprogram that can panic, marked noinline, which unreachable reports",
			ir:   prog + "define internal i32 @main.outer(i32 %i) noinline" + checked,
			want: []string{"@prog(", "@main.outer("},
		},
		{
			name: "helper's callback that can panic, which the program does not call and unreachable reports",
			ir: "define i32 @prog(ptr %ctx) section \"xdp\" {\nentry:\n" +
				"  %0 = call i64 inttoptr (i64 181 to ptr)(i32 8, ptr @main.outer, ptr null, i64 0)\n  ret i32 0\n}\n\n" +
				"define internal i32 @main.outer(i32 %i)" + checked,
			want: []string{"@prog(", "@main.outer("},
		},
		{
			name: "recursive subprogram that can panic, which opt cannot inline and unreachable reports",
			ir: prog + "define internal i32 @main.outer(i32 %i) section \".text\" {\nentry:\n" +
				"  %ok = icmp ult i32 %i, 4\n  br i1 %ok, label %in, label %out\n\n" +
				"in:\n  %n = add i32 %i, 1\n  %0 = call i32 @main.outer(i32 %n)\n  %1 = add i32 %0, %i\n  ret i32 %1\n\n" +
				"out:\n  call void @tinybpf.panic()\n  unreachable\n}\n",
			wantRuns: 2,
			want:     []string{"@prog(", "@main.outer("},
		},
		{
			name:     "opt fails",
			ir:       prog + "define internal i32 @main.outer(i32 %i)" + checked,
			optErr:   optFails,
			wantRuns: 1,
			wantErr:  optFails,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(panicDeclare + "\n\n" + tt.ir)
			if err != nil {
				t.Fatal(err)
			}
			runs, run := 0, testOpt(t)
			opt := func(text string, args ...string) (string, error) {
				runs++
				if tt.optErr != nil {
					return "", tt.optErr
				}
				return run(text, args...)
			}
			// default<O0> inlines only what is marked alwaysinline, so each run shows what inlineRemainingModule marked.
			// adce then removes what nothing uses, as the build's pipelines do.
			optRuns := llvm.OptRuns("default<O0>,function(adce)", "", nil)
			if err := inlineRemainingModule(m, opt, optRuns); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if runs != tt.wantRuns {
				t.Errorf("opt ran %d times, want %d", runs, tt.wantRuns)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			for _, absent := range tt.absent {
				if strings.Contains(out, absent) {
					t.Errorf("output contains %q:\n%s", absent, out)
				}
			}
		})
	}
}
