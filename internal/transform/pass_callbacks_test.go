package transform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCallbacksModule(t *testing.T) {
	const locals = "  %a = alloca [16 x i8], align 8\n"
	tests := []struct {
		name    string
		body    string
		want    string // the call, or "" for an error
		wantErr string
	}{
		{
			name: "function that captures nothing",
			body: "  %0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr undef, ptr nonnull @main.step, i64 0)",
			want: "%0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr nonnull @main.step, ptr null, i64 0)",
		},
		{
			name: "function literal that captures local variables",
			body: locals + "  %0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr nonnull %a, ptr nonnull @main.step, i64 0)",
			want: "%0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr nonnull @main.step, ptr nonnull %a, i64 0)",
		},
		{
			name: "callback after two arguments",
			body: "  %0 = call i64 inttoptr (i64 180 to ptr)(ptr %p, i64 1, ptr poison, ptr @main.step, i64 0)",
			want: "%0 = call i64 inttoptr (i64 180 to ptr)(ptr %p, i64 1, ptr @main.step, ptr null, i64 0)",
		},
		{
			name: "timer's callback, which has no context",
			body: "  %0 = call i64 inttoptr (i64 170 to ptr)(ptr %p, ptr undef, ptr @main.step)",
			want: "%0 = call i64 inttoptr (i64 170 to ptr)(ptr %p, ptr @main.step)",
		},
		{
			name: "one of two functions",
			body: "  %f = select i1 %c, ptr @main.step, ptr @main.other\n" +
				"  %0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr undef, ptr %f, i64 0)",
			want: "%0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr %f, ptr null, i64 0)",
		},
		{
			name: "helper without a callback",
			body: "  %0 = call i64 inttoptr (i64 5 to ptr)()",
			want: "%0 = call i64 inttoptr (i64 5 to ptr)()",
		},
		{
			name:    "timer's callback that captures local variables",
			body:    locals + "  %0 = call i64 inttoptr (i64 170 to ptr)(ptr %p, ptr %a, ptr @main.step), !dbg !11",
			wantErr: "bpf_timer_set_callback is given a callback that uses the program's local variables, which are gone when it runs (probe.go:7)",
		},
		{
			name:    "nil",
			body:    "  %0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr null, ptr null, i64 0), !dbg !11",
			wantErr: "bpf_loop is given nil, not a function, as its callback (probe.go:7)",
		},
		{
			name:    "pointer to a function value",
			body:    locals + "  %0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr undef, ptr %a, i64 0)",
			wantErr: "bpf_loop is given a local variable, not a function, as its callback",
		},
		{
			name:    "timer's callback as one pointer",
			body:    "  %0 = call i64 inttoptr (i64 170 to ptr)(ptr %p, ptr @main.step)",
			wantErr: "bpf_timer_set_callback is not given a Go function as its callback",
		},
		{
			name:    "method of a variable",
			body:    "  %0 = call i64 inttoptr (i64 181 to ptr)(i32 10, ptr @total, ptr @main.step, i64 0)",
			wantErr: "bpf_loop is given a method of variable total, not of a local variable, as its callback",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(mapArgumentsGlobals + "define i32 @prog(ptr %p, i1 %c) !dbg !10 {\nentry:\n" + tt.body +
				"\n  ret i32 0\n}\n" + panicsMetaOnly())
			if err != nil {
				t.Fatal(err)
			}
			err = callbacksModule(m)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("callbacksModule() = %v, want nil", err)
				}
				insts := m.Functions[0].Blocks[0].Instructions
				if got := insts[len(insts)-2].String(); got != tt.want {
					t.Errorf("call = %s, want %s", got, tt.want)
				}
				return
			}
			var errs *diag.Errors
			if !errors.As(err, &errs) {
				t.Fatalf("callbacksModule() = %v, want diag.Errors", err)
			}
			if len(errs.Errs) != 1 || errs.Errs[0].Error() != tt.wantErr {
				t.Errorf("errors = %q, want %q", errs.Errs, tt.wantErr)
			}
			if errs.Stage != diag.StageOpt || !strings.Contains(errs.Hint, "function literal") {
				t.Errorf("stage, hint = %v, %q", errs.Stage, errs.Hint)
			}
		})
	}
}

func TestLowerCallback(t *testing.T) {
	tests := []struct {
		name string
		cb   helperCallback
		args []string
		want []string
	}{
		{"context", helperCallback{arg: 0, context: true}, []string{"ptr undef", "ptr @f", "i64 0"}, []string{"ptr @f", "ptr null", "i64 0"}},
		{"no context", helperCallback{arg: 1}, []string{"ptr %t", "ptr undef", "ptr @f"}, []string{"ptr %t", "ptr @f"}},
		{"unknown context", helperCallback{arg: 0, context: true}, []string{"ptr %x", "ptr @f"}, []string{"ptr @f", "ptr %x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &ir.CallInst{}
			for _, arg := range tt.args {
				call.Args = append(call.Args, ir.ParseOperand(arg))
			}
			if err := lowerCallback(call, tt.cb, nil, nil); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, arg := range call.Args {
				got = append(got, arg.String())
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("arguments = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCaptures(t *testing.T) {
	tests := []struct {
		name    string
		body    string // defines %v
		context string
		want    bool
	}{
		{"undefined", "", "undef", false},
		{"nil", "", "null", false},
		{"local variable", "  %v = alloca i64, align 8", "%v", true},
		{"undefined or a local variable", "  %a = alloca i64, align 8\n  %v = select i1 %c, ptr undef, ptr %a", "%v", true},
		{"neither defined", "  %v = select i1 %c, ptr undef, ptr poison", "%v", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fn := valuesFunc(t, tt.body)
			if got := captures(tt.context, ssaDefs(fn)); got != tt.want {
				t.Errorf("captures(%q) = %v, want %v", tt.context, got, tt.want)
			}
		})
	}
}

func TestOffStack(t *testing.T) {
	tests := []struct {
		name string
		body string // defines %v
		src  string
		want string
	}{
		{"local variable", "  %v = alloca i64, align 8", "%v", ""},
		{"parameter", "", "%p", ""},
		{"load", "  %v = load ptr, ptr %p, align 8", "%v", ""},
		{"nothing captured", "", "undef", ""},
		{"variable", "", "@total", "variable total"},
		{"result of a lookup", "  %v = call ptr inttoptr (i64 1 to ptr)(ptr @counts, ptr %p)", "%v", "what a call returned"},
		{"integer", "  %v = inttoptr i64 7 to ptr", "%v", "an integer"},
		{"constant integer", "", "inttoptr (i64 7 to ptr)", "an integer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, fn := valuesFunc(t, tt.body)
			if got := offStack(tt.src, ssaDefs(fn), m.GlobalsByName()); got != tt.want {
				t.Errorf("offStack(%q) = %q, want %q", tt.src, got, tt.want)
			}
		})
	}
}
