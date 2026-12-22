package transform

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// kfuncCallbacksIR declares kfuncs as the kfuncs stage leaves them, one with a callback and one without, and a function
// that is no kfunc.
const kfuncCallbacksIR = `
declare !dbg !40 i32 @bpf_wq_set_callback(ptr, ptr, ptr, i32) section ".ksyms"

declare !dbg !47 i32 @bpf_wq_start(ptr, i32) section ".ksyms"

declare !dbg !40 i32 @other(ptr, ptr, ptr, i32)

!40 = !DISubprogram(name: "bpf_wq_set_callback", type: !41)
!41 = !DISubroutineType(types: !42)
!42 = !{!43, !44, !45, !43}
!43 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!44 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!45 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !46, size: 64)
!46 = !DISubroutineType(types: !48)
!47 = !DISubprogram(name: "bpf_wq_start", type: !49)
!48 = !{!43, !44}
!49 = !DISubroutineType(types: !50)
!50 = !{!43, !44, !43}
`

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
			name: "kfunc's callback, which has no context",
			body: "  %0 = call i32 @bpf_wq_set_callback(ptr %p, ptr undef, ptr @main.step, i32 0)",
			want: "%0 = call i32 @bpf_wq_set_callback(ptr %p, ptr @main.step, i32 0)",
		},
		{
			name: "kfunc without a callback",
			body: "  %0 = call i32 @bpf_wq_start(ptr %p, i32 0)",
			want: "%0 = call i32 @bpf_wq_start(ptr %p, i32 0)",
		},
		{
			name: "helper without a callback",
			body: "  %0 = call i64 inttoptr (i64 5 to ptr)()",
			want: "%0 = call i64 inttoptr (i64 5 to ptr)()",
		},
		{
			name:    "timer's callback that captures local variables",
			body:    locals + "  %0 = call i64 inttoptr (i64 170 to ptr)(ptr %p, ptr %a, ptr @main.step), !dbg !11",
			wantErr: "bpf_timer_set_callback is given a callback that uses the program's local variables, which the kernel does not pass it (probe.go:7)",
		},
		{
			name:    "kfunc's callback that captures local variables",
			body:    locals + "  %0 = call i32 @bpf_wq_set_callback(ptr %p, ptr %a, ptr @main.step, i32 0), !dbg !11",
			wantErr: "bpf_wq_set_callback is given a callback that uses the program's local variables, which the kernel does not pass it (probe.go:7)",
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
				"\n  ret i32 0\n}\n" + panicsMetaOnly() + kfuncCallbacksIR)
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

func TestKfuncCallbacks(t *testing.T) {
	m, err := ir.Parse(kfuncCallbacksIR)
	if err != nil {
		t.Fatal(err)
	}
	got := kfuncCallbacks(m)
	if want := (map[string]helperCallback{"bpf_wq_set_callback": {arg: 1}}); !maps.Equal(got, want) {
		t.Errorf("kfuncCallbacks() = %v, want %v", got, want)
	}
	out := ir.Serialize(m)
	for _, want := range []string{
		"@bpf_wq_set_callback(ptr, ptr, i32) section", "@bpf_wq_start(ptr, i32) section", "@other(ptr, ptr, ptr, i32)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("IR lacks %q:\n%s", want, out)
		}
	}
}

func TestFunctionParam(t *testing.T) {
	m, err := ir.Parse(kfuncCallbacksIR)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		sp   string
		want int
	}{
		{"a function after a pointer", "!40", 1},
		{"no function", "!47", -1},
		{"no debug info", "", -1},
		{"not a subprogram", "!43", -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := functionParam(m, tt.sp); got != tt.want {
				t.Errorf("functionParam(%q) = %d, want %d", tt.sp, got, tt.want)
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
