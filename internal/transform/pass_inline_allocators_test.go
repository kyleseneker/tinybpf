package transform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// allocatorsIR is a module of a program that calls @main.new, a function that returns the address of memory it
// allocates, with ATTRS, and what follows it.
const allocatorsIR = `@fn = internal constant ptr @main.new

declare ptr @runtime.alloc(i64, ptr, ptr)

define i32 @prog(ptr %ctx) section "xdp" {
entry:
  %p = call ptr @main.new(i32 7, ptr undef)
  %v = load i32, ptr %p, align 4
  ret i32 %v
}

define internal ptr @main.new(i32 %x, ptr %context) ATTRS section ".text" {
entry:
  %n = call align 4 ptr @runtime.alloc(i64 4, ptr null, ptr undef)
  store i32 %x, ptr %n, align 4
  ret ptr %n
}
`

func TestInlineAllocatorsModule(t *testing.T) {
	const (
		header = "declare ptr @runtime.alloc(i64, ptr, ptr)\n\n"
		// adder returns a function literal that uses its parameter, as { context, function }.
		adder = `define internal { ptr, ptr } @main.adder(i32 %n, ptr %context) section ".text" {
entry:
  %n.box = call align 4 ptr @runtime.alloc(i64 4, ptr null, ptr undef)
  store i32 %n, ptr %n.box, align 4
  %0 = insertvalue { ptr, ptr } undef, ptr %n.box, 0
  %1 = insertvalue { ptr, ptr } %0, ptr @"main.adder$1", 1
  ret { ptr, ptr } %1
}

`
		literal = `define internal i32 @"main.adder$1"(i32 %v, ptr %context) section ".text" {
entry:
  %n = load i32, ptr %context, align 4
  %0 = add i32 %n, %v
  ret i32 %0
}

`
		callback = `define i32 @prog(ptr %ctx) section "xdp" {
entry:
  %last = alloca ptr, align 8
  %0 = call i64 inttoptr (i64 181 to ptr)(i32 3, ptr @"main.prog$1", ptr %last, i64 0)
  ret i32 0
}

define internal i64 @"main.prog$1"(i64 %i, ptr %context) section ".text" {
entry:
  %n = call align 8 ptr @runtime.alloc(i64 8, ptr null, ptr undef)
`
	)
	optFails := errors.New("opt failed")
	tests := []struct {
		name         string
		ir           string
		optErr       error
		wantRuns     int
		want, absent []string
		wantErr      string
	}{
		{
			name:     "function that returns the address of its memory",
			ir:       allocatorsIR,
			wantRuns: 1,
			want:     []string{"@runtime.alloc(i64 4", "store i32 7, ptr %n.i"},
			absent:   []string{"call ptr @main.new"},
		},
		{
			name: "function that calls one and returns what it returns",
			ir: header + "define i32 @prog(ptr %ctx) section \"xdp\" {\nentry:\n  %p = call ptr @main.make(ptr undef)\n" +
				"  %v = load i32, ptr %p, align 4\n  ret i32 %v\n}\n\ndefine internal ptr @main.make(ptr %context) section \".text\" {\n" +
				"entry:\n  %p = call ptr @main.new(i32 7, ptr undef)\n  ret ptr %p\n}\n\n" +
				"define internal ptr @main.new(i32 %x, ptr %context) section \".text\" {\nentry:\n" +
				"  %n = call align 4 ptr @runtime.alloc(i64 4, ptr null, ptr undef)\n  store i32 %x, ptr %n, align 4\n  ret ptr %n\n}\n",
			wantRuns: 2,
			want:     []string{"@runtime.alloc(i64 4", "store i32 7"},
			absent:   []string{"@main.make", "@main.new"},
		},
		{
			name: "function that returns a function literal, whose call names it once inlined",
			ir: header + `define i32 @prog(ptr %ctx) section "xdp" {
entry:
  %f = call { ptr, ptr } @main.adder(i32 5, ptr undef)
  %f.context = extractvalue { ptr, ptr } %f, 0
  %f.funcptr = extractvalue { ptr, ptr } %f, 1
  %v = call i32 %f.funcptr(i32 2, ptr %f.context)
  ret i32 %v
}

` + adder + literal,
			wantRuns: 1,
			want:     []string{"store i32 5, ptr %n.box.i"},
			absent:   []string{"@main.adder("},
		},
		{
			name: "function whose memory no function uses after it",
			ir: header + "define i32 @prog(ptr %ctx) section \"xdp\" {\nentry:\n  %v = call i32 @main.sum(ptr undef)\n  ret i32 %v\n}\n\n" +
				"define internal i32 @main.sum(ptr %context) section \".text\" {\nentry:\n" +
				"  %n = call align 4 ptr @runtime.alloc(i64 4, ptr null, ptr undef)\n  %v = load i32, ptr %n, align 4\n  ret i32 %v\n}\n",
			want: []string{"call i32 @main.sum"},
		},
		{
			name:     "noinline",
			ir:       strings.Replace(allocatorsIR, "ATTRS", "noinline", 1),
			wantRuns: 2,
			want:     []string{"call ptr @main.new"},
			wantErr:  "function main.new returns or stores the address of memory it allocates, which does not outlive it",
		},
		{
			name:     "helper's callback that stores it in its caller's",
			ir:       header + callback + "  store ptr %n, ptr %context, align 8\n  ret i64 0\n}\n",
			wantRuns: 2,
			wantErr:  "function main.prog$1 returns or stores the address of memory it allocates, which does not outlive it",
		},
		{
			name:     "helper's callback that gives it to a function it cannot see",
			ir:       header + callback + "  %fn = load ptr, ptr %context, align 8\n  call void %fn(ptr %n)\n  ret i64 0\n}\n",
			wantRuns: 2,
			want:     []string{"call void %fn(ptr %n)"},
		},
		{name: "opt fails", ir: allocatorsIR, optErr: optFails, wantRuns: 1, wantErr: "opt failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(strings.Replace(tt.ir, "ATTRS ", "", 1))
			if err != nil {
				t.Fatal(err)
			}
			runs, opt := 0, testOpt(t)
			err = inlineAllocatorsModule(m, func(in string, args ...string) (string, error) {
				runs++
				if tt.optErr != nil {
					return "", tt.optErr
				}
				return opt(in, args...)
			})
			if got := errText(err); (tt.wantErr == "") != (got == "") || !strings.Contains(got, tt.wantErr) {
				t.Fatalf("err = %q, want %q", got, tt.wantErr)
			}
			if runs != tt.wantRuns {
				t.Errorf("ran opt %d times, want %d", runs, tt.wantRuns)
			}
			requireText(t, ir.Serialize(m), tt.want, tt.absent)
		})
	}
}

// errText returns err's text, or "" for nil.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestOutlivingAllocations(t *testing.T) {
	const alloc = " {\nentry:\n  %n = alloca i32, align 4\n  ret ptr %n\n}\n\n"
	m, err := ir.Parse("@fn = internal constant ptr @main.unused\n\ndefine ptr @prog(ptr %ctx) section \"xdp\"" + `{
entry:
  %n = alloca i32, align 4
  %0 = call ptr @main.new(ptr undef)
  %1 = call ptr @hook(ptr %ctx)
  %2 = call i32 @main.sum(ptr undef)
  ret ptr %n
}

` + "define weak ptr @hook(ptr %ctx) section \".text\"" + alloc +
		"define internal ptr @main.new(ptr %context) section \".text\"" + alloc +
		"define internal ptr @main.unused(ptr %context) section \".text\"" + alloc +
		"define internal i32 @main.sum(ptr %context) section \".text\" {\nentry:\n  %n = alloca i32, align 4\n  ret i32 0\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for fn, a := range outlivingAllocations(m) {
		got = append(got, fn.Name+" "+a.inst.SSAName)
	}
	if want := []string{"main.new %n"}; !slices.Equal(got, want) {
		t.Errorf("outlivingAllocations = %q, want %q", got, want)
	}
}

func TestOutlivingAllocationOf(t *testing.T) {
	const allocs = "  %a = alloca ptr, align 8\n  %b = alloca ptr, align 8\n"
	tests := []struct {
		name, body  string
		want        string // the allocation, or "" for none
		wantCertain bool
	}{
		{"none", allocs + "  store ptr %a, ptr %b, align 8\n  ret ptr null", "", false},
		{"returned", allocs + "  ret ptr %b", "%b", true},
		{"returned by another it holds", allocs + "  store ptr %a, ptr %b, align 8\n  ret ptr %b", "%a", true},
		{"stored in a parameter's memory", allocs + "  store ptr %b, ptr %p, align 8\n  ret ptr null", "%b", true},
		{"stored in a variable", allocs + "  call void @publish(ptr %a)\n  ret ptr null", "%a", true},
		{"given to a function it cannot see", allocs + "  %fn = load ptr, ptr %q, align 8\n  call void %fn(ptr %b)\n" +
			"  ret ptr null", "%b", false},
		{"given to one, before another returned", allocs + "  %fn = load ptr, ptr @total, align 8\n  call void %fn(ptr %a)\n" +
			"  ret ptr %b", "%b", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := pointerFlowModule(t, tt.body)
			fn := m.FunctionsByName()["f"]
			a, got := outlivingAllocationOf(fn, newPointerFlows(m).of("f")), ""
			if a.inst != nil {
				got = a.inst.SSAName
			}
			if got != tt.want || a.certain != tt.wantCertain {
				t.Errorf("outlivingAllocationOf = %q, certain %t, want %q, %t", got, a.certain, tt.want, tt.wantCertain)
			}
		})
	}
}

func TestOutlivingErrors(t *testing.T) {
	m, err := ir.Parse(strings.Replace(allocatorsIR, "ATTRS ", "", 1))
	if err != nil {
		t.Fatal(err)
	}
	fn := m.FunctionsByName()["main.new"]
	inst := fn.Blocks[0].Instructions[0]
	if err := outlivingErrors(m, map[*ir.Function]outlivingAllocation{fn: {inst, false}}); err != nil {
		t.Errorf("outlivingErrors for an allocation that may outlive its function = %v, want nil", err)
	}
	want := "function main.new returns or stores the address of memory it allocates, which does not outlive it"
	if got := errText(outlivingErrors(m, map[*ir.Function]outlivingAllocation{fn: {inst, true}})); !strings.Contains(got, want) {
		t.Errorf("outlivingErrors = %q, want %q", got, want)
	}
}
