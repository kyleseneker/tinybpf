package transform

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// pointerFlowModule returns the module that body, the entry block's instructions of @f and what follows, makes with the
// functions a flow's calls may name.
func pointerFlowModule(t *testing.T, body string) *ir.Module {
	t.Helper()
	m, err := ir.Parse(`%main.holder = type { ptr, i64 }
%main.stat = type { i64, [2 x i32] }
@total = global i64 0
@"main$fn" = internal constant { ptr, ptr } { ptr undef, ptr @keep }

declare ptr @runtime.alloc(i64, ptr, ptr)

declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)

declare ptr @llvm.preserve.struct.access.index.p0.p0(ptr, i32, i32)

declare ptr @main.bpfMapLookupElem(ptr, ptr, ptr)

define internal ptr @same(ptr %x, ptr %context) {
entry:
  %y = getelementptr i8, ptr %x, i64 8
  ret ptr %y
}

define internal void @keep(ptr %h, ptr %x) {
entry:
  store ptr %x, ptr %h, align 8
  ret void
}

define internal void @publish(ptr %x) {
entry:
  %box = alloca ptr, align 8
  store ptr %x, ptr %box, align 8
  %y = load ptr, ptr %box, align 8
  store ptr %y, ptr @total, align 8
  ret void
}

define internal ptr @counter() {
entry:
  ret ptr @total
}

define internal ptr @again(ptr %x) {
entry:
  %0 = call ptr @again(ptr %x)
  ret ptr %0
}

define internal ptr @f(ptr %p, ptr %q, i1 %c) {
entry:
` + body + "\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// text returns s's objects in order, as "%a %b".
func (s objectSet) text() string {
	return strings.Join(slices.Sorted(maps.Keys(s)), " ")
}

func TestObjectSetAdd(t *testing.T) {
	s := objectSet{"%a": true}
	if s.add(objectSet{"%a": true}) {
		t.Error("add of an object the set has reports that it grew")
	}
	if !s.add(objectSet{"%a": true, "%b": true}) || s.text() != "%a %b" {
		t.Errorf("add of another object leaves %q, want %q", s.text(), "%a %b")
	}
}

func TestPointerFlowsOf(t *testing.T) {
	const alloc = "  %a = call ptr @runtime.alloc(i64 16, ptr null, ptr undef)\n"
	tests := []struct {
		name   string
		body   string
		points map[string]string // the objects some values may point into
		holds  map[string]string // the objects some objects may hold pointers into
	}{
		{"allocations", alloc + "  %b = alloca i64, align 8\n  ret ptr null", map[string]string{"%a": "%a", "%b": "%b"},
			map[string]string{"%a": "", resultObject: ""}},
		{"parameter, and what it holds", "  %v = load ptr, ptr %p, align 8\n  ret ptr %v", map[string]string{"%v": "%p"},
			map[string]string{"%p": "%p", resultObject: "%p"}},
		{"variable", "  %v = load ptr, ptr @total, align 8\n  ret ptr @total", map[string]string{"%v": "outside"},
			map[string]string{resultObject: "outside"}},
		{"address in a block before the one that stores it", alloc + "  br label %two\n\none:\n  %v = load ptr, ptr %p, align 8\n" +
			"  ret ptr %v\n\ntwo:\n  store ptr %a, ptr %p, align 8\n  br label %one", map[string]string{"%v": "%a %p"},
			map[string]string{"%p": "%a %p"}},
		{"address computed from others", alloc + "  %g = getelementptr i8, ptr %a, i64 8\n  %v = select i1 %c, ptr %g, ptr %p\n" +
			"  %i = ptrtoint ptr %v to i64\n  %eq = icmp eq ptr %v, null\n  ret ptr null",
			map[string]string{"%v": "%a %p", "%i": "%a %p", "%eq": ""}, nil},
		{"struct returned with an address in it", alloc + "  %v = insertvalue { ptr, i64 } undef, ptr %a, 0\n  ret { ptr, i64 } %v", nil,
			map[string]string{resultObject: "%a"}},
		{"integer beside an address", alloc + "  store ptr %p, ptr %a, align 8\n  %n = load i64, ptr %a, align 8\n" +
			"  store i64 %n, ptr %q, align 8\n  ret i64 %n", map[string]string{"%n": ""},
			map[string]string{"%a": "%p", "%q": "%q", resultObject: ""}},
		{"struct with no pointer in it", alloc + "  %v = load %main.stat, ptr %a, align 8\n  store %main.stat %v, ptr %p, align 8\n" +
			"  %w = load %main.holder, ptr %p, align 8\n  ret %main.holder %w", map[string]string{"%v": "", "%w": "%p"},
			map[string]string{"%p": "%p"}},
		{"copy", alloc + "  store ptr %p, ptr %a, align 8\n  call void @llvm.memcpy.p0.p0.i64(ptr %q, ptr %a, i64 16, i1 false)\n" +
			"  ret ptr null", nil, map[string]string{"%q": "%p %q"}},
		{"intrinsic", alloc + "  %v = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr %a, i32 0, i32 1)\n  ret ptr %v",
			map[string]string{"%v": "%a"}, map[string]string{resultObject: "%a"}},
		{"helper", alloc + "  %v = call ptr @main.bpfMapLookupElem(ptr @total, ptr %a, ptr undef)\n  ret ptr %v",
			map[string]string{"%v": "outside"}, map[string]string{outsideObject: "outside", "%a": ""}},
		{"helper by its number", alloc + "  %v = call i64 inttoptr (i64 113 to ptr)(ptr %a, i32 8, ptr %p)\n  ret ptr null", nil,
			map[string]string{unknownObject: "", "%a": ""}},
		{"function that returns its argument", alloc + "  %v = call ptr @same(ptr %a, ptr undef)\n  ret ptr %v",
			map[string]string{"%v": "%a"}, nil},
		{"function that returns a variable's address", "  %v = call ptr @counter()\n  ret ptr %v", map[string]string{"%v": "outside"}, nil},
		{"function that stores an argument in another", alloc + "  call void @keep(ptr %p, ptr %a)\n  ret ptr null", nil,
			map[string]string{"%p": "%a %p", "%a": "%a"}},
		{"function that stores its argument in a variable", alloc + "  call void @publish(ptr %a)\n  ret ptr null", nil,
			map[string]string{outsideObject: "%a outside"}},
		{"function called through a value", alloc + "  %b = alloca ptr, align 8\n  store ptr %a, ptr %b, align 8\n" +
			"  %fn = load ptr, ptr %q, align 8\n  %v = call ptr %fn(ptr %b, ptr %p)\n  ret ptr null",
			map[string]string{"%v": "%a %b %p outside"}, map[string]string{unknownObject: "%a %b %p", "%p": "%a %b %p"}},
		{"function that calls itself", alloc + "  %v = call ptr @f(ptr %a, ptr null, i1 true)\n  ret ptr %v", nil,
			map[string]string{unknownObject: "%a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flows := newPointerFlows(pointerFlowModule(t, tt.body))
			flow := flows.of("f")
			for v, want := range tt.points {
				if got := flow.points[v].text(); got != want {
					t.Errorf("%s points into %q, want %q", v, got, want)
				}
			}
			for obj, want := range tt.holds {
				if got := flow.holds[obj].text(); got != want {
					t.Errorf("%s holds pointers into %q, want %q", obj, got, want)
				}
			}
			if flows.of("f") != flow {
				t.Error("of computes the flow again")
			}
		})
	}
	t.Run("functions without one", func(t *testing.T) {
		flows := newPointerFlows(pointerFlowModule(t, "  ret ptr null"))
		if flow := flows.of("main.bpfMapLookupElem"); flow != nil {
			t.Errorf("of a function the module only declares = %v, want nil", flow)
		}
		if flow := flows.of("again"); flow == nil || flow.holds[unknownObject].text() != "%x" {
			t.Errorf("of a function that calls itself = %v, want one that gives %%x to a function it cannot see", flow)
		}
	})
}

func TestPointerFlowPointees(t *testing.T) {
	f := &pointerFlow{points: map[string]objectSet{"%v": {"%a": true}}}
	for operand, want := range map[string]string{
		"ptr %v": "%a", "ptr %w": "", "ptr @total": "outside", "ptr null": "", "i64 8": "",
		"ptr getelementptr (i8, ptr @total, i64 8)": "outside",
	} {
		if got := f.pointees(ir.ParseOperand(operand)).text(); got != want {
			t.Errorf("pointees(%s) = %q, want %q", operand, got, want)
		}
	}
}

func TestPointerFlowReach(t *testing.T) {
	f := &pointerFlow{holds: map[string]objectSet{"%a": {"%b": true}, "%b": {"%c": true, "%a": true}, "%d": {"%a": true}}}
	for from, want := range map[string]string{"%a": "%a %b %c", "%c": "%c", "%d": "%a %b %c %d"} {
		if got := f.reach(objectSet{from: true}).text(); got != want {
			t.Errorf("reach(%s) = %q, want %q", from, got, want)
		}
	}
}

func TestIsAllocation(t *testing.T) {
	for line, want := range map[string]bool{
		"  %a = alloca i64, align 8":                                      true,
		"  %a = call ptr @runtime.alloc(i64 8, ptr null, ptr undef)":      true,
		"  %a = call ptr @runtime.alloc_zero(i64 0, ptr null, ptr undef)": true,
		"  call ptr @runtime.alloc(i64 8, ptr null, ptr undef)":           false,
		"  %a = call ptr @main.newPoint(i64 8, ptr undef)":                false,
	} {
		if got := isAllocation(ir.ParseInstruction(line)); got != want {
			t.Errorf("isAllocation(%s) = %t, want %t", line, got, want)
		}
	}
}
