package transform

import (
	"maps"
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// valuesFunc returns the function, of the module mapArgumentsGlobals starts, whose entry block starts with body.
func valuesFunc(t *testing.T, body string) (*ir.Module, *ir.Function) {
	t.Helper()
	m, err := ir.Parse(mapArgumentsGlobals + "define void @g(ptr %p, i1 %c) {\nentry:\n" + body + "\n  ret void\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	return m, m.Functions[0]
}

func TestSSADefs(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"none", "  call void @f()", nil},
		{"in two blocks", "  %a = alloca i64, align 8\n  br label %next\nnext:\n  %0 = load i64, ptr %a, align 8", []string{"%0", "%a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fn := valuesFunc(t, tt.body)
			if got := slices.Sorted(maps.Keys(ssaDefs(fn))); !slices.Equal(got, tt.want) {
				t.Errorf("ssaDefs() defines %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValueSources(t *testing.T) {
	tests := []struct {
		name string
		body string // defines %v
		v    string
		want []string
	}{
		{"global", "", "@counts", []string{"@counts"}},
		{"constant expression", "", "getelementptr inbounds (i8, ptr @total, i64 8)", []string{"@total"}},
		{"parameter", "", "%p", []string{"%p"}},
		{"load", "  %v = load ptr, ptr %p, align 8", "%v", []string{"%v"}},
		{"getelementptr", "  %a = alloca i64, align 8\n  %v = getelementptr i8, ptr %a, i64 4", "%v", []string{"%a"}},
		{"select", "  %v = select i1 %c, ptr @f, ptr @g", "%v", []string{"@f", "@g"}},
		{"phi of itself", "  br label %next\nnext:\n  %v = phi ptr [ undef, %entry ], [ %w, %next ]\n" +
			"  %w = getelementptr i8, ptr %v, i64 1", "%v", []string{"undef"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fn := valuesFunc(t, tt.body)
			if got := valueSources(tt.v, ssaDefs(fn)); !slices.Equal(got, tt.want) {
				t.Errorf("valueSources(%q) = %q, want %q", tt.v, got, tt.want)
			}
		})
	}
}

func TestElementValue(t *testing.T) {
	const built = "  %0 = insertvalue { ptr, i64, i64 } undef, ptr %p, 0\n  %1 = insertvalue { ptr, i64, i64 } %0, i64 4, 1\n" +
		"  %2 = insertvalue { ptr, i64, i64 } %1, i64 8, 2\n"
	tests := []struct {
		name string
		body string
		v    string
		want string
	}{
		{"constant", "", "4", "4"},
		{"load", "  %v = load i64, ptr %p, align 8", "%v", "%v"},
		{"element", built + "  %v = extractvalue { ptr, i64, i64 } %2, 1", "%v", "4"},
		{"element of an element", built + "  %3 = extractvalue { ptr, i64, i64 } %2, 1\n" +
			"  %4 = insertvalue { ptr, i64 } undef, i64 %3, 1\n  %v = extractvalue { ptr, i64 } %4, 1", "%v", "4"},
		{"element given twice", built + "  %3 = insertvalue { ptr, i64, i64 } %2, i64 2, 1\n" +
			"  %v = extractvalue { ptr, i64, i64 } %3, 1", "%v", "2"},
		{"element the function does not give", "  %0 = load { ptr, i64 }, ptr %p, align 8\n" +
			"  %1 = insertvalue { ptr, i64 } %0, ptr %p, 0\n  %v = extractvalue { ptr, i64 } %1, 1", "%v", "%v"},
		{"part of an element", "  %0 = insertvalue { { ptr, i64 }, i64 } undef, i64 4, 0, 1\n" +
			"  %1 = load { ptr, i64 }, ptr %p, align 8\n  %2 = insertvalue { { ptr, i64 }, i64 } %0, { ptr, i64 } %1, 0\n" +
			"  %v = extractvalue { { ptr, i64 }, i64 } %2, 0, 1", "%v", "%v"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fn := valuesFunc(t, tt.body)
			if got := elementValue(tt.v, ssaDefs(fn)); got != tt.want {
				t.Errorf("elementValue(%q) = %q, want %q", tt.v, got, tt.want)
			}
		})
	}
}

func TestElementValues(t *testing.T) {
	const built = "  %s = load { ptr, i64 }, ptr %p, align 8\n  %a = insertvalue { ptr, i64 } undef, ptr %p, 0\n" +
		"  %b = insertvalue { ptr, i64 } %a, i64 4, 1\n  %c = insertvalue { ptr, i64 } %s, i64 8, 1\n"
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"struct that is built", built + "  %v = extractvalue { ptr, i64 } %b, 0", []string{"%p"}},
		{"struct that is loaded", built + "  %v = extractvalue { ptr, i64 } %s, 0", []string{"%s"}},
		{"one of two structs", built + "  %e = select i1 true, { ptr, i64 } %b, { ptr, i64 } %c\n" +
			"  %v = extractvalue { ptr, i64 } %e, 1", []string{"4", "8"}},
		{"one of three structs, of which one is loaded and one constant", built +
			"  %e = select i1 true, { ptr, i64 } %b, { ptr, i64 } %c\n" +
			"  %f = select i1 true, { ptr, i64 } %e, { ptr, i64 } zeroinitializer\n  %v = extractvalue { ptr, i64 } %f, 0",
			[]string{"%p", "%s", "zeroinitializer"}},
		{"struct that a loop builds from the one before", built + "  br label %loop\nloop:\n" +
			"  %e = phi { ptr, i64 } [ %b, %entry ], [ %f, %loop ]\n  %v = extractvalue { ptr, i64 } %e, 0\n" +
			"  %q = getelementptr i8, ptr %v, i64 1\n  %f = insertvalue { ptr, i64 } %e, ptr %q, 0\n  br label %loop",
			[]string{"%p", "%q"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fn := valuesFunc(t, tt.body)
			defs := ssaDefs(fn)
			if got := elementValues(defs["%v"], defs); !slices.Equal(got, tt.want) {
				t.Errorf("elementValues() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValueRef(t *testing.T) {
	tests := []struct {
		v    string
		want string
	}{
		{"@counts", "@counts"},
		{"%2", "%2"},
		{`@"example.com/pkg.Counts"`, `@"example.com/pkg.Counts"`},
		{"getelementptr inbounds (i8, ptr @total, i64 8)", "@total"},
		{"null", "null"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.v, func(t *testing.T) {
			if got := valueRef(tt.v); got != tt.want {
				t.Errorf("valueRef(%q) = %q, want %q", tt.v, got, tt.want)
			}
		})
	}
}

func TestChosenValues(t *testing.T) {
	tests := []struct {
		raw  string
		want []string
	}{
		{"  %v = phi ptr [ @a, %entry ], [ %b, %loop ]", []string{"@a", "%b"}},
		{"  %v = select i1 %c, ptr @a, ptr %b, !dbg !4", []string{"@a", "%b"}},
		{"  %v = phi ptr [ getelementptr (i8, ptr @a, i64 8), %entry ], [ %b, %loop ]", []string{"@a", "%b"}},
		{"  %v = load ptr, ptr %p, align 8", nil},
		{"  call void @f()", nil},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			if got := chosenValues(ir.ParseInstruction(tt.raw)); !slices.Equal(got, tt.want) {
				t.Errorf("chosenValues(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestDescribeSource(t *testing.T) {
	tests := []struct {
		name string
		body string // defines %v
		src  string
		want string
	}{
		{"variable", "", "@total", "variable total"},
		{"function", "", "@g", ""},
		{"nil", "", "null", "nil"},
		{"undefined", "", "undef", "an undefined value"},
		{"local variable", "  %v = alloca i64, align 8", "%v", "a local variable"},
		{"load", "  %v = load ptr, ptr %p, align 8", "%v", ""},
		{"parameter", "", "%p", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, fn := valuesFunc(t, tt.body)
			if got := describeSource(tt.src, ssaDefs(fn), m.GlobalsByName()); got != tt.want {
				t.Errorf("describeSource(%q) = %q, want %q", tt.src, got, tt.want)
			}
		})
	}
}

func TestIsUndefined(t *testing.T) {
	tests := []struct {
		v    string
		want bool
	}{
		{"undef", true},
		{"poison", true},
		{"null", false},
		{"%0", false},
	}
	for _, tt := range tests {
		t.Run(tt.v, func(t *testing.T) {
			if got := isUndefined(tt.v); got != tt.want {
				t.Errorf("isUndefined(%q) = %v, want %v", tt.v, got, tt.want)
			}
		})
	}
}
