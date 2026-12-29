package ir

import (
	"slices"
	"testing"
)

func TestIsIdentChar(t *testing.T) {
	for _, c := range []byte("azAZ09-$._") {
		if !IsIdentChar(c) {
			t.Errorf("IsIdentChar(%q) = false, want true", c)
		}
	}
	for _, c := range []byte(" @%#,(\"/\\") {
		if IsIdentChar(c) {
			t.Errorf("IsIdentChar(%q) = true, want false", c)
		}
	}
}

func TestIdentEnd(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want int
	}{
		{"bare", "@main.x, ptr", 7},
		{"with - and $", "@a-b$c(", 6},
		{"quoted", `@"main$string" =`, 14},
		{"unterminated quote", `@"main`, 1},
		{"none", "@ x", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := identEnd(tt.s, 1); got != tt.want {
				t.Errorf("identEnd(%q, 1) = %d, want %d", tt.s, got, tt.want)
			}
		})
	}
}

func TestQuoteIdent(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"main.x", "main.x"},
		{"a-b_c.d", "a-b_c.d"},
		{"main$string", `"main$string"`},
		{"github.com/kyleseneker/tinybpf/bpf.StructOps", `"github.com/kyleseneker/tinybpf/bpf.StructOps"`},
		{"main.café", `"main.caf\C3\A9"`},
		{`a"b\c`, `"a\22b\5Cc"`},
		{"0x", `"0x"`},
		{"5", "5"},
		{`"5"`, `"5"`},
		{"", `""`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := quoteIdent(tt.name); got != tt.want {
				t.Errorf("quoteIdent(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}

func TestRef(t *testing.T) {
	for name, want := range map[string]string{"main.x": "@main.x", "main$string": `@"main$string"`} {
		if got := Ref(name); got != want {
			t.Errorf("Ref(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestRefName(t *testing.T) {
	tests := []struct {
		ref  string
		want string
	}{
		{"@main.x", "main.x"},
		{` @"main$alloc" `, "main$alloc"},
		{`@"main.caf\C3\A9"`, "main.café"},
		{"@5", "5"},
		{`@"5"`, `"5"`},
		{`@"\225\22"`, `"\225\22"`},
		{"@a-b$c", "a-b$c"},
		{"%0", ""},
		{"null", ""},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			if got := RefName(tt.ref); got != tt.want {
				t.Errorf("RefName(%q) = %q, want %q", tt.ref, got, tt.want)
			}
		})
	}
}

func TestLocalRef(t *testing.T) {
	for name, want := range map[string]string{"ptr.5": "%ptr.5", "a b": `%"a b"`, "main$x": `%"main$x"`} {
		if got := LocalRef(name); got != want {
			t.Errorf("LocalRef(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestIsLocal(t *testing.T) {
	tests := []struct {
		v    string
		want bool
	}{
		{"%5", true},
		{"%data", true},
		{`%"a b"`, true},
		{`%"a, b"`, true},
		{"%", false},
		{"8", false},
		{"@g", false},
		{"%a, %b", false},
		{"%x)", false},
		{`%"open`, false},
	}
	for _, tt := range tests {
		t.Run(tt.v, func(t *testing.T) {
			if got := IsLocal(tt.v); got != tt.want {
				t.Errorf("IsLocal(%q) = %v, want %v", tt.v, got, tt.want)
			}
		})
	}
}

func TestLocalName(t *testing.T) {
	tests := []struct {
		v    string
		want string
	}{
		{"%5", "5"},
		{"%data", "data"},
		{`%"a b"`, "a b"},
		{"@g", ""},
		{"%a, %b", ""},
	}
	for _, tt := range tests {
		t.Run(tt.v, func(t *testing.T) {
			if got := LocalName(tt.v); got != tt.want {
				t.Errorf("LocalName(%q) = %q, want %q", tt.v, got, tt.want)
			}
		})
	}
}

func TestGlobalRefSpans(t *testing.T) {
	s := `  call void @main.f(ptr @"main$x")`
	want := []globalRef{{start: 12, end: 19, name: "main.f"}, {start: 24, end: 33, name: "main$x"}}
	if got := globalRefSpans(s); !slices.Equal(got, want) {
		t.Errorf("globalRefSpans(%q) = %+v, want %+v", s, got, want)
	}
}

func TestRenameRefs(t *testing.T) {
	renames := map[string]string{"main.max": "max", "main.s": "s$1"}
	tests := []struct{ in, want string }{
		{"call void @main.max(ptr undef)", "call void @max(ptr undef)"},
		{"call void @main.maxArgs(ptr undef)", "call void @main.maxArgs(ptr undef)"},
		{"load i32, ptr @main.max, align 4", "load i32, ptr @max, align 4"},
		{"@main.max = global i32 0", "@max = global i32 0"},
		{"store i32 1, ptr @main.max.1", "store i32 1, ptr @main.max.1"},
		{"ptr @main.max, ptr @main.max", "ptr @max, ptr @max"},
		{`ptr @"main.max"`, "ptr @max"},
		{"ptr @main.s", `ptr @"s$1"`},
		{`@main.c = constant [10 x i8] c"@main.max\00"`, `@main.c = constant [10 x i8] c"@main.max\00"`},
		{`load i32, ptr @"a@main.max"`, `load i32, ptr @"a@main.max"`},
		{"no symbol here", "no symbol here"},
	}
	for _, tt := range tests {
		if got := RenameRefs(tt.in, renames); got != tt.want {
			t.Errorf("RenameRefs(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestGlobalRefs(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want []string
	}{
		{"call", "  %0 = call i64 @main.f(ptr @main.x, ptr @main.x)", []string{"main.f", "main.x", "main.x"}},
		{"quoted", `  store ptr @"main$alloc", ptr @"example.com/pkg.v"`, []string{"main$alloc", "example.com/pkg.v"}},
		{"with - and $", "  call void @a-b$c()", []string{"a-b$c"}},
		{"numbered", "  load i32, ptr @0", []string{"0"}},
		{"none", "  ret i32 0", nil},
		{"in a string constant", `@main.s = constant [9 x i8] c"@main.x\00"`, []string{"main.s"}},
		{"in a quoted local name", `  store ptr @main.x, ptr %"a@main.y"`, []string{"main.x"}},
		{"in a quoted global name", `  load i32, ptr @"a@main.y"`, []string{"a@main.y"}},
		{"in a comment", "; uses @main.x\n  ret ptr @main.y", []string{"main.y"}},
		{"in an attribute's value", `  call void @f() "x"="@main.x"`, []string{"f"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := GlobalRefs(tt.s); !slices.Equal(got, tt.want) {
				t.Errorf("GlobalRefs(%q) = %q, want %q", tt.s, got, tt.want)
			}
		})
	}
}
