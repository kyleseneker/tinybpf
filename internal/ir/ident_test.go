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
		{`main.caf\C3\A9`, `"main.caf\C3\A9"`},
		{"0x", `"0x"`},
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := GlobalRefs(tt.s); !slices.Equal(got, tt.want) {
				t.Errorf("GlobalRefs(%q) = %q, want %q", tt.s, got, tt.want)
			}
		})
	}
}
