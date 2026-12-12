package ir

import (
	"slices"
	"strings"
	"testing"
)

func TestCloseBracket(t *testing.T) {
	tests := []struct {
		name string
		s    string
		i    int
		want int
	}{
		{"braces", "{ i32, i32 }", 0, 11},
		{"nested braces", "{ { i32 }, i32 }", 0, 15},
		{"brackets", "[i32 1, i32 2]", 0, 13},
		{"parentheses", "(hello)", 0, 6},
		{"nested parentheses", "(a(b(c))d)", 0, 9},
		{"from the middle", "func(ptr %x, i32 %y)", 4, 19},
		{"angle brackets of a packed struct", "<{ i8, i32 }> zeroinitializer", 0, 12},
		{"brackets of other kinds inside", "[2 x { i32, <2 x i8> }] rest", 0, 22},
		{"a brace in a string", `{ [4 x i8] c"a}b\00", i32 1 }`, 0, 28},
		{"a parenthesis in a quoted name", `(ptr @"f(x", i32 1)`, 0, 18},
		{"unmatched", "{ i32, i32", 0, -1},
		{"an unterminated string", `{ c"a }`, 0, -1},
		{"empty", "", 0, -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := closeBracket(tt.s, tt.i); got != tt.want {
				t.Errorf("closeBracket(%q, %d) = %d, want %d", tt.s, tt.i, got, tt.want)
			}
		})
	}
}

func TestOpensBracket(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want bool
	}{
		{"a switch's first line", "  switch i32 %x, label %d [", true},
		{"a switch whose cases are written", "  switch i32 %x, label %d [\n    i32 1, label %a\n  ]", false},
		{"an instruction", "  %1 = getelementptr inbounds { i32, [2 x i8] }, ptr %0, i32 0, i32 1", false},
		{"a bracket in a string", `  call void asm "[", ""()`, false},
		{"an unterminated string", `  call void asm "[`, false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := opensBracket(tt.s); got != tt.want {
				t.Errorf("opensBracket(%q) = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
}

func TestSplitOperands(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want []string
	}{
		{"scalars", "i32 1, i64 2", []string{"i32 1", "i64 2"}},
		{"no spaces", "i32,i64", []string{"i32", "i64"}},
		{"surrounding spaces", "  !0 ,  !1  ", []string{"!0", "!1"}},
		{"a trailing comma", " i32, ", []string{"i32"}},
		{"a struct constant", "{ ptr, ptr } { ptr null, ptr @f }, i8 0", []string{"{ ptr, ptr } { ptr null, ptr @f }", "i8 0"}},
		{"an array", "[2 x i32] [i32 1, i32 2]", []string{"[2 x i32] [i32 1, i32 2]"}},
		{"deeply nested", "{ [2 x { i32, i32 }] }, ptr %s, i32 0", []string{"{ [2 x { i32, i32 }] }", "ptr %s", "i32 0"}},
		{"a vector", "<2 x i32> <i32 1, i32 2>, i1 true", []string{"<2 x i32> <i32 1, i32 2>", "i1 true"}},
		{"a function type", " i32, ptr (i32, i32)* ", []string{"i32", "ptr (i32, i32)*"}},
		{"a constant expression", "ptr getelementptr (i8, ptr @x, i64 4), i32 0", []string{"ptr getelementptr (i8, ptr @x, i64 4)", "i32 0"}},
		{"a string with separators", `[4 x i8] c"a,}\00", i32 3`, []string{`[4 x i8] c"a,}\00"`, "i32 3"}},
		{"a string with an escaped quote", `name: "he said \22hi\22, ok", tag: x`, []string{`name: "he said \22hi\22, ok"`, "tag: x"}},
		{"DI fields", `tag: DW_TAG_member, name: "Pid", elements: !{!1, !2}`, []string{"tag: DW_TAG_member", `name: "Pid"`, "elements: !{!1, !2}"}},
		{"an unmatched bracket", "i32 1, { i32 2, i32 3", []string{"i32 1", "{ i32 2, i32 3"}},
		{"empty", "", nil},
		{"spaces", "   ", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SplitOperands(tt.s); strings.Join(got, "|") != strings.Join(tt.want, "|") || len(got) != len(tt.want) {
				t.Errorf("SplitOperands(%q) = %q, want %q", tt.s, got, tt.want)
			}
		})
	}
}

func TestParseOperand(t *testing.T) {
	tests := []struct {
		s    string
		want Operand
	}{
		{"i32 1", Operand{Type: "i32", Value: "1"}},
		{"i1 true", Operand{Type: "i1", Value: "true"}},
		{"  i64 noundef 5 ", Operand{Type: "i64", Attrs: "noundef", Value: "5"}},
		{"ptr nonnull align 8 dereferenceable(16) @counts",
			Operand{Type: "ptr", Attrs: "nonnull align 8 dereferenceable(16)", Value: "@counts"}},
		{"ptr elementtype(%main.t) %p", Operand{Type: "ptr", Attrs: "elementtype(%main.t)", Value: "%p"}},
		{"ptr getelementptr inbounds (i8, ptr @m, i64 8)",
			Operand{Type: "ptr", Value: "getelementptr inbounds (i8, ptr @m, i64 8)"}},
		{"{ ptr, ptr } { ptr null, ptr @f }", Operand{Type: "{ ptr, ptr }", Value: "{ ptr null, ptr @f }"}},
		{`[2 x i8] c"ab"`, Operand{Type: "[2 x i8]", Value: `c"ab"`}},
		{"metadata !5", Operand{Type: "metadata", Value: "!5"}},
		{"ptr", Operand{Type: "ptr"}},
		{`%"bpf.Map[uint32, uint64]" { i32 1, i32 2 }`,
			Operand{Type: `%"bpf.Map[uint32, uint64]"`, Value: "{ i32 1, i32 2 }"}},
		{`%"bpf.Map[uint32, uint64]" zeroinitializer`, Operand{Type: `%"bpf.Map[uint32, uint64]"`, Value: "zeroinitializer"}},
		{"", Operand{}},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got := ParseOperand(tt.s); got != tt.want {
				t.Errorf("ParseOperand(%q) = %+v, want %+v", tt.s, got, tt.want)
			}
		})
	}
}

func TestTypeEnd(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want int
	}{
		{"empty", "", 0},
		{"a named type", "%main.foo rest", 9},
		{"a named type at the end", "%abc", 4},
		{"a quoted named type", `%"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 1 }`, 44},
		{"an array type", "[4 x i32] rest", 9},
		{"a struct type", "{ ptr, [2 x i8] } { ptr null, [2 x i8] zeroinitializer }", 17},
		{"a packed struct type", "<{ i8, i32 }> zeroinitializer", 13},
		{"a vector type", "<2 x i32> <i32 1, i32 2>", 9},
		{"an unmatched bracket", "[4 x i32 rest", 0},
		{"i1", "i1 true", 2},
		{"i128", "i128 val", 4},
		{"ptr", "ptr val", 3},
		{"ptr at the end", "ptr", 3},
		{"void", "void", 4},
		{"double", "double val", 6},
		{"half", "half 0xH3C00", 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := typeEnd(tt.s); got != tt.want {
				t.Errorf("typeEnd(%q) = %d, want %d", tt.s, got, tt.want)
			}
		})
	}
}

func TestWordEnd(t *testing.T) {
	tests := []struct {
		s    string
		want int
	}{
		{"noundef i32", 7},
		{"dereferenceable(8) ptr", 18},
		{"range(i32 0, 5) i32", 15},
		{`"frame-pointer"="all" nounwind`, 21},
		{"{ i32, i32 } @f", 12},
		{"%a, %b", 2},
		{"void", 4},
		{"\"a\"\n    \"b\"", 3},
		{"[\n    i32 1, label %a\n  ] !dbg", 25},
		{"", 0},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got := wordEnd(tt.s); got != tt.want {
				t.Errorf("wordEnd(%q) = %d, want %d", tt.s, got, tt.want)
			}
		})
	}
}

func TestNextWord(t *testing.T) {
	tests := []struct {
		s                  string
		i                  int
		wantStart, wantEnd int
	}{
		{"i32 0, align 4", 0, 0, 3},
		{"i32 0, align 4", 5, 7, 12},
		{"a ,  ", 1, 5, 5},
		{"\"a\"\n    \"b\"", 3, 8, 11},
		{"", 0, 0, 0},
	}
	for _, tt := range tests {
		if start, end := nextWord(tt.s, tt.i); start != tt.wantStart || end != tt.wantEnd {
			t.Errorf("nextWord(%q, %d) = %d, %d, want %d, %d", tt.s, tt.i, start, end, tt.wantStart, tt.wantEnd)
		}
	}
}

func TestWords(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want []string
	}{
		{"attributes from TinyGo",
			` allockind("alloc,zeroed") allocsize(0) "alloc-family"="runtime.alloc" "target-features"="+ete,+fp-armv8" `,
			[]string{`allockind("alloc,zeroed")`, `allocsize(0)`, `"alloc-family"="runtime.alloc"`,
				`"target-features"="+ete,+fp-armv8"`}},
		{"bare words", "nounwind cold noreturn", []string{"nounwind", "cold", "noreturn"}},
		{"nested parentheses", "nounwind memory(readwrite, inaccessiblemem: write)",
			[]string{"nounwind", "memory(readwrite, inaccessiblemem: write)"}},
		{"a quoted value with a space", `"a b"="c d" nounwind`, []string{`"a b"="c d"`, "nounwind"}},
		{"operands", "i32 0, section \".maps\", align 4", []string{"i32", "0", "section", `".maps"`, "align", "4"}},
		{"an aggregate", "{ i32 1, i32 2 } zeroinitializer", []string{"{ i32 1, i32 2 }", "zeroinitializer"}},
		{"strings a line apart", "\n    \".text\"\n    \".globl f\"", []string{`".text"`, `".globl f"`}},
		{"a switch's cases", "label %d [\n    i32 1, label %a\n  ], !dbg !5",
			[]string{"label", "%d", "[\n    i32 1, label %a\n  ]", "!dbg", "!5"}},
		{"empty", "", nil},
		{"only separators", " , ", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Words(tt.s); !slices.Equal(got, tt.want) {
				t.Errorf("Words(%q) = %q, want %q", tt.s, got, tt.want)
			}
		})
	}
}

func TestClause(t *testing.T) {
	tests := []struct {
		name, s, key, want string
	}{
		{"section", `@x = global i32 0, section "license", align 1`, "section", `"license"`},
		{"align", "@x = global i32 0, align 8", "align", "8"},
		{"missing", "@x = global i32 0, align 1", "section", ""},
		{"key at the end", "@x = global i32 0, align", "align", ""},
		{"inside brackets", "@x = global { i32 } { i32 align 4 }", "align", ""},
		{"inside a quoted string", `@x = global i32 0, section "a align 4"`, "align", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clause(tt.s, tt.key); got != tt.want {
				t.Errorf("clause(%q, %q) = %q, want %q", tt.s, tt.key, got, tt.want)
			}
		})
	}
}

func TestAlign(t *testing.T) {
	tests := []struct {
		s    string
		want int
	}{
		{"@x = global i32 0, align 8", 8},
		{"i32, align 4", 4},
		{" align 16, !dbg !5", 16},
		{"noalias nonnull align 8 dereferenceable(16) ptr", 8},
		{"@x = global i32 0", 0},
		{" align ", 0},
		{" align abc", 0},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got := Align(tt.s); got != tt.want {
				t.Errorf("Align(%q) = %d, want %d", tt.s, got, tt.want)
			}
		})
	}
}

func TestPrefixEnd(t *testing.T) {
	tests := []struct {
		s    string
		want int
	}{
		{"noalias align 8 ptr", 16},
		{"internal fastcc i64", 16},
		{"nnan fast float", 10},
		{"dereferenceable(16) range(i32 0, 5) i32", 36},
		{"cc 10 void", 6},
		{"i64", 0},
		{"@counts", 0},
		{"", 0},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got := prefixEnd(tt.s); got != tt.want {
				t.Errorf("prefixEnd(%q) = %d, want %d", tt.s, got, tt.want)
			}
		})
	}
}
