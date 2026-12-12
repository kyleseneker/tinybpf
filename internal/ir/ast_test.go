package ir

import (
	"slices"
	"strings"
	"testing"
)

func TestFunctionParamList(t *testing.T) {
	tests := []struct {
		name   string
		define string
		want   int
	}{
		{"none", "define void @f() {", 0},
		{"scalars", "define i64 @f(i64 %a, ptr %b) {", 2},
		{"attributes with parentheses", "define void @f(ptr dereferenceable_or_null(52) %d, ptr %context) {", 2},
		{"aggregate", "define void @f({ i32, i1 } %a, [2 x i64] %b, ptr %c) {", 3},
		{"six", "define void @f(i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, ptr %context) {", 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.define + "\nentry:\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			if got := len(m.Functions[0].ParamList()); got != tt.want {
				t.Errorf("len(ParamList()) = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestFunctionSetLinkage(t *testing.T) {
	tests := []struct {
		name    string
		define  string
		linkage string
		want    string
	}{
		{"internal to external", "define internal i32 @f(ptr %a) #0 {", "", "define i32 @f(ptr %a) #0 {"},
		{"private to external", "define private i32 @f(ptr %a) {", "", "define i32 @f(ptr %a) {"},
		{"external to available_externally", "define void @f() {", "available_externally", "define available_externally void @f() {"},
		{
			"internal to available_externally", `define internal void @"runtime.f"() unnamed_addr {`, "available_externally",
			`define available_externally void @"runtime.f"() unnamed_addr {`,
		},
		{"return type named like no linkage", "define i64 @f() {", "", "define i64 @f() {"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.define + "\nentry:\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			fn := m.Functions[0]
			fn.SetLinkage(tt.linkage)
			if fn.Raw != tt.want {
				t.Errorf("SetLinkage(%q) = %q, want %q", tt.linkage, fn.Raw, tt.want)
			}
		})
	}
}

func TestFunctionAddAttribute(t *testing.T) {
	tests := []struct {
		name   string
		define string
		want   string
	}{
		{
			name:   "after the attribute group, before the section",
			define: `define internal %main.event @main.newEvent(ptr %m, ptr %context) unnamed_addr #0 section ".text" !dbg !5 {`,
			want:   `define internal %main.event @main.newEvent(ptr %m, ptr %context) unnamed_addr #0 alwaysinline section ".text" !dbg !5 {`,
		},
		{
			name:   "without attributes",
			define: `define internal void @f(ptr %a) {`,
			want:   `define internal void @f(ptr %a) alwaysinline {`,
		},
		{
			name:   "before metadata",
			define: `define void @"main.(*T).m"(ptr %a) #1 !dbg !3 {`,
			want:   `define void @"main.(*T).m"(ptr %a) #1 alwaysinline !dbg !3 {`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.define + "\nentry:\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			fn := m.Functions[0]
			fn.AddAttribute("alwaysinline")
			if out := Serialize(m); !strings.Contains(out, tt.want+"\n") {
				t.Errorf("output does not contain %q:\n%s", tt.want, out)
			}
			if !strings.Contains(fn.Attrs, "alwaysinline") {
				t.Errorf("Attrs = %q, want alwaysinline in it", fn.Attrs)
			}
		})
	}
}

func TestCallInstArg(t *testing.T) {
	tests := []struct {
		name string
		args string
		i    int
		want string
	}{
		{"first", "ptr %0, i32 4", 0, "ptr %0"},
		{"second, trimmed", " ptr nonnull %sa , i32 16", 1, "i32 16"},
		{"constant expression with commas", "ptr getelementptr (i8, ptr @m, i64 8), i64 1", 1, "i64 1"},
		{"past the last", "i64 42", 1, ""},
		{"none", "", 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (&CallInst{Args: tt.args}).Arg(tt.i); got != tt.want {
				t.Errorf("Arg(%d) of %q = %q, want %q", tt.i, tt.args, got, tt.want)
			}
		})
	}
}

func TestCalleeName(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"direct", "  call void @main.f()", "main.f"},
		{"quoted", "  call void @\"example.com/pkg.f\"(ptr undef)", "example.com/pkg.f"},
		{"indirect", "  call void %fp(ptr @main.x)", ""},
		{"helper by number", "  %0 = call i64 inttoptr (i64 14 to ptr)()", ""},
		{"not a call", "  %0 = load i32, ptr @main.x, align 4", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse("define void @g(ptr %fp) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			if got := m.Functions[0].Blocks[0].Instructions[0].CalleeName(); got != tt.want {
				t.Errorf("CalleeName() = %q, want %q", got, tt.want)
			}
		})
	}
}

// byNameModule defines a struct type, a global, and a function, one each, and declares a function.
const byNameModule = `%main.event = type { i32 }

@main.count = internal global i32 0, align 4
@"main$alloc" = internal global [1 x i64] zeroinitializer, align 8

declare void @main.helper(ptr)

define i32 @probe(ptr %ctx) {
entry:
  ret i32 0
}
`

func TestGlobalsByName(t *testing.T) {
	m, err := Parse(byNameModule)
	if err != nil {
		t.Fatal(err)
	}
	got := m.GlobalsByName()
	tests := []struct {
		name string
		want bool
	}{
		{"main.count", true},
		{"main$alloc", true},
		{"probe", false},
		{"main.helper", false},
	}
	for _, tt := range tests {
		if g := got[tt.name]; (g != nil) != tt.want || g != nil && g.Name != tt.name {
			t.Errorf("GlobalsByName()[%q] = %v, want present %v", tt.name, g, tt.want)
		}
	}
}

func TestFunctionsByName(t *testing.T) {
	m, err := Parse(byNameModule)
	if err != nil {
		t.Fatal(err)
	}
	got := m.FunctionsByName()
	tests := []struct {
		name string
		want bool
	}{
		{"probe", true},
		{"main.helper", false}, // a declaration has no body
		{"main.count", false},
	}
	for _, tt := range tests {
		if fn := got[tt.name]; (fn != nil) != tt.want || fn != nil && fn.Name != tt.name {
			t.Errorf("FunctionsByName()[%q] = %v, want present %v", tt.name, fn, tt.want)
		}
	}
}

func TestTypeDefsByName(t *testing.T) {
	m, err := Parse(byNameModule)
	if err != nil {
		t.Fatal(err)
	}
	got := m.TypeDefsByName()
	tests := []struct {
		name string
		want bool
	}{
		{"%main.event", true},
		{"main.event", false},
	}
	for _, tt := range tests {
		if td := got[tt.name]; (td != nil) != tt.want {
			t.Errorf("TypeDefsByName()[%q] = %v, want present %v", tt.name, td, tt.want)
		}
	}
}

// entryKinds returns the kind of each of m's globals, declarations, and functions, in order, with its name.
func entryKinds(m *Module) []string {
	var kinds []string
	for _, e := range m.Entries {
		switch {
		case e.Global != nil:
			kinds = append(kinds, "global "+e.Global.Name)
		case e.Declare != nil:
			kinds = append(kinds, "declare "+e.Declare.Name)
		case e.Function != nil:
			kinds = append(kinds, "define "+e.Function.Name)
		}
	}
	return kinds
}

func TestAddDeclaration(t *testing.T) {
	const fn = "define void @f() {\nentry:\n  ret void\n}\n"
	tests := []struct {
		name string
		src  string
		decl string
		want []string
	}{
		{"before the first function", "@x = global i32 0\n\n" + fn, "declare void @llvm.trap()",
			[]string{"global x", "declare llvm.trap", "define f"}},
		{"before the first declaration", "declare void @a()\n\n" + fn, "declare void @llvm.trap()",
			[]string{"declare llvm.trap", "declare a", "define f"}},
		{"after the last entry of a module without code", "@x = global i32 0\n", "declare void @llvm.trap()",
			[]string{"global x", "declare llvm.trap"}},
		{"declared already", "declare void @llvm.trap()\n\n" + fn, "declare void @llvm.trap()",
			[]string{"declare llvm.trap", "define f"}},
		{"defined already", fn, "declare void @f()", []string{"define f"}},
		{"another function whose name starts with its name",
			"declare i32 @llvm.bpf.preserve.field.info.p0.p0(ptr, i64)\n",
			"declare i32 @llvm.bpf.preserve.field.info.p0(ptr, i64 immarg)",
			[]string{"declare llvm.bpf.preserve.field.info.p0", "declare llvm.bpf.preserve.field.info.p0.p0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, tt.src)
			m.AddDeclaration(tt.decl)
			if got := entryKinds(m); !slices.Equal(got, tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
			if out := Serialize(m); strings.Count(out, "declare ") != strings.Count(strings.Join(tt.want, " "), "declare ") {
				t.Errorf("output's declarations differ from %q:\n%s", tt.want, out)
			}
		})
	}
}

func TestAddGlobal(t *testing.T) {
	const def = `@_license = global [4 x i8] c"GPL\00", section "license", align 1`
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{"before the first function", "@x = global i32 0\n\ndefine void @f() {\nentry:\n  ret void\n}\n",
			[]string{"global x", "global _license", "define f"}},
		{"after the last entry of a module without code", "@x = global i32 0\n", []string{"global x", "global _license"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, tt.src)
			if err := m.AddGlobal(def); err != nil {
				t.Fatal(err)
			}
			if got := entryKinds(m); !slices.Equal(got, tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
			if g := m.GlobalsByName()["_license"]; g == nil || g.Section != "license" {
				t.Errorf("m.Globals has _license %+v, want it in the license section", g)
			}
			if out := Serialize(m); !strings.Contains(out, def) {
				t.Errorf("output lacks %q:\n%s", def, out)
			}
		})
	}
}

func TestMeta(t *testing.T) {
	m := mustParse(t, "!1 = !DIBasicType(name: \"int\", size: 32, encoding: DW_ATE_signed)\n!2 = !{!1}\n")
	tests := []struct {
		ref    string
		wantID int // 0 for none
	}{
		{"!1", 1},
		{" !2 ", 2},
		{"!3", 0},
		{"null", 0},
		{"!{!1}", 0},
		{`!"int"`, 0},
		{"!1 = !{}", 0},
		{"", 0},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			gotID := 0
			if got := m.Meta(tt.ref); got != nil {
				gotID = got.ID
			}
			if gotID != tt.wantID {
				t.Errorf("Meta(%q) = !%d, want !%d", tt.ref, gotID, tt.wantID)
			}
		})
	}
}

func TestTuple(t *testing.T) {
	m := mustParse(t, "!1 = !{!4, !4, null}\n!2 = !{}\n!3 = !DIBasicType(name: \"int\")\n!4 = !{!\"a, b\", i32 7}\n")
	tests := []struct {
		name   string
		ref    string
		want   []string
		wantOK bool
	}{
		{"reference keeps duplicates and nulls", "!1", []string{"!4", "!4", "null"}, true},
		{"empty tuple", "!2", nil, true},
		{"inline", "!{!4, null}", []string{"!4", "null"}, true},
		{"empty inline", "!{}", nil, true},
		{"a string with a comma", "!4", []string{`!"a, b"`, "i32 7"}, true},
		{"not a tuple", "!3", nil, false},
		{"missing node", "!9", nil, false},
		{"null", "null", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := m.Tuple(tt.ref)
			if ok != tt.wantOK || strings.Join(got, "|") != strings.Join(tt.want, "|") {
				t.Errorf("Tuple(%q) = %q, %v, want %q, %v", tt.ref, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestAddMetadata(t *testing.T) {
	const src = "@x = global i32 0\n\n!3 = !DIBasicType(name: \"int\", size: 32, encoding: DW_ATE_signed)\n" +
		"!7 = distinct !DISubprogram(name: \"f\")\n!8 = !DIBasicType(name: \"bool\", size: 8, encoding: DW_ATE_boolean)\n"
	tests := []struct {
		name    string
		modify  bool // change !8 before adding
		node    string
		want    string
		wantOut string // the line the module ends with
	}{
		{"a new node after the module's last", false, `!DISubrange(count: 4)`, "!9", `!9 = !DISubrange(count: 4)`},
		{"a node the module has", false, `!DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)`, "!3",
			`!8 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`},
		{"a node the module has, changed since", true, `!DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`,
			"!9", `!9 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`},
		{"a distinct node the module has", false, `distinct !DISubprogram(name: "f")`, "!9",
			`!9 = distinct !DISubprogram(name: "f")`},
		{"a tuple", false, `!{!3, !8}`, "!9", `!9 = !{!3, !8}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, src)
			if tt.modify {
				m.Meta("!8").SetString("name", "boolean")
			}
			got := m.AddMetadata(tt.node)
			if got != tt.want {
				t.Errorf("AddMetadata(%q) = %s, want %s", tt.node, got, tt.want)
			}
			if out := strings.TrimSpace(Serialize(m)); !strings.HasSuffix(out, tt.wantOut) {
				t.Errorf("output does not end with %q:\n%s", tt.wantOut, out)
			}
			if mn := m.Meta(got); mn == nil || mn.Ref() != got {
				t.Errorf("Meta(%s) = %v, want the node added", got, mn)
			}
			if again := m.AddMetadata(tt.node); again != got && !strings.HasPrefix(tt.node, "distinct ") {
				t.Errorf("AddMetadata(%q) again = %s, want %s", tt.node, again, got)
			}
		})
	}
}

func TestAttachmentsGet(t *testing.T) {
	a := Attachments{{Key: "dbg", Value: "!5"}, {Key: "llvm.preserve.access.index", Value: "!7"}}
	tests := []struct {
		key, want string
	}{
		{"dbg", "!5"},
		{"llvm.preserve.access.index", "!7"},
		{"tbaa", ""},
	}
	for _, tt := range tests {
		if got := a.Get(tt.key); got != tt.want {
			t.Errorf("Get(%q) = %q, want %q", tt.key, got, tt.want)
		}
	}
	if got := Attachments(nil).Get("dbg"); got != "" {
		t.Errorf("Get(dbg) of none = %q, want none", got)
	}
}

func TestMetadataNodeRef(t *testing.T) {
	for _, tt := range []struct {
		id   int
		want string
	}{{0, "!0"}, {42, "!42"}} {
		if got := (&MetadataNode{ID: tt.id}).Ref(); got != tt.want {
			t.Errorf("Ref() of node %d = %q, want %q", tt.id, got, tt.want)
		}
	}
}

// mustParse parses src, failing the test if it cannot.
func mustParse(t *testing.T, src string) *Module {
	t.Helper()
	m, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
