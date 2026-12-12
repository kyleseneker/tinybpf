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

func TestFunctionAttrRef(t *testing.T) {
	tests := []struct {
		name  string
		attrs string
		want  string
	}{
		{"one digit", "unnamed_addr #0", "#0"},
		{"several digits", "#42 nounwind", "#42"},
		{"none", "unnamed_addr", ""},
		{"a hash without digits", "# nounwind", ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &Function{Attrs: tt.attrs}
			if got := fn.AttrRef(); got != tt.want {
				t.Errorf("AttrRef() of %q = %q, want %q", tt.attrs, got, tt.want)
			}
		})
	}
}

func TestInstructionString(t *testing.T) {
	tests := []struct {
		name string
		line string
	}{
		{"an opcode and operands", "  %v = load i32, ptr %p, align 4, !dbg !5"},
		{"a call", "  %r = tail call i64 @f(i64 1) #3, !dbg !7"},
		{"a getelementptr", "  %1 = getelementptr inbounds i8, ptr %core, i64 4"},
		{"an alloca", "  %a = alloca i32, align 4"},
		{"a switch", "  switch i32 %x, label %d [\n    i32 1, label %a\n  ]"},
		{"a debug record", "    #dbg_value(ptr %x, !12, !DIExpression(), !15)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ParseInstruction(tt.line).String(); got != strings.TrimSpace(tt.line) {
				t.Errorf("String() = %q, want %q", got, strings.TrimSpace(tt.line))
			}
		})
	}
}

func TestInstructionDebugRecord(t *testing.T) {
	tests := []struct {
		op   string
		want bool
	}{
		{"#dbg_value", true},
		{"#dbg_declare", true},
		{"call", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := (&Instruction{Op: tt.op}).DebugRecord(); got != tt.want {
			t.Errorf("DebugRecord() of %q = %v, want %v", tt.op, got, tt.want)
		}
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
