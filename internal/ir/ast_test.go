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

func TestIsAttrGroupRef(t *testing.T) {
	tests := []struct {
		w    string
		want bool
	}{
		{"#0", true},
		{"#12", true},
		{"#", false},
		{"#a", false},
		{"0", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.w, func(t *testing.T) {
			if got := isAttrGroupRef(tt.w); got != tt.want {
				t.Errorf("isAttrGroupRef(%q) = %v, want %v", tt.w, got, tt.want)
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
		want Operand
	}{
		{"first", "ptr %0, i32 4", 0, Operand{Type: "ptr", Value: "%0"}},
		{"second", "ptr nonnull %sa, i32 16", 1, Operand{Type: "i32", Value: "16"}},
		{"constant expression with commas", "ptr getelementptr (i8, ptr @m, i64 8), i64 1", 1,
			Operand{Type: "i64", Value: "1"}},
		{"past the last", "i64 42", 1, Operand{}},
		{"none", "", 0, Operand{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args, _ := parseArgs(tt.args)
			if got := (&CallInst{Args: args}).Arg(tt.i); got != tt.want {
				t.Errorf("Arg(%d) of %q = %+v, want %+v", tt.i, tt.args, got, tt.want)
			}
		})
	}
}

func TestOperandString(t *testing.T) {
	tests := []struct {
		op   Operand
		want string
	}{
		{Operand{Type: "i64", Value: "8"}, "i64 8"},
		{Operand{Type: "ptr", Attrs: "noundef nonnull", Value: "%ctx"}, "ptr noundef nonnull %ctx"},
		{Operand{Type: "ptr"}, "ptr"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.op.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestJoinOperands(t *testing.T) {
	tests := []struct {
		name string
		ops  []Operand
		want string
	}{
		{"none", nil, ""},
		{"one", []Operand{{Type: "i64", Value: "8"}}, "i64 8"},
		{"two", []Operand{{Type: "ptr", Attrs: "noundef", Value: "%ctx"}, {Type: "i64", Value: "8"}}, "ptr noundef %ctx, i64 8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := joinOperands(tt.ops); got != tt.want {
				t.Errorf("joinOperands() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestOperandTexts(t *testing.T) {
	tests := []struct {
		name string
		ops  []Operand
		want []string
	}{
		{"none", nil, []string{}},
		{"two", []Operand{{Type: "ptr", Attrs: "noundef", Value: "%ctx"}, {Value: "!12"}},
			[]string{"ptr noundef %ctx", "!12"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := operandTexts(tt.ops); !slices.Equal(got, tt.want) {
				t.Errorf("operandTexts() = %q, want %q", got, tt.want)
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

func TestInstructionValues(t *testing.T) {
	tests := []struct {
		name string
		line string
		want []string
	}{
		{"operands", "  %s = add i64 %a, 8", []string{"%a", "8"}},
		{"a phi's values, not its blocks", "  %v = phi i64 [ %a, %entry ], [ 0, %loop ]", []string{"%a", "0"}},
		{"a call's arguments", "  %r = call i64 @f(ptr %ctx, i64 1)", []string{"%ctx", "1"}},
		{"an indirect call's callee", "  %r = call i64 %fp(i64 1)", []string{"%fp", "1"}},
		{"a debug record's arguments", "    #dbg_value(ptr %x, !12, !DIExpression(), !15)",
			[]string{"%x", "!12", "!DIExpression()", "!15"}},
		{"none", "  ret void", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ParseInstruction(tt.line).Values(); !slices.Equal(got, tt.want) {
				t.Errorf("Values() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInstructionReplaceValue(t *testing.T) {
	tests := []struct {
		name string
		line string
		want string
	}{
		{"an operand", "  store ptr %context, ptr %p, align 8", "store ptr undef, ptr %p, align 8"},
		{"a call's argument", "  call void @f(ptr %context, ptr %context)", "call void @f(ptr undef, ptr undef)"},
		{"an indirect call's callee", "  call void %context()", "call void undef()"},
		{"a debug record's argument", "    #dbg_value(ptr %context, !1, !DIExpression(), !2)",
			"#dbg_value(ptr undef, !1, !DIExpression(), !2)"},
		{"a value whose name starts with old's", "  store ptr %context.1, ptr %p, align 8",
			"store ptr %context.1, ptr %p, align 8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := ParseInstruction(tt.line)
			inst.ReplaceValue("%context", "undef")
			if got := inst.String(); got != tt.want {
				t.Errorf("ReplaceValue() gives %q, want %q", got, tt.want)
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
		case e.TypeDef != nil:
			kinds = append(kinds, "type "+e.TypeDef.Name)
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
		name      string
		src       string
		decl      string
		want      []string
		wantPanic bool
	}{
		{"before the first function", "@x = global i32 0\n\n" + fn, "declare void @llvm.trap()",
			[]string{"global x", "declare llvm.trap", "define f"}, false},
		{"before the first declaration", "declare void @a()\n\n" + fn, "declare void @llvm.trap()",
			[]string{"declare llvm.trap", "declare a", "define f"}, false},
		{"after the last entry of a module without code", "@x = global i32 0\n", "declare void @llvm.trap()",
			[]string{"global x", "declare llvm.trap"}, false},
		{"declared already", "declare void @llvm.trap()\n\n" + fn, "declare void @llvm.trap()",
			[]string{"declare llvm.trap", "define f"}, false},
		{"defined already", fn, "declare void @f()", []string{"define f"}, false},
		{"another function whose name starts with its name",
			"declare i32 @llvm.bpf.preserve.field.info.p0.p0(ptr, i64)\n",
			"declare i32 @llvm.bpf.preserve.field.info.p0(ptr, i64 immarg)",
			[]string{"declare llvm.bpf.preserve.field.info.p0", "declare llvm.bpf.preserve.field.info.p0.p0"}, false},
		{"a declaration it does not read", fn, "declare @f()", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, tt.src)
			defer func() {
				if r := recover(); (r != nil) != tt.wantPanic {
					t.Errorf("AddDeclaration(%q) panicked with %v, want a panic %v", tt.decl, r, tt.wantPanic)
				}
			}()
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
	const license = `@_license = global [4 x i8] c"GPL\00", section "license", align 1`
	tests := []struct {
		name      string
		src       string
		def       string
		want      []string
		wantPanic bool
	}{
		{"before the first function", "@x = global i32 0\n\ndefine void @f() {\nentry:\n  ret void\n}\n", license,
			[]string{"global x", "global _license", "define f"}, false},
		{"after the last entry of a module without code", "@x = global i32 0\n", license,
			[]string{"global x", "global _license"}, false},
		{"a definition it does not read", "", "@x = alias i32, ptr @y", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, tt.src)
			defer func() {
				if r := recover(); (r != nil) != tt.wantPanic {
					t.Errorf("AddGlobal(%q) panicked with %v, want a panic %v", tt.def, r, tt.wantPanic)
				}
			}()
			m.AddGlobal(tt.def)
			if got := entryKinds(m); !slices.Equal(got, tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
			if g := m.GlobalsByName()["_license"]; g == nil || g.Section != "license" {
				t.Errorf("m.Globals has _license %+v, want it in the license section", g)
			}
			if out := Serialize(m); !strings.Contains(out, tt.def) {
				t.Errorf("output lacks %q:\n%s", tt.def, out)
			}
		})
	}
}

func TestAddTypeDef(t *testing.T) {
	const event = "%main.event = type { i32, ptr }"
	tests := []struct {
		name      string
		src       string
		def       string
		want      []string
		wantPanic bool
	}{
		{"before the first function", "@x = global i32 0\n\ndefine void @f() {\nentry:\n  ret void\n}\n", event,
			[]string{"global x", "type %main.event", "define f"}, false},
		{"after the last entry of a module without code", "%t = type { i32 }\n", event,
			[]string{"type %t", "type %main.event"}, false},
		{"a definition it does not read", "", "%main.event = global i32 0", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, tt.src)
			defer func() {
				if r := recover(); (r != nil) != tt.wantPanic {
					t.Errorf("AddTypeDef(%q) panicked with %v, want a panic %v", tt.def, r, tt.wantPanic)
				}
			}()
			m.AddTypeDef(tt.def)
			if got := entryKinds(m); !slices.Equal(got, tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
			if td := m.TypeDefsByName()["%main.event"]; td == nil || len(td.Type.Fields) != 2 {
				t.Errorf("m.TypeDefs has %%main.event %+v, want its two fields", td)
			}
			if out := Serialize(m); !strings.Contains(out, tt.def) {
				t.Errorf("output lacks %q:\n%s", tt.def, out)
			}
		})
	}
}

func TestSetEntryText(t *testing.T) {
	const src = "; a\ntarget datalayout = \"e\"\ntarget triple = \"bpf\"\n%t = type { i32 }\n@x = global i32 0\n" +
		"declare void @a()\n\ndefine void @f() {\nentry:\n  ret void\n}\n\nattributes #0 = { nounwind }\n" +
		"!llvm.module.flags = !{!0}\n!0 = !{}\n"
	tests := []struct {
		name    string
		i       int
		text    string
		wantErr bool
	}{
		{"comment", 0, "; b", false},
		{"data layout", 1, `target datalayout = "E"`, false},
		{"triple", 2, `target triple = "bpfel"`, false},
		{"type definition", 3, "%t = type { i64 }", false},
		{"global", 4, "@y = global i32 1", false},
		{"declaration", 5, "declare void @b()", false},
		{"function", 7, "define void @g() {\nentry:\n  ret void\n}", false},
		{"attribute group", 9, "attributes #0 = { nounwind readonly }", false},
		{"named metadata", 10, "!llvm.module.flags = !{!0, !0}", false},
		{"metadata node", 11, "!0 = !{!0}", false},
		{"another kind", 4, "declare void @b()", true},
		{"two entries", 4, "@y = global i32 1\n@z = global i32 2", true},
		{"text it does not read", 4, "@y = alias i32, ptr @x", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, src)
			before := m.Entries[tt.i]
			err := m.SetEntryText(tt.i, tt.text)
			if (err != nil) != tt.wantErr {
				t.Fatalf("SetEntryText(%d, %q) error = %v, want error %v", tt.i, tt.text, err, tt.wantErr)
			}
			after := m.Entries[tt.i]
			if after.Raw = before.Raw; after != before {
				t.Errorf("entry = %+v, want the nodes it held", m.Entries[tt.i])
			}
			want := tt.text
			if tt.wantErr {
				want = strings.Split(src, "\n")[tt.i]
			}
			if got := m.EntryText(tt.i); got != want {
				t.Errorf("EntryText(%d) = %q, want %q", tt.i, got, want)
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
		name      string
		modify    bool // change !8 before adding
		node      string
		want      string
		wantOut   string // the line the module ends with
		wantPanic bool
	}{
		{"a new node after the module's last", false, `!DISubrange(count: 4)`, "!9", `!9 = !DISubrange(count: 4)`, false},
		{"a node the module has", false, `!DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)`, "!3",
			`!8 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`, false},
		{"a node the module has, changed since", true, `!DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`,
			"!9", `!9 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`, false},
		{"a distinct node the module has", false, `distinct !DISubprogram(name: "f")`, "!9",
			`!9 = distinct !DISubprogram(name: "f")`, false},
		{"a tuple", false, `!{!3, !8}`, "!9", `!9 = !{!3, !8}`, false},
		{"a node it does not read", false, `!DIFile`, "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, src)
			if tt.modify {
				m.Meta("!8").SetString("name", "boolean")
			}
			defer func() {
				if r := recover(); (r != nil) != tt.wantPanic {
					t.Errorf("AddMetadata(%q) panicked with %v, want a panic %v", tt.node, r, tt.wantPanic)
				}
			}()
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

func TestCopyMetadata(t *testing.T) {
	tests := []struct {
		name string
		node string
		edit func(mn *MetadataNode)
		want string // the copy, changed
	}{
		{"a specialized node", `!DICompositeType(tag: DW_TAG_structure_type, name: "a", size: 32, align: 32)`,
			func(mn *MetadataNode) {
				mn.SetString("name", "b")
				mn.SetValue("elements", "!3")
				mn.DeleteField("size")
			}, `!DICompositeType(tag: DW_TAG_structure_type, name: "b", align: 32, elements: !3)`},
		{"a distinct node", `distinct !DISubprogram(name: "f")`,
			func(mn *MetadataNode) { mn.SetString("name", "g") }, `distinct !DISubprogram(name: "g")`},
		{"a tuple", `!{!3, null}`, func(mn *MetadataNode) { mn.Tuple[1] = "!4" }, `!{!3, !4}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, "!7 = "+tt.node+"\n")
			c := m.CopyMetadata(m.Meta("!7"))
			if c.Ref() != "!8" || m.Meta("!8") != c {
				t.Errorf("the copy is %s and Meta(!8) = %v, want the copy to be !8", c.Ref(), m.Meta("!8"))
			}
			tt.edit(c)
			if got, want := m.Meta("!7").body(), tt.node; got != want {
				t.Errorf("the node copied = %s, want %s", got, want)
			}
			if out := strings.TrimSpace(Serialize(m)); !strings.HasSuffix(out, "!8 = "+tt.want) {
				t.Errorf("output does not end with the copy, %s:\n%s", tt.want, out)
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
