package ir

import (
	"reflect"
	"slices"
	"testing"
)

func TestParseInstruction(t *testing.T) {
	i64 := func(v string) Operand { return Operand{Type: "i64", Value: v} }
	ptr := func(v string) Operand { return Operand{Type: "ptr", Value: v} }
	tests := []struct {
		name    string
		line    string
		want    Instruction
		wantErr bool
	}{
		{"a call", "  %0 = call i64 @main.bpfGetCurrentPidTgid(ptr undef)", Instruction{SSAName: "%0", Op: "call",
			Call: &CallInst{RetType: "i64", Callee: "main.bpfGetCurrentPidTgid", Args: []Operand{ptr("undef")}}}, false},
		{"a tail call with attachments", "  %r = tail call i64 @f(i64 1) #3, !dbg !7", Instruction{SSAName: "%r",
			Op: "call", Call: &CallInst{Tail: "tail", RetType: "i64", Callee: "f", Args: []Operand{i64("1")}, Attrs: "#3"},
			Metadata: Attachments{{Key: "dbg", Value: "!7"}}}, false},
		{"a call through inttoptr", "  %task = call ptr inttoptr (i64 35 to ptr)()", Instruction{SSAName: "%task",
			Op: "call", Call: &CallInst{RetType: "ptr", Callee: "inttoptr (i64 35 to ptr)", Indirect: true}}, false},
		{"arithmetic with flags", "  %s = add nuw nsw i64 %a, 8",
			Instruction{SSAName: "%s", Op: "add", Flags: []string{"nuw", "nsw"}, Operands: []Operand{i64("%a"), i64("8")}},
			false},
		{"a comparison with a flag", "  %c = icmp samesign ult i64 %a, 0", Instruction{SSAName: "%c", Op: "icmp",
			Flags: []string{"samesign"}, Pred: "ult", Operands: []Operand{i64("%a"), i64("0")}}, false},
		{"an atomic load", `  %v = load atomic volatile i32, ptr %p syncscope("singlethread") seq_cst, align 4`,
			Instruction{SSAName: "%v", Op: "load", Flags: []string{"atomic", "volatile"}, Type: "i32",
				Operands: []Operand{ptr("%p")}, SyncScope: "singlethread", Ordering: "seq_cst", Align: 4}, false},
		{"a store with an attachment", "  store i32 0, ptr getelementptr (i8, ptr @g, i64 4), align 4, !dbg !5",
			Instruction{Op: "store", Operands: []Operand{{Type: "i32", Value: "0"}, ptr("getelementptr (i8, ptr @g, i64 4)")},
				Align: 4, Metadata: Attachments{{Key: "dbg", Value: "!5"}}}, false},
		{"a switch, its cases a line each", "  switch i32 %v, label %default [\n    i32 1, label %one\n  ]",
			Instruction{Op: "switch", Operands: []Operand{{Type: "i32", Value: "%v"}, {Type: "i32", Value: "1"}},
				Blocks: []string{"%default", "%one"}}, false},
		{"a debug record", "    #dbg_value(ptr %x, !12, !DIExpression(), !15)", Instruction{Op: "#dbg_value",
			Operands: []Operand{ptr("%x"), {Value: "!12"}, {Value: "!DIExpression()"}, {Value: "!15"}}}, false},
		{"a load of a quoted name that says call", `  %v = load i32, ptr @"call x", align 4`,
			Instruction{SSAName: "%v", Op: "load", Type: "i32", Operands: []Operand{ptr(`@"call x"`)}, Align: 4}, false},
		{"an unknown opcode", "  frobnicate i32 %x", Instruction{}, true},
		{"an opcode tinybpf does not read", "  %v = va_arg ptr %ap, i32", Instruction{}, true},
		{"a debug record it does not read", "    #dbg_value", Instruction{}, true},
		{"a call it does not read", "  call void", Instruction{}, true},
		{"operands it does not read", "  %s = add i64 %a", Instruction{}, true},
		{"a clause it does not read", "  %a = alloca i32, addrspace(1)", Instruction{}, true},
		{"spacing LLVM does not write", "  %v = load i32,ptr %p", Instruction{}, true},
		{"empty", "", Instruction{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseInstruction(tt.line)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseInstruction(%q) error = %v, want error %v", tt.line, err, tt.wantErr)
			}
			defer func() {
				if r := recover(); (r != nil) != tt.wantErr {
					t.Errorf("ParseInstruction(%q) panicked with %v, want a panic %v", tt.line, r, tt.wantErr)
				}
			}()
			if inst := ParseInstruction(tt.line); !reflect.DeepEqual(*got, tt.want) || !reflect.DeepEqual(inst, got) {
				t.Errorf("ParseInstruction(%q) = %+v, want %+v", tt.line, *got, tt.want)
			}
		})
	}
}
func TestParseDebugRecord(t *testing.T) {
	tests := []struct {
		name    string
		trimmed string
		want    Instruction
		wantOK  bool
	}{
		{"a value", "#dbg_value(ptr %x, !12, !DIExpression(), !15)", Instruction{Op: "#dbg_value",
			Operands: []Operand{{Type: "ptr", Value: "%x"}, {Value: "!12"}, {Value: "!DIExpression()"}, {Value: "!15"}}}, true},
		{"a fragment", "#dbg_value(i64 %b.len, !6713, !DIExpression(DW_OP_LLVM_fragment, 64, 64), !6714)",
			Instruction{Op: "#dbg_value", Operands: []Operand{{Type: "i64", Value: "%b.len"}, {Value: "!6713"},
				{Value: "!DIExpression(DW_OP_LLVM_fragment, 64, 64)"}, {Value: "!6714"}}}, true},
		{"a declaration", "#dbg_declare(ptr %p, !3, !DIExpression(), !4)", Instruction{Op: "#dbg_declare",
			Operands: []Operand{{Type: "ptr", Value: "%p"}, {Value: "!3"}, {Value: "!DIExpression()"}, {Value: "!4"}}}, true},
		{"no arguments", "#dbg_value", Instruction{}, false},
		{"text after the arguments", "#dbg_value(ptr %x, !1, !DIExpression(), !2) x", Instruction{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := &Instruction{}
			if ok := parseDebugRecord(got, tt.trimmed); ok != tt.wantOK || ok && !reflect.DeepEqual(*got, tt.want) {
				t.Errorf("parseDebugRecord(%q) = %+v, %v, want %+v, %v", tt.trimmed, *got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestCutFlags(t *testing.T) {
	tests := []struct {
		rest      string
		wantFlags []string
		wantRest  string
	}{
		{"nuw nsw i64 %a, 8", []string{"nuw", "nsw"}, "i64 %a, 8"},
		{"atomic volatile i32, ptr %p seq_cst, align 4", []string{"atomic", "volatile"}, "i32, ptr %p seq_cst, align 4"},
		{"ult i64 %a, %b", nil, "ult i64 %a, %b"},
		{"", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.rest, func(t *testing.T) {
			if flags, rest := cutFlags(tt.rest); !slices.Equal(flags, tt.wantFlags) || rest != tt.wantRest {
				t.Errorf("cutFlags(%q) = %q, %q, want %q, %q", tt.rest, flags, rest, tt.wantFlags, tt.wantRest)
			}
		})
	}
}

func TestCutAtomicTail(t *testing.T) {
	tests := []struct {
		s         string
		want      string
		wantScope string
		wantOrder string
	}{
		{"ptr %p", "ptr %p", "", ""},
		{"ptr %p seq_cst", "ptr %p", "", "seq_cst"},
		{`i32 1 syncscope("singlethread") monotonic`, "i32 1", "singlethread", "monotonic"},
		{"i32 %new acq_rel monotonic", "i32 %new", "", "acq_rel monotonic"},
		{`syncscope("singlethread") seq_cst`, "", "singlethread", "seq_cst"},
		{"seq_cst", "", "", "seq_cst"},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			inst := &Instruction{}
			if got := cutAtomicTail(inst, tt.s); got != tt.want || inst.SyncScope != tt.wantScope ||
				inst.Ordering != tt.wantOrder {
				t.Errorf("cutAtomicTail(%q) = %q, scope %q, ordering %q, want %q, %q, %q", tt.s, got, inst.SyncScope,
					inst.Ordering, tt.want, tt.wantScope, tt.wantOrder)
			}
		})
	}
}

func TestTypedValue(t *testing.T) {
	tests := []struct {
		s      string
		want   Operand
		wantOK bool
	}{
		{"i64 %x", Operand{Type: "i64", Value: "%x"}, true},
		{"{ ptr, i64 } undef", Operand{Type: "{ ptr, i64 }", Value: "undef"}, true},
		{"ptr", Operand{Type: "ptr"}, false},
		{"ptr noundef %x", Operand{Type: "ptr", Attrs: "noundef", Value: "%x"}, false},
		{"", Operand{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got, ok := typedValue(tt.s); got != tt.want || ok != tt.wantOK {
				t.Errorf("typedValue(%q) = %+v, %v, want %+v, %v", tt.s, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestFormParse(t *testing.T) {
	i32 := func(v string) Operand { return Operand{Type: "i32", Value: v} }
	i64 := func(v string) Operand { return Operand{Type: "i64", Value: v} }
	ptr := func(v string) Operand { return Operand{Type: "ptr", Value: v} }
	tests := []struct {
		name   string
		f      form
		rest   string
		want   Instruction
		wantOK bool
	}{
		{"arithmetic", formBinary, "i64 %a, 8", Instruction{Operands: []Operand{i64("%a"), i64("8")}}, true},
		{"arithmetic with one operand", formBinary, "i64 %a", Instruction{}, false},
		{"arithmetic on an untyped value", formBinary, "%a, 8", Instruction{Operands: []Operand{{Type: "%a"},
			{Type: "%a", Value: "8"}}}, false},
		{"a comparison", formCompare, "ult i64 %a, %b",
			Instruction{Pred: "ult", Operands: []Operand{i64("%a"), i64("%b")}}, true},
		{"a negation", formUnary, "double %x", Instruction{Operands: []Operand{{Type: "double", Value: "%x"}}}, true},
		{"a cast", formCast, "i32 %a to i64", Instruction{Type: "i64", Operands: []Operand{i32("%a")}}, true},
		{"a select", formList, "i1 %c, ptr @a, ptr null",
			Instruction{Operands: []Operand{{Type: "i1", Value: "%c"}, ptr("@a"), ptr("null")}}, true},
		{"a load", formLoad, "i32, ptr %p, align 4", Instruction{Type: "i32", Operands: []Operand{ptr("%p")}, Align: 4},
			true},
		{"a store", formStore, "i32 0, ptr %p, align 4", Instruction{Operands: []Operand{i32("0"), ptr("%p")}, Align: 4},
			true},
		{"a store of three", formStore, "i32 0, ptr %p, ptr %q",
			Instruction{Operands: []Operand{i32("0"), ptr("%p"), ptr("%q")}}, false},
		{"an atomicrmw", formAtomicRMW, "add ptr %p, i32 1 seq_cst, align 4",
			Instruction{Pred: "add", Operands: []Operand{ptr("%p"), i32("1")}, Ordering: "seq_cst", Align: 4}, true},
		{"a cmpxchg", formCmpXchg, "ptr %p, i32 0, i32 1 acq_rel monotonic, align 4",
			Instruction{Operands: []Operand{ptr("%p"), i32("0"), i32("1")}, Ordering: "acq_rel monotonic", Align: 4}, true},
		{"a fence", formFence, `syncscope("singlethread") seq_cst`,
			Instruction{SyncScope: "singlethread", Ordering: "seq_cst"}, true},
		{"a fence without an ordering", formFence, "x", Instruction{}, false},
		{"a getelementptr", formGEP, "i8, ptr %p, i64 4", Instruction{Type: "i8", Operands: []Operand{ptr("%p"),
			i64("4")}}, true},
		{"an alloca", formAlloca, "%main.T, align 4", Instruction{Type: "%main.T", Align: 4}, true},
		{"an alloca of several", formAlloca, "i8, i64 %n, align 1",
			Instruction{Type: "i8", Operands: []Operand{i64("%n")}, Align: 1}, true},
		{"a phi", formPhi, "i64 [ %a, %entry ], [ 0, %loop ]",
			Instruction{Operands: []Operand{i64("%a"), i64("0")}, Blocks: []string{"%entry", "%loop"}}, true},
		{"a branch", formBr, "label %next", Instruction{Blocks: []string{"%next"}}, true},
		{"a switch", formSwitch, "i32 %v, label %d [\n  ]",
			Instruction{Operands: []Operand{i32("%v")}, Blocks: []string{"%d"}}, true},
		{"a return", formRet, "i32 0", Instruction{Operands: []Operand{i32("0")}}, true},
		{"a return of void", formRet, "void", Instruction{}, true},
		{"unreachable", formUnreachable, "", Instruction{}, true},
		{"unreachable with an operand", formUnreachable, "i32 0", Instruction{}, false},
		{"an extractvalue", formExtractValue, "{ ptr, i64 } %s, 1",
			Instruction{Operands: []Operand{{Type: "{ ptr, i64 }", Value: "%s"}}, Indices: []string{"1"}}, true},
		{"an insertvalue", formInsertValue, "{ ptr, i64 } undef, ptr %p, 0", Instruction{Operands: []Operand{
			{Type: "{ ptr, i64 }", Value: "undef"}, ptr("%p")}, Indices: []string{"0"}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := &Instruction{}
			if ok := tt.f.parse(inst, tt.rest); ok != tt.wantOK || (ok && !reflect.DeepEqual(*inst, tt.want)) {
				t.Errorf("parse(%q) = %+v, %v, want %+v, %v", tt.rest, *inst, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestFormCutHead(t *testing.T) {
	tests := []struct {
		name     string
		f        form
		rest     string
		want     []string
		wantPred string
		wantType string
		wantOK   bool
	}{
		{"a comparison", formCompare, "ult i64 %a, %b", []string{"i64 %a", "%b"}, "ult", "", true},
		{"an atomicrmw", formAtomicRMW, "add ptr %p, i32 1 seq_cst", []string{"ptr %p", "i32 1 seq_cst"}, "add", "", true},
		{"a cast of a cast", formCast, "i64 ptrtoint (ptr @g to i64) to ptr", []string{"i64 ptrtoint (ptr @g to i64)"},
			"", "ptr", true},
		{"a cast without a type", formCast, "i32 %a", nil, "", "", false},
		{"a load", formLoad, "i32, ptr %p", []string{"ptr %p"}, "", "i32", true},
		{"a getelementptr of a struct", formGEP, "{ i32, i64 }, ptr %p, i32 1", []string{"ptr %p", "i32 1"}, "",
			"{ i32, i64 }", true},
		{"an alloca of nothing", formAlloca, "", nil, "", "", false},
		{"a load of a typed value", formLoad, "i32 %x, ptr %p", nil, "", "", false},
		{"a select", formList, "i1 %c, i64 %a", []string{"i1 %c", "i64 %a"}, "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := &Instruction{}
			got, ok := tt.f.cutHead(inst, tt.rest)
			if !slices.Equal(got, tt.want) || inst.Pred != tt.wantPred || inst.Type != tt.wantType || ok != tt.wantOK {
				t.Errorf("cutHead(%q) = %q, pred %q, type %q, %v, want %q, %q, %q, %v", tt.rest, got, inst.Pred,
					inst.Type, ok, tt.want, tt.wantPred, tt.wantType, tt.wantOK)
			}
		})
	}
}

func TestFormOperandCountOK(t *testing.T) {
	tests := []struct {
		name string
		f    form
		n    int
		want bool
	}{
		{"a cast of one", formCast, 1, true},
		{"a cast of two", formCast, 2, false},
		{"a store of two", formStore, 2, true},
		{"a cmpxchg of three", formCmpXchg, 3, true},
		{"an alloca of none", formAlloca, 0, true},
		{"an alloca of two", formAlloca, 2, false},
		{"a select of none", formList, 0, false},
		{"a getelementptr of one", formGEP, 1, true},
		{"a phi, which parse counts itself", formPhi, 1, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.f.operandCountOK(tt.n); got != tt.want {
				t.Errorf("operandCountOK(%d) = %v, want %v", tt.n, got, tt.want)
			}
		})
	}
}

func TestCutTail(t *testing.T) {
	tests := []struct {
		name  string
		f     form
		parts []string
		want  []string
		inst  Instruction
	}{
		{"an extractvalue", formExtractValue, []string{"{ ptr, i64 } %s", "1"}, []string{"{ ptr, i64 } %s"},
			Instruction{Indices: []string{"1"}}},
		{"an insertvalue of a nested field", formInsertValue, []string{"%T undef", "ptr %p", "0", "1"},
			[]string{"%T undef", "ptr %p"}, Instruction{Indices: []string{"0", "1"}}},
		{"an extractvalue without an index", formExtractValue, []string{"%T %s"}, []string{"%T %s", ""}, Instruction{}},
		{"an index that is no number", formExtractValue, []string{"%T %s", "%i"}, []string{"%T %s", "%i", ""},
			Instruction{}},
		{"a load", formLoad, []string{"ptr %p", "align 4"}, []string{"ptr %p"}, Instruction{Align: 4}},
		{"an atomic load", formLoad, []string{"ptr %p seq_cst", "align 4"}, []string{"ptr %p"},
			Instruction{Ordering: "seq_cst", Align: 4}},
		{"an alignment of 0", formStore, []string{"i32 0", "ptr %p", "align 0"}, []string{"i32 0", "ptr %p", "align 0", ""},
			Instruction{}},
		{"an alloca", formAlloca, []string{"align 8"}, []string{}, Instruction{Align: 8}},
		{"an alloca, which has no ordering", formAlloca, []string{"i64 seq_cst"}, []string{"i64 seq_cst"}, Instruction{}},
		{"a select, which has no tail", formList, []string{"i1 %c"}, []string{"i1 %c"}, Instruction{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := &Instruction{}
			if got := cutTail(inst, tt.f, tt.parts); !slices.Equal(got, tt.want) || !reflect.DeepEqual(*inst, tt.inst) {
				t.Errorf("cutTail(%q) = %q, %+v, want %q, %+v", tt.parts, got, *inst, tt.want, tt.inst)
			}
		})
	}
}

func TestParseIncoming(t *testing.T) {
	tests := []struct {
		name   string
		typ    string
		pairs  []string
		want   Instruction
		wantOK bool
	}{
		{"two", "i64", []string{"[ %a, %entry ]", "[ 0, %loop ]"}, Instruction{
			Operands: []Operand{{Type: "i64", Value: "%a"}, {Type: "i64", Value: "0"}}, Blocks: []string{"%entry", "%loop"}},
			true},
		{"none", "i64", nil, Instruction{}, false},
		{"no type", "", []string{"[ %a, %entry ]"}, Instruction{}, false},
		{"a global for a block", "i64", []string{"[ %a, @g ]"}, Instruction{}, false},
		{"no brackets", "i64", []string{"%a, %entry"}, Instruction{}, false},
		{"no block", "i64", []string{"[ %a ]"}, Instruction{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := &Instruction{}
			if ok := parseIncoming(inst, tt.typ, tt.pairs); ok != tt.wantOK || (ok && !reflect.DeepEqual(*inst, tt.want)) {
				t.Errorf("parseIncoming(%q, %q) = %+v, %v, want %+v, %v", tt.typ, tt.pairs, *inst, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestParseBr(t *testing.T) {
	tests := []struct {
		name   string
		parts  []string
		want   Instruction
		wantOK bool
	}{
		{"a block", []string{"label %next"}, Instruction{Blocks: []string{"%next"}}, true},
		{"a condition and two blocks", []string{"i1 %c", "label %then", "label %else"},
			Instruction{Operands: []Operand{{Type: "i1", Value: "%c"}}, Blocks: []string{"%then", "%else"}}, true},
		{"two blocks", []string{"label %a", "label %b"}, Instruction{}, false},
		{"nothing", nil, Instruction{}, false},
		{"values for blocks", []string{"i1 %c", "%a", "%b"}, Instruction{}, false},
		{"a global for a block", []string{"label @g"}, Instruction{}, false},
		{"an untyped condition", []string{"%c", "label %a", "label %b"}, Instruction{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := &Instruction{}
			if ok := parseBr(inst, tt.parts); ok != tt.wantOK || (ok && !reflect.DeepEqual(*inst, tt.want)) {
				t.Errorf("parseBr(%q) = %+v, %v, want %+v, %v", tt.parts, *inst, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestParseSwitch(t *testing.T) {
	i32 := func(v string) Operand { return Operand{Type: "i32", Value: v} }
	tests := []struct {
		name   string
		parts  []string
		want   Instruction
		wantOK bool
	}{
		{"two cases", []string{"i32 %v", "label %d [\n    i32 1, label %one\n    i32 2, label %two\n  ]"},
			Instruction{Operands: []Operand{i32("%v"), i32("1"), i32("2")}, Blocks: []string{"%d", "%one", "%two"}}, true},
		{"no cases", []string{"i32 %v", "label %d [\n  ]"},
			Instruction{Operands: []Operand{i32("%v")}, Blocks: []string{"%d"}}, true},
		{"no default", []string{"i32 %v"}, Instruction{}, false},
		{"a default that is no label", []string{"i32 %v", "%d [\n  ]"}, Instruction{}, false},
		{"no cases list", []string{"i32 %v", "label %d"}, Instruction{}, false},
		{"an unclosed cases list", []string{"i32 %v", "label %d [\n    i32 1, label %one"}, Instruction{}, false},
		{"a case without a block", []string{"i32 %v", "label %d [\n    i32 1\n  ]"}, Instruction{}, false},
		{"a case to a value", []string{"i32 %v", "label %d [\n    i32 1, %one\n  ]"}, Instruction{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := &Instruction{}
			if ok := parseSwitch(inst, tt.parts); ok != tt.wantOK || (ok && !reflect.DeepEqual(*inst, tt.want)) {
				t.Errorf("parseSwitch(%q) = %+v, %v, want %+v, %v", tt.parts, *inst, ok, tt.want, tt.wantOK)
			}
		})
	}
}
func TestOpcode(t *testing.T) {
	tests := []struct {
		body, wantOp, wantOperands string
	}{
		{"load i32, ptr %p, align 4", "load", "i32, ptr %p, align 4"},
		{"tail call void @f()", "call", "void @f()"},
		{"musttail call i64 @g(i64 %x)", "call", "i64 @g(i64 %x)"},
		{"unreachable", "unreachable", ""},
		{"", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.body, func(t *testing.T) {
			if op, operands := opcode(tt.body); op != tt.wantOp || operands != tt.wantOperands {
				t.Errorf("opcode(%q) = %q, %q, want %q, %q", tt.body, op, operands, tt.wantOp, tt.wantOperands)
			}
		})
	}
}

func TestExtractSSAAssign(t *testing.T) {
	tests := []struct {
		name      string
		trimmed   string
		wantName  string
		wantAfter string
	}{
		{
			name:      "numeric SSA name",
			trimmed:   "%0 = call i64 @foo()",
			wantName:  "%0",
			wantAfter: "call i64 @foo()",
		},
		{
			name:      "alpha SSA name",
			trimmed:   "%foo = load i32, ptr %x",
			wantName:  "%foo",
			wantAfter: "load i32, ptr %x",
		},
		{
			name:      "dotted SSA name",
			trimmed:   "%my.var = add i32 1, 2",
			wantName:  "%my.var",
			wantAfter: "add i32 1, 2",
		},
		{
			name:      "quoted SSA name",
			trimmed:   `%"named:runtime.plainError.icmp" = icmp eq ptr %a, @b`,
			wantName:  `%"named:runtime.plainError.icmp"`,
			wantAfter: "icmp eq ptr %a, @b",
		},
		{
			name:      "hyphen and dollar, which LLVM's lexer reads",
			trimmed:   "%foo-bar$1 = add i32 1, 2",
			wantName:  "%foo-bar$1",
			wantAfter: "add i32 1, 2",
		},
		{
			name:      "underscore SSA name",
			trimmed:   "%my_val = add i32 1, 2",
			wantName:  "%my_val",
			wantAfter: "add i32 1, 2",
		},
		{
			name:      "no percent sign",
			trimmed:   "ret i32 0",
			wantName:  "",
			wantAfter: "",
		},
		{
			name:      "no equals sign",
			trimmed:   "%foo bar baz",
			wantName:  "",
			wantAfter: "",
		},
		{
			name:      "leading spaces returns empty",
			trimmed:   "  %x = add i32 1, 2",
			wantName:  "",
			wantAfter: "",
		},
		{
			name:      "empty string",
			trimmed:   "",
			wantName:  "",
			wantAfter: "",
		},
		{
			name:      "single character",
			trimmed:   "%",
			wantName:  "",
			wantAfter: "",
		},
		{
			name:      "invalid character in name",
			trimmed:   "%foo! = add i32 1, 2",
			wantName:  "",
			wantAfter: "",
		},
		{
			name:      "leading spaces without percent",
			trimmed:   "  ret void",
			wantName:  "",
			wantAfter: "",
		},
		{
			name:      "single leading space no recursion",
			trimmed:   " %x = add i32 1, 2",
			wantName:  "",
			wantAfter: "",
		},
		{
			name:      "mixed case SSA name",
			trimmed:   "%AbCd = add i32 1, 2",
			wantName:  "%AbCd",
			wantAfter: "add i32 1, 2",
		},
		{
			name:      "name with a hyphen, which LLVM's lexer reads",
			trimmed:   "%foo-bar = add i32 1, 2",
			wantName:  "%foo-bar",
			wantAfter: "add i32 1, 2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, after := extractSSAAssign(tt.trimmed)
			if name != tt.wantName {
				t.Errorf("name = %q, want %q", name, tt.wantName)
			}
			if after != tt.wantAfter {
				t.Errorf("after = %q, want %q", after, tt.wantAfter)
			}
		})
	}
}

func TestInlineAsmEnd(t *testing.T) {
	tests := []struct {
		s    string
		want int
	}{
		{`asm sideeffect "nop", ""()`, 24},
		{`asm "a(b)", "=r,r"(i64 %x)`, 18},
		{`asm "nop"()`, -1},
		{`asm "unclosed`, -1},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got := inlineAsmEnd(tt.s, 0); got != tt.want {
				t.Errorf("inlineAsmEnd(%q) = %d, want %d", tt.s, got, tt.want)
			}
		})
	}
}

func TestTryParseCall(t *testing.T) {
	tests := []struct {
		name         string
		work         string
		wantNil      bool
		wantCallee   string
		wantIndirect bool
		wantRetAttrs string
		wantRet      string
		wantArgs     string
		wantAttrs    string
		wantTail     string
	}{
		{
			name:       "function with args",
			work:       "call i64 @main.bpfGetCurrentPidTgid(ptr undef)",
			wantCallee: "main.bpfGetCurrentPidTgid",
			wantRet:    "i64",
			wantArgs:   "ptr undef",
		},
		{
			name:       "function attributes and an operand bundle after the arguments",
			work:       `call void @f(i32 1) #6 [ "deopt"(i32 0) ]`,
			wantCallee: "f",
			wantRet:    "void",
			wantArgs:   "i32 1",
			wantAttrs:  `#6 [ "deopt"(i32 0) ]`,
		},
		{
			name:         "inline assembly",
			work:         `call void asm sideeffect "}", ""()`,
			wantCallee:   `asm sideeffect "}", ""`,
			wantIndirect: true,
			wantRet:      "void",
		},
		{
			name:         "inline assembly with constraints and arguments",
			work:         `call i64 asm "mov $0, $1", "=r,r"(i64 %x) #2`,
			wantCallee:   `asm "mov $0, $1", "=r,r"`,
			wantIndirect: true,
			wantRet:      "i64",
			wantArgs:     "i64 %x",
			wantAttrs:    "#2",
		},
		{
			name:       "quoted function",
			work:       `call i64 @"github.com/kyleseneker/tinybpf/bpf.GetCurrentPidTgid"(ptr undef)`,
			wantCallee: "github.com/kyleseneker/tinybpf/bpf.GetCurrentPidTgid",
			wantRet:    "i64",
			wantArgs:   "ptr undef",
		},
		{
			name:       "quoted function with parentheses in its name",
			work:       `call void @"f(x)"(i32 1)`,
			wantCallee: "f(x)",
			wantRet:    "void",
			wantArgs:   "i32 1",
		},
		{
			name:       "tail call",
			work:       "tail call void @llvm.memset.p0.i64(ptr null, i8 0, i64 16, i1 false)",
			wantCallee: "llvm.memset.p0.i64",
			wantRet:    "void",
			wantArgs:   "ptr null, i8 0, i64 16, i1 false",
			wantTail:   "tail",
		},
		{
			name:         "musttail call with a calling convention",
			work:         "musttail call fastcc void @f()",
			wantCallee:   "f",
			wantRetAttrs: "fastcc",
			wantRet:      "void",
			wantTail:     "musttail",
		},
		{
			name:         "return attribute with parentheses",
			work:         "call noundef dereferenceable(8) ptr @f(i64 1)",
			wantCallee:   "f",
			wantRetAttrs: "noundef dereferenceable(8)",
			wantRet:      "ptr",
			wantArgs:     "i64 1",
		},
		{
			name:       "function type",
			work:       "call i32 (ptr, ...) @printf(ptr @fmt, i32 1)",
			wantCallee: "printf",
			wantRet:    "i32 (ptr, ...)",
			wantArgs:   "ptr @fmt, i32 1",
		},
		{
			name:       "nested parens in args",
			work:       "call ptr @foo(ptr inttoptr (i64 10 to ptr))",
			wantCallee: "foo",
			wantRet:    "ptr",
			wantArgs:   "ptr inttoptr (i64 10 to ptr)",
		},
		{
			name:       "metadata string with a parenthesis in args",
			work:       `call void @llvm.dbg.label(metadata !"a)b")`,
			wantCallee: "llvm.dbg.label",
			wantRet:    "void",
			wantArgs:   `metadata !"a)b"`,
		},
		{
			name:       "empty args",
			work:       "call void @bar()",
			wantCallee: "bar",
			wantRet:    "void",
		},
		{
			name:         "inttoptr callee",
			work:         "call ptr inttoptr (i64 35 to ptr)()",
			wantCallee:   "inttoptr (i64 35 to ptr)",
			wantIndirect: true,
			wantRet:      "ptr",
		},
		{
			name:         "inttoptr callee with args",
			work:         "call i64 inttoptr (i64 1 to ptr)(ptr @main.events, i32 42)",
			wantCallee:   "inttoptr (i64 1 to ptr)",
			wantIndirect: true,
			wantRet:      "i64",
			wantArgs:     "ptr @main.events, i32 42",
		},
		{
			name:         "local callee with a global argument",
			work:         "call i64 %fp(ptr @main.x)",
			wantCallee:   "%fp",
			wantIndirect: true,
			wantRet:      "i64",
			wantArgs:     "ptr @main.x",
		},
		{
			name:         "numbered local callee",
			work:         "call void %0()",
			wantCallee:   "%0",
			wantIndirect: true,
			wantRet:      "void",
		},
		{
			name:    "undef callee",
			work:    "call void undef()",
			wantNil: true,
		},
		{
			name:    "no args",
			work:    "call i32 @no_paren",
			wantNil: true,
		},
		{
			name:    "missing close paren",
			work:    "call i32 @foo(i32 42",
			wantNil: true,
		},
		{
			name:    "inttoptr with missing close paren in callee",
			work:    "call ptr inttoptr (i64 99 to ptr",
			wantNil: true,
		},
		{
			name:    "no call keyword",
			work:    "ret i32 0",
			wantNil: true,
		},
		{
			name:    "an argument without a value",
			work:    "call void @f(ptr)",
			wantNil: true,
		},
		{
			name:    "arguments not as LLVM writes them",
			work:    "call void @f(i32 1,i32 2)",
			wantNil: true,
		},
		{
			name:    "call in a quoted name",
			work:    `load ptr, ptr @"call me", align 8`,
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ci := tryParseCall(tt.work)
			if tt.wantNil {
				if ci != nil {
					t.Fatalf("expected nil, got %+v", ci)
				}
				return
			}
			if ci == nil {
				t.Fatal("unexpected nil result")
			}
			if ci.Callee != tt.wantCallee || ci.Indirect != tt.wantIndirect {
				t.Errorf("Callee, Indirect = %q, %v, want %q, %v", ci.Callee, ci.Indirect, tt.wantCallee, tt.wantIndirect)
			}
			if ci.RetAttrs != tt.wantRetAttrs || ci.RetType != tt.wantRet {
				t.Errorf("RetAttrs, RetType = %q, %q, want %q, %q", ci.RetAttrs, ci.RetType, tt.wantRetAttrs, tt.wantRet)
			}
			if args := joinOperands(ci.Args); args != tt.wantArgs || ci.Attrs != tt.wantAttrs {
				t.Errorf("Args, Attrs = %q, %q, want %q, %q", args, ci.Attrs, tt.wantArgs, tt.wantAttrs)
			}
			if ci.Tail != tt.wantTail {
				t.Errorf("Tail = %q, want %q", ci.Tail, tt.wantTail)
			}
		})
	}
}

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name   string
		s      string
		want   []Operand
		wantOK bool
	}{
		{"none", "", nil, true},
		{"typed values", "ptr noundef %ctx, i64 8",
			[]Operand{{Type: "ptr", Attrs: "noundef", Value: "%ctx"}, {Type: "i64", Value: "8"}}, true},
		{"a constant expression", "ptr getelementptr (i8, ptr @m, i64 8)",
			[]Operand{{Type: "ptr", Value: "getelementptr (i8, ptr @m, i64 8)"}}, true},
		{"metadata", `metadata !"a)b"`, []Operand{{Type: "metadata", Value: `!"a)b"`}}, true},
		{"a type without a value", "ptr", nil, false},
		{"not as LLVM writes them", "i32 1,i32 2", []Operand{{Type: "i32", Value: "1"}, {Type: "i32", Value: "2"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseArgs(tt.s)
			if ok != tt.wantOK || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseArgs(%q) = %+v, %v, want %+v, %v", tt.s, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// tryParseAlloca
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// parseAlignFromRest
// ---------------------------------------------------------------------------
