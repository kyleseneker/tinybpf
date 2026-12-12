package ir

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseInstruction(t *testing.T) {
	tests := []struct {
		name         string
		line         string
		wantOp       string
		wantOperands string
		wantSSA      string
		wantCall     bool
		wantGEP      bool
		wantAlc      bool
	}{
		{
			name:         "call with SSA assignment",
			line:         "  %0 = call i64 @main.bpfGetCurrentPidTgid(ptr undef)",
			wantOp:       "call",
			wantOperands: "",
			wantSSA:      "%0",
			wantCall:     true,
		},
		{
			name:         "call without SSA assignment",
			line:         "  call void @llvm.memset.p0.i64(ptr null, i8 0, i64 16, i1 false)",
			wantOp:       "call",
			wantOperands: "",
			wantSSA:      "",
			wantCall:     true,
		},
		{
			name:         "getelementptr with SSA",
			line:         "  %1 = getelementptr inbounds i8, ptr %core, i64 4",
			wantOp:       "getelementptr",
			wantOperands: "",
			wantSSA:      "%1",
			wantGEP:      true,
		},
		{
			name:         "alloca with SSA",
			line:         "  %core = alloca %main.bpfCoreTaskStruct, align 4",
			wantOp:       "alloca",
			wantOperands: "",
			wantSSA:      "%core",
			wantAlc:      true,
		},
		{
			name:         "ret",
			line:         "  ret i32 0",
			wantOp:       "ret",
			wantOperands: "i32 0",
			wantSSA:      "",
		},
		{
			name:         "store",
			line:         "  store i32 42, ptr %x",
			wantOp:       "store",
			wantOperands: "i32 42, ptr %x",
			wantSSA:      "",
		},
		{
			name:         "load with SSA",
			line:         "  %val = load i32, ptr %pid_ptr",
			wantOp:       "load",
			wantOperands: "i32, ptr %pid_ptr",
			wantSSA:      "%val",
		},
		{
			name:         "debug record",
			line:         "    #dbg_value(ptr %x, !12, !DIExpression(), !15)",
			wantOp:       "#dbg_value",
			wantOperands: "ptr %x, !12, !DIExpression(), !15",
		},
		{
			name:         "empty",
			line:         "",
			wantOp:       "",
			wantOperands: "",
			wantSSA:      "",
		},
		{
			name:         "call via inttoptr",
			line:         "  %task = call ptr inttoptr (i64 35 to ptr)()",
			wantOp:       "call",
			wantOperands: "",
			wantSSA:      "%task",
			wantCall:     true,
		},
		{
			name:         "getelementptr without SSA",
			line:         "  getelementptr inbounds i8, ptr %p, i64 0",
			wantOp:       "getelementptr",
			wantOperands: "",
			wantGEP:      true,
		},
		{
			name:         "alloca without SSA",
			line:         "  alloca i32, align 4",
			wantOp:       "alloca",
			wantOperands: "",
			wantAlc:      true,
		},
		{
			name:         "tail call with attachments",
			line:         "  %r = tail call i64 @f(i64 1) #3, !dbg !7",
			wantOp:       "call",
			wantOperands: "",
			wantSSA:      "%r",
			wantCall:     true,
		},
		{
			name:         "store to a constant getelementptr",
			line:         "  store i32 0, ptr getelementptr (i8, ptr @g, i64 4), align 4, !dbg !5",
			wantOp:       "store",
			wantOperands: "i32 0, ptr getelementptr (i8, ptr @g, i64 4), align 4",
		},
		{
			name:         "load with a call in a quoted name",
			line:         `  %v = load i32, ptr @"call x", align 4`,
			wantOp:       "load",
			wantOperands: `i32, ptr @"call x", align 4`,
			wantSSA:      "%v",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := ParseInstruction(tt.line)
			if inst.Op != tt.wantOp || inst.Operands != tt.wantOperands {
				t.Errorf("Op, Operands = %q, %q, want %q, %q", inst.Op, inst.Operands, tt.wantOp, tt.wantOperands)
			}
			if inst.SSAName != tt.wantSSA {
				t.Errorf("SSAName = %q, want %q", inst.SSAName, tt.wantSSA)
			}
			if (inst.Call != nil) != tt.wantCall {
				t.Errorf("Call non-nil = %v, want %v", inst.Call != nil, tt.wantCall)
			}
			if (inst.GEP != nil) != tt.wantGEP {
				t.Errorf("GEP non-nil = %v, want %v", inst.GEP != nil, tt.wantGEP)
			}
			if (inst.Alloca != nil) != tt.wantAlc {
				t.Errorf("Alloca non-nil = %v, want %v", inst.Alloca != nil, tt.wantAlc)
			}
			if got := inst.String(); got != strings.TrimSpace(tt.line) {
				t.Errorf("String() = %q, want %q", got, strings.TrimSpace(tt.line))
			}
		})
	}
}

func TestParseDebugRecord(t *testing.T) {
	tests := []struct {
		name    string
		trimmed string
		want    Instruction
	}{
		{"a value", "#dbg_value(ptr %x, !12, !DIExpression(), !15)",
			Instruction{Op: "#dbg_value", Operands: "ptr %x, !12, !DIExpression(), !15"}},
		{"a fragment", "#dbg_value(i64 %b.len, !6713, !DIExpression(DW_OP_LLVM_fragment, 64, 64), !6714)",
			Instruction{Op: "#dbg_value", Operands: "i64 %b.len, !6713, !DIExpression(DW_OP_LLVM_fragment, 64, 64), !6714"}},
		{"a declaration", "#dbg_declare(ptr %p, !3, !DIExpression(), !4)",
			Instruction{Op: "#dbg_declare", Operands: "ptr %p, !3, !DIExpression(), !4"}},
		{"no arguments", "#dbg_value", Instruction{Operands: "#dbg_value"}},
		{"text after the arguments", "#dbg_value(ptr %x, !1, !DIExpression(), !2) x",
			Instruction{Operands: "#dbg_value(ptr %x, !1, !DIExpression(), !2) x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseDebugRecord(tt.trimmed); !reflect.DeepEqual(*got, tt.want) {
				t.Errorf("parseDebugRecord(%q) = %+v, want %+v", tt.trimmed, *got, tt.want)
			}
		})
	}
}

func TestInstructionCheck(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		wantErr string // "" for none
	}{
		{"an instruction", "  ret void", ""},
		{"a debug record", "    #dbg_value(ptr %x, !1, !DIExpression(), !2)", ""},
		{"an unknown opcode", "  frobnicate i32 %x", "tinybpf does not read this line: frobnicate i32 %x"},
		{"a debug record it does not read", "    #dbg_value", "tinybpf does not read this line: #dbg_value"},
		{"a call it does not read", "  call void", "tinybpf does not read this call: call void"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ParseInstruction(tt.line).check(tt.line)
			if got := fmt.Sprint(err); tt.wantErr == "" && err != nil || tt.wantErr != "" && got != tt.wantErr {
				t.Errorf("check() = %v, want %q", err, tt.wantErr)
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

func TestTryParseGEP(t *testing.T) {
	tests := []struct {
		name         string
		operands     string
		wantNil      bool
		wantInbounds bool
		wantFlags    string
		wantBaseType string
		wantPtrType  string
		wantBase     string
		wantIndices  []string
	}{
		{
			name:         "inbounds with two indices",
			operands:     "inbounds %main.bpfCoreTaskStruct, ptr %task, i32 0, i32 0",
			wantInbounds: true,
			wantBaseType: "%main.bpfCoreTaskStruct",
			wantPtrType:  "ptr",
			wantBase:     "%task",
			wantIndices:  []string{"i32 0", "i32 0"},
		},
		{
			name:         "inbounds single index",
			operands:     "inbounds i8, ptr %core, i64 4",
			wantInbounds: true,
			wantBaseType: "i8",
			wantPtrType:  "ptr",
			wantBase:     "%core",
			wantIndices:  []string{"i64 4"},
		},
		{
			name:         "nuw flag",
			operands:     "inbounds nuw i8, ptr %p, i64 8",
			wantInbounds: true,
			wantFlags:    "nuw",
			wantBaseType: "i8",
			wantPtrType:  "ptr",
			wantBase:     "%p",
			wantIndices:  []string{"i64 8"},
		},
		{
			name:         "nuw nsw flags",
			operands:     "nuw nsw i8, ptr %p, i64 8",
			wantInbounds: false,
			wantFlags:    "nuw nsw",
			wantBaseType: "i8",
			wantPtrType:  "ptr",
			wantBase:     "%p",
			wantIndices:  []string{"i64 8"},
		},
		{
			name:     "too few parts returns nil",
			operands: "i8, ptr %p",
			wantNil:  true,
		},
		{
			name:         "no inbounds, no flags",
			operands:     "i8, ptr %p, i64 0",
			wantInbounds: false,
			wantBaseType: "i8",
			wantPtrType:  "ptr",
			wantBase:     "%p",
			wantIndices:  []string{"i64 0"},
		},
		{
			name:         "three indices",
			operands:     "inbounds %struct.T, ptr %s, i32 0, i32 1, i32 2",
			wantInbounds: true,
			wantBaseType: "%struct.T",
			wantPtrType:  "ptr",
			wantBase:     "%s",
			wantIndices:  []string{"i32 0", "i32 1", "i32 2"},
		},
		{
			name:     "an untyped pointer",
			operands: "i8, %p, i64 0",
			wantNil:  true,
		},
		{
			name:     "a pointer it does not read",
			operands: "0, ( 0 ), 0",
			wantNil:  true,
		},
		{
			name:     "an untyped index",
			operands: "i8, ptr %p, 0",
			wantNil:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gi := tryParseGEP(tt.operands)
			if tt.wantNil {
				if gi != nil {
					t.Fatalf("expected nil, got %+v", gi)
				}
				return
			}
			if gi == nil {
				t.Fatal("unexpected nil result")
			}
			if gi.Inbounds != tt.wantInbounds {
				t.Errorf("Inbounds = %v, want %v", gi.Inbounds, tt.wantInbounds)
			}
			if gi.Flags != tt.wantFlags {
				t.Errorf("Flags = %q, want %q", gi.Flags, tt.wantFlags)
			}
			if gi.BaseType != tt.wantBaseType {
				t.Errorf("BaseType = %q, want %q", gi.BaseType, tt.wantBaseType)
			}
			if gi.PtrType != tt.wantPtrType {
				t.Errorf("PtrType = %q, want %q", gi.PtrType, tt.wantPtrType)
			}
			if gi.Base != tt.wantBase {
				t.Errorf("Base = %q, want %q", gi.Base, tt.wantBase)
			}
			if len(gi.Indices) != len(tt.wantIndices) {
				t.Fatalf("Indices len = %d, want %d: %v", len(gi.Indices), len(tt.wantIndices), gi.Indices)
			}
			for i := range tt.wantIndices {
				if gi.Indices[i] != tt.wantIndices[i] {
					t.Errorf("Indices[%d] = %q, want %q", i, gi.Indices[i], tt.wantIndices[i])
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// tryParseAlloca
// ---------------------------------------------------------------------------

func TestParseAlloca(t *testing.T) {
	tests := []struct {
		name      string
		operands  string
		wantType  string
		wantAlign int
	}{
		{
			name:      "struct type with align",
			operands:  "%main.bpfCoreTaskStruct, align 4",
			wantType:  "%main.bpfCoreTaskStruct",
			wantAlign: 4,
		},
		{
			name:      "simple type without align",
			operands:  "i32",
			wantType:  "i32",
			wantAlign: 0,
		},
		{
			name:      "array type",
			operands:  "[16 x i8], align 1",
			wantType:  "[16 x i8]",
			wantAlign: 1,
		},
		{
			name:      "align 8",
			operands:  "i8, align 8",
			wantType:  "i8",
			wantAlign: 8,
		},
		{
			name:      "array type with nested bracket",
			operands:  "[4 x [2 x i32]], align 4",
			wantType:  "[4 x [2 x i32]]",
			wantAlign: 4,
		},
		{
			name:      "comma but no align",
			operands:  "i32, addrspace(5)",
			wantType:  "i32",
			wantAlign: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ai := parseAlloca(tt.operands)
			if ai.Type != tt.wantType {
				t.Errorf("Type = %q, want %q", ai.Type, tt.wantType)
			}
			if ai.Align != tt.wantAlign {
				t.Errorf("Align = %d, want %d", ai.Align, tt.wantAlign)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// parseAlignFromRest
// ---------------------------------------------------------------------------
