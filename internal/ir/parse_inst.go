package ir

import (
	"fmt"
	"strings"
)

// ParseInstruction parses line, a single IR instruction such as "  %0 = call i64 @f()", or a debug record.
func ParseInstruction(line string) *Instruction {
	inst := &Instruction{}
	rhs := strings.TrimSpace(line)
	if strings.HasPrefix(rhs, "#dbg_") {
		return parseDebugRecord(rhs)
	}
	if name, after := extractSSAAssign(rhs); name != "" {
		inst.SSAName, rhs = name, after
	}
	var end int
	inst.Metadata, end = parseAttachments(rhs)
	body := strings.TrimRight(rhs[:end], ", ")
	inst.Op, inst.Operands = opcode(body)
	switch inst.Op {
	case "call":
		inst.Call = tryParseCall(body)
	case "getelementptr":
		inst.GEP = tryParseGEP(inst.Operands)
	case "alloca":
		inst.Alloca = parseAlloca(inst.Operands)
	}
	if inst.Call != nil || inst.GEP != nil || inst.Alloca != nil {
		inst.Operands = ""
	}
	return inst
}

// parseDebugRecord parses trimmed, a debug record such as #dbg_value(ptr %x, !12, !DIExpression(), !15), into an
// instruction whose Op is its kind and whose Operands are its arguments. One it does not read has no Op.
func parseDebugRecord(trimmed string) *Instruction {
	open := strings.IndexByte(trimmed, '(')
	if open < 0 || closeBracket(trimmed, open) != len(trimmed)-1 {
		return &Instruction{Operands: trimmed}
	}
	return &Instruction{Op: trimmed[:open], Operands: trimmed[open+1 : len(trimmed)-1]}
}

// llvmOpcodes are the opcodes of LLVM's instructions.
var llvmOpcodes = map[string]bool{
	"ret": true, "br": true, "switch": true, "indirectbr": true, "invoke": true, "resume": true, "unreachable": true,
	"cleanupret": true, "catchret": true, "catchswitch": true, "callbr": true, "fneg": true, "add": true,
	"fadd": true, "sub": true, "fsub": true, "mul": true, "fmul": true, "udiv": true, "sdiv": true, "fdiv": true,
	"urem": true, "srem": true, "frem": true, "shl": true, "lshr": true, "ashr": true, "and": true, "or": true,
	"xor": true, "extractelement": true, "insertelement": true, "shufflevector": true, "extractvalue": true,
	"insertvalue": true, "alloca": true, "load": true, "store": true, "fence": true, "cmpxchg": true,
	"atomicrmw": true, "getelementptr": true, "trunc": true, "zext": true, "sext": true, "fptrunc": true,
	"fpext": true, "fptoui": true, "fptosi": true, "uitofp": true, "sitofp": true, "ptrtoint": true,
	"ptrtoaddr": true, "inttoptr": true, "bitcast": true, "addrspacecast": true, "icmp": true, "fcmp": true,
	"phi": true, "select": true, "freeze": true, "call": true, "va_arg": true, "landingpad": true,
	"catchpad": true, "cleanuppad": true,
}

// check returns an error if inst, which line was parsed into, is not an instruction of LLVM's or a debug record, or
// is a call, getelementptr, or alloca whose parts ParseInstruction did not read.
func (inst *Instruction) check(line string) error {
	switch {
	case !llvmOpcodes[inst.Op] && !inst.DebugRecord():
		return fmt.Errorf("tinybpf does not read this line: %s", strings.TrimSpace(line))
	case inst.Op == "call" && inst.Call == nil, inst.Op == "getelementptr" && inst.GEP == nil,
		inst.Op == "alloca" && inst.Alloca == nil:
		return fmt.Errorf("tinybpf does not read this %s: %s", inst.Op, strings.TrimSpace(line))
	}
	return nil
}

// opcode splits body, an instruction after its result's name and without its metadata attachments, into its opcode
// and operands, such as "load" and "i32, ptr %p, align 4". A call's marker, such as tail in "tail call void @f()",
// comes before its opcode.
func opcode(body string) (string, string) {
	op, rest, _ := strings.Cut(body, " ")
	switch op {
	case "tail", "musttail", "notail":
		op, rest, _ = strings.Cut(strings.TrimSpace(rest), " ")
	}
	return op, strings.TrimSpace(rest)
}

// extractSSAAssign returns the local value that trimmed, an instruction, assigns, such as %0 or %"a:b", and the
// instruction after its " = ", or "", "" if it assigns none.
func extractSSAAssign(trimmed string) (string, string) {
	if len(trimmed) < 2 || trimmed[0] != '%' {
		return "", ""
	}
	end := identEnd(trimmed, 1)
	after, ok := strings.CutPrefix(trimmed[end:], " = ")
	if end == 1 || !ok {
		return "", ""
	}
	return trimmed[:end], strings.TrimSpace(after)
}

// tryParseCall parses body, a call after its result's name, as LLVM's grammar has one:
// [tail | musttail | notail] call [flags] [cconv] [return attributes] <type> <callee>(<args>) [function attributes],
// in which the callee is a function, such as @main.f, or a value, such as %fp or inttoptr (i64 35 to ptr). It returns
// nil if body has no callee or argument list, or an argument it does not read.
func tryParseCall(body string) *CallInst {
	marker, afterCall, _ := strings.Cut(body, "call ")
	ci := &CallInst{Tail: strings.TrimSpace(marker)}
	calleeStart, argsStart := callOperands(afterCall)
	if argsStart < 0 {
		return nil
	}
	ret := strings.TrimSpace(afterCall[:calleeStart])
	p := prefixEnd(ret)
	ci.RetAttrs, ci.RetType = strings.TrimSpace(ret[:p]), ret[p:]
	callee := strings.TrimSpace(afterCall[calleeStart:argsStart])
	if callee[0] == '@' {
		ci.Callee = unquoteIdent(callee[1:])
	} else {
		ci.Callee, ci.Indirect = callee, true
	}
	argsEnd := closeBracket(afterCall, argsStart)
	if argsEnd < 0 {
		return nil
	}
	var ok bool
	if ci.Args, ok = parseArgs(afterCall[argsStart+1 : argsEnd]); !ok {
		return nil
	}
	ci.Attrs = strings.TrimSpace(afterCall[argsEnd+1:])
	return ci
}

// parseArgs parses s, a call's argument list such as "ptr noundef %ctx, i64 8", into its operands, and reports
// whether each is a typed value as LLVM writes it.
func parseArgs(s string) ([]Operand, bool) {
	var args []Operand
	for _, a := range SplitOperands(s) {
		if args = append(args, ParseOperand(a)); args[len(args)-1].Value == "" {
			return nil, false
		}
	}
	return args, joinOperands(args) == s
}

// callOperands returns where the callee and the parenthesis of the arguments start in s, a call after its call
// keyword, or -1, -1 if s has no callee. The arguments' parenthesis is the first, outside others, that follows the
// callee: a function or local name, the parenthesis of a constant expression, such as inttoptr (i64 35 to ptr), or
// inline assembly's constraint string. A parenthesis that follows anything else belongs to an attribute, such as
// dereferenceable(8), or a function type.
func callOperands(s string) (int, int) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 'a':
			if strings.HasPrefix(s[i:], "asm ") && (i == 0 || s[i-1] == ' ') {
				return i, inlineAsmEnd(s, i)
			}
		case '"':
			if end := strings.IndexByte(s[i+1:], '"'); end >= 0 {
				i += end + 1
			}
		case '(':
			if start := nameBefore(s, i); start >= 0 {
				return start, i
			}
			end := closeBracket(s, i)
			if end < 0 {
				return -1, -1
			}
			if end+1 < len(s) && s[end+1] == '(' {
				word := strings.TrimRight(s[:i], " ")
				start := len(word)
				for start > 0 && IsIdentChar(word[start-1]) {
					start--
				}
				return start, end + 1
			}
			i = end
		}
	}
	return -1, -1
}

// inlineAsmEnd returns where the arguments' parenthesis follows the inline assembly callee at s[start:], such as
// asm sideeffect "nop", "", after its assembly and constraint strings, or -1 if none does.
func inlineAsmEnd(s string, start int) int {
	quoted := 0
	for i := start; i < len(s); i++ {
		switch {
		case s[i] == '"':
			end := strings.IndexByte(s[i+1:], '"')
			if end < 0 {
				return -1
			}
			i += end + 1
			quoted++
		case s[i] == '(' && quoted == 2:
			return i
		}
	}
	return -1
}

// nameBefore returns the start of the function or local name, such as @main.f, @"main$1", or %fp, that ends just
// before s[end], or -1 if none does.
func nameBefore(s string, end int) int {
	start := end
	if start > 0 && s[start-1] == '"' {
		start = strings.LastIndexByte(s[:start-1], '"')
	} else {
		for start > 0 && IsIdentChar(s[start-1]) {
			start--
		}
	}
	if start > 0 && start < end && (s[start-1] == '@' || s[start-1] == '%') {
		return start - 1
	}
	return -1
}

// tryParseGEP parses operands, a getelementptr's, returning nil if they are not a getelementptr's: a type, a typed
// pointer, and typed indices.
func tryParseGEP(operands string) *GEPInst {
	gi := &GEPInst{}
	after := operands

	if strings.HasPrefix(after, "inbounds") {
		gi.Inbounds = true
		after = strings.TrimSpace(after[len("inbounds"):])
	}

	for strings.HasPrefix(after, "nuw") || strings.HasPrefix(after, "nsw") {
		flag := after[:3]
		if gi.Flags != "" {
			gi.Flags += " "
		}
		gi.Flags += flag
		after = strings.TrimSpace(after[3:])
	}

	parts := SplitOperands(after)
	if len(parts) < 3 {
		return nil
	}

	gi.BaseType = parts[0]
	if typeEnd(gi.BaseType) != len(gi.BaseType) {
		return nil
	}
	for _, part := range parts[1:] {
		if op := ParseOperand(part); op.Value == "" || op.Attrs != "" || op.String() != part {
			return nil
		}
	}
	ptr := ParseOperand(parts[1])
	gi.PtrType, gi.Base = ptr.Type, ptr.Value
	gi.Indices = parts[2:]
	return gi
}

// parseAlloca parses operands, an alloca's.
func parseAlloca(operands string) *AllocaInst {
	end := typeEnd(operands)
	return &AllocaInst{Type: operands[:end], Align: Align(operands[end:])}
}
