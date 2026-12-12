package ir

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseInstruction parses line, a single IR instruction such as "  %0 = call i64 @f()", or a debug record. It panics
// if line is not an instruction tinybpf reads, which only a bug in its caller gives it.
func ParseInstruction(line string) *Instruction {
	inst, err := parseInstruction(line)
	if err != nil {
		panic("ir: ParseInstruction: " + err.Error())
	}
	return inst
}

// parseInstruction parses line, a single IR instruction or debug record, or returns an error if it is not one that
// tinybpf reads: one of an opcode it does not read, or whose text, written from what it read, differs.
func parseInstruction(line string) (*Instruction, error) {
	trimmed := strings.TrimSpace(line)
	inst := &Instruction{}
	ok := false
	if strings.HasPrefix(trimmed, "#dbg_") {
		ok = parseDebugRecord(inst, trimmed)
	} else {
		rhs := trimmed
		if name, after := extractSSAAssign(rhs); name != "" {
			inst.SSAName, rhs = name, after
		}
		var end int
		inst.Metadata, end = parseAttachments(rhs)
		body := strings.TrimRight(rhs[:end], ", ")
		var rest string
		inst.Op, rest = opcode(body)
		if inst.Op == "call" {
			inst.Call = tryParseCall(body)
			ok = inst.Call != nil
		} else if f := forms[inst.Op]; f != 0 {
			inst.Flags, rest = cutFlags(rest)
			ok = f.parse(inst, rest)
		}
	}
	if !ok || inst.String() != trimmed {
		return nil, fmt.Errorf("tinybpf does not read this line: %s", trimmed)
	}
	return inst, nil
}

// parseDebugRecord parses trimmed, a debug record such as #dbg_value(ptr %x, !12, !DIExpression(), !15), into inst,
// whose Op is its kind and whose Operands are its arguments, and reports whether it is one.
func parseDebugRecord(inst *Instruction, trimmed string) bool {
	open := strings.IndexByte(trimmed, '(')
	if open < 0 || closeBracket(trimmed, open) != len(trimmed)-1 {
		return false
	}
	inst.Op = trimmed[:open]
	for _, arg := range SplitOperands(trimmed[open+1 : len(trimmed)-1]) {
		inst.Operands = append(inst.Operands, ParseOperand(arg))
	}
	return true
}

// instFlags are the words that can follow an opcode, before its operands, other than a predicate or operation: the
// flags of integer arithmetic, casts, and getelementptr, fast-math flags, and the qualifiers of memory instructions.
var instFlags = map[string]bool{
	"nuw": true, "nsw": true, "exact": true, "disjoint": true, "nneg": true, "samesign": true, "inbounds": true,
	"nusw": true, "fast": true, "nnan": true, "ninf": true, "nsz": true, "arcp": true, "contract": true, "afn": true,
	"reassoc": true, "volatile": true, "atomic": true, "weak": true, "inalloca": true,
}

// cutFlags returns the flags that rest, an instruction after its opcode, starts with, and what follows them.
func cutFlags(rest string) ([]string, string) {
	var flags []string
	for {
		word, after, _ := strings.Cut(rest, " ")
		if !instFlags[word] {
			return flags, rest
		}
		flags, rest = append(flags, word), after
	}
}

// form is the grammar of the operands of an instruction, which its opcode selects.
type form int

// The forms of instructions other than calls.
const (
	formBinary       form = iota + 1 // add i64 %a, %b
	formCompare                      // icmp ult i64 %a, %b
	formUnary                        // freeze i64 %a
	formCast                         // zext i32 %a to i64
	formList                         // select i1 %c, i64 %a, i64 %b
	formLoad                         // load i32, ptr %p, align 4
	formStore                        // store i32 %v, ptr %p, align 4
	formAtomicRMW                    // atomicrmw add ptr %p, i32 1 seq_cst, align 4
	formCmpXchg                      // cmpxchg ptr %p, i32 %old, i32 %new seq_cst seq_cst, align 4
	formFence                        // fence seq_cst
	formGEP                          // getelementptr inbounds i8, ptr %p, i64 8
	formAlloca                       // alloca [16 x i8], align 8
	formPhi                          // phi i64 [ %a, %entry ], [ 0, %loop ]
	formBr                           // br i1 %c, label %then, label %else
	formSwitch                       // switch i32 %v, label %default [ i32 1, label %one ]
	formRet                          // ret i32 0
	formUnreachable                  // unreachable
	formExtractValue                 // extractvalue { i32, i64 } %s, 1
	formInsertValue                  // insertvalue { i32, i64 } %s, i64 %v, 1
)

// forms are the forms of the opcodes tinybpf reads, other than call.
var forms = map[string]form{
	"add": formBinary, "fadd": formBinary, "sub": formBinary, "fsub": formBinary, "mul": formBinary,
	"fmul": formBinary, "udiv": formBinary, "sdiv": formBinary, "fdiv": formBinary, "urem": formBinary,
	"srem": formBinary, "frem": formBinary, "shl": formBinary, "lshr": formBinary, "ashr": formBinary,
	"and": formBinary, "or": formBinary, "xor": formBinary,
	"icmp": formCompare, "fcmp": formCompare,
	"fneg": formUnary, "freeze": formUnary,
	"trunc": formCast, "zext": formCast, "sext": formCast, "fptrunc": formCast, "fpext": formCast,
	"fptoui": formCast, "fptosi": formCast, "uitofp": formCast, "sitofp": formCast, "ptrtoint": formCast,
	"ptrtoaddr": formCast, "inttoptr": formCast, "bitcast": formCast, "addrspacecast": formCast,
	"select": formList, "extractelement": formList, "insertelement": formList, "shufflevector": formList,
	"load": formLoad, "store": formStore, "atomicrmw": formAtomicRMW, "cmpxchg": formCmpXchg, "fence": formFence,
	"getelementptr": formGEP, "alloca": formAlloca, "phi": formPhi, "br": formBr, "switch": formSwitch,
	"ret": formRet, "unreachable": formUnreachable, "extractvalue": formExtractValue,
	"insertvalue": formInsertValue,
}

// parse parses rest, an instruction of form f after its opcode and flags, into inst, and reports whether rest is one.
func (f form) parse(inst *Instruction, rest string) bool {
	switch f {
	case formPhi:
		end := typeEnd(rest)
		return parseIncoming(inst, rest[:end], SplitOperands(rest[end:]))
	case formBr:
		return parseBr(inst, SplitOperands(rest))
	case formSwitch:
		return parseSwitch(inst, SplitOperands(rest))
	case formFence:
		return cutAtomicTail(inst, rest) == ""
	case formUnreachable:
		return rest == ""
	case formRet:
		if rest == "void" {
			return true
		}
	}
	parts, ok := f.cutHead(inst, rest)
	if !ok {
		return false
	}
	if f == formBinary || f == formCompare {
		if len(parts) != 2 {
			return false
		}
		x, ok := typedValue(parts[0])
		inst.Operands = []Operand{x, {Type: x.Type, Value: parts[1]}}
		return ok
	}
	for _, part := range cutTail(inst, f, parts) {
		op, ok := typedValue(part)
		if !ok {
			return false
		}
		inst.Operands = append(inst.Operands, op)
	}
	return f.operandCountOK(len(inst.Operands))
}

// cutHead cuts what precedes or follows the operands of rest, an instruction of form f after its opcode and flags,
// into inst, other than its tail: a comparison's predicate or an atomicrmw's operation, a cast's result type, and the
// element type of a load, getelementptr, or alloca. It returns the operands, and whether rest has what f needs.
func (f form) cutHead(inst *Instruction, rest string) ([]string, bool) {
	switch f {
	case formCompare, formAtomicRMW:
		inst.Pred, rest, _ = strings.Cut(rest, " ")
	case formCast:
		i := strings.LastIndex(rest, " to ")
		if i < 0 {
			return nil, false
		}
		inst.Type = rest[i+len(" to "):]
		return []string{rest[:i]}, true
	case formLoad, formGEP, formAlloca:
		parts := SplitOperands(rest)
		if len(parts) == 0 || typeEnd(parts[0]) != len(parts[0]) {
			return nil, false
		}
		inst.Type = parts[0]
		return parts[1:], true
	}
	return SplitOperands(rest), true
}

// operandCountOK reports whether an instruction of form f, other than a phi, br, or switch, can have n typed operands.
func (f form) operandCountOK(n int) bool {
	switch f {
	case formUnary, formCast, formLoad, formRet, formExtractValue:
		return n == 1
	case formStore, formAtomicRMW, formInsertValue:
		return n == 2
	case formCmpXchg:
		return n == 3
	case formAlloca:
		return n <= 1
	case formList, formGEP:
		return n > 0
	}
	return false
}

// cutTail cuts what follows the typed operands in parts, an instruction of form f's, into inst: an atomic
// instruction's sync scope and ordering, which follow its last operand, a memory instruction's alignment, and an
// aggregate instruction's indices. It returns the parts that remain, or one that no typed value is if parts end in
// something else.
func cutTail(inst *Instruction, f form, parts []string) []string {
	switch f {
	case formExtractValue, formInsertValue:
		n := 1
		if f == formInsertValue {
			n = 2
		}
		if len(parts) <= n {
			return append(parts, "")
		}
		for _, idx := range parts[n:] {
			if _, err := strconv.ParseUint(idx, 10, 32); err != nil {
				return append(parts, "")
			}
		}
		inst.Indices = parts[n:]
		return parts[:n]
	case formLoad, formStore, formAtomicRMW, formCmpXchg, formAlloca:
		if n := len(parts); n > 0 {
			if a, ok := strings.CutPrefix(parts[n-1], "align "); ok {
				if inst.Align, _ = strconv.Atoi(a); inst.Align <= 0 {
					return append(parts, "")
				}
				parts = parts[:n-1]
			}
		}
		if n := len(parts); n > 0 && f != formAlloca {
			parts[n-1] = cutAtomicTail(inst, parts[n-1])
		}
	}
	return parts
}

// orderings are the orderings of atomic instructions.
var orderings = map[string]bool{
	"unordered": true, "monotonic": true, "acquire": true, "release": true, "acq_rel": true, "seq_cst": true,
}

// cutAtomicTail cuts the ordering or orderings, and the sync scope before them, that end s, such as
// `ptr %p syncscope("singlethread") seq_cst`, into inst, and returns what precedes them.
func cutAtomicTail(inst *Instruction, s string) string {
	var orders []string
	for s != "" {
		i := strings.LastIndexByte(s, ' ')
		if !orderings[s[i+1:]] {
			break
		}
		orders = append([]string{s[i+1:]}, orders...)
		s = s[:max(i, 0)]
	}
	inst.Ordering = strings.Join(orders, " ")
	i := strings.LastIndexByte(s, ' ')
	if scope, ok := strings.CutPrefix(s[i+1:], `syncscope("`); ok && strings.HasSuffix(scope, `")`) {
		inst.SyncScope = strings.TrimSuffix(scope, `")`)
		s = s[:max(i, 0)]
	}
	return s
}

// typedValue parses s, a typed value such as i64 %x, and reports whether it is one.
func typedValue(s string) (Operand, bool) {
	op := ParseOperand(s)
	return op, op.Type != "" && op.Attrs == "" && op.Value != ""
}

// parseIncoming parses pairs, a phi's incoming values and blocks such as [ %a, %entry ], whose type is typ, into
// inst, and reports whether there is at least one and each is a pair.
func parseIncoming(inst *Instruction, typ string, pairs []string) bool {
	for _, pair := range pairs {
		inner, open := strings.CutPrefix(pair, "[ ")
		inner, closed := strings.CutSuffix(inner, " ]")
		ops := SplitOperands(inner)
		if !open || !closed || len(ops) != 2 || !IsLocal(ops[1]) {
			return false
		}
		inst.Operands = append(inst.Operands, Operand{Type: typ, Value: ops[0]})
		inst.Blocks = append(inst.Blocks, ops[1])
	}
	return typ != "" && len(pairs) > 0
}

// parseBr parses parts, a br's operands, into inst: a block, or a condition and two blocks.
func parseBr(inst *Instruction, parts []string) bool {
	switch len(parts) {
	case 1:
	case 3:
		cond, ok := typedValue(parts[0])
		if !ok {
			return false
		}
		inst.Operands, parts = []Operand{cond}, parts[1:]
	default:
		return false
	}
	for _, part := range parts {
		block, ok := strings.CutPrefix(part, "label ")
		if !ok || !IsLocal(block) {
			return false
		}
		inst.Blocks = append(inst.Blocks, block)
	}
	return true
}

// parseSwitch parses parts, a switch's operands, such as "i32 %v" and "label %default [ ... ]", whose cases LLVM
// writes one to a line, into inst: the value and the cases' values in Operands, and the default and the cases' blocks
// in Blocks.
func parseSwitch(inst *Instruction, parts []string) bool {
	if len(parts) != 2 {
		return false
	}
	v, ok := typedValue(parts[0])
	dest, isLabel := strings.CutPrefix(parts[1], "label ")
	dest, cases, open := strings.Cut(dest, " [")
	cases, closed := strings.CutSuffix(cases, "]")
	if !ok || !isLabel || !open || !closed || !IsLocal(dest) {
		return false
	}
	inst.Operands, inst.Blocks = []Operand{v}, []string{dest}
	for _, line := range strings.Split(cases, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		c := SplitOperands(line)
		if len(c) != 2 {
			return false
		}
		val, ok := typedValue(c[0])
		block, isLabel := strings.CutPrefix(c[1], "label ")
		if !ok || !isLabel || !IsLocal(block) {
			return false
		}
		inst.Operands, inst.Blocks = append(inst.Operands, val), append(inst.Blocks, block)
	}
	return true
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
