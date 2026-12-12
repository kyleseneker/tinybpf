package ir

import (
	"strconv"
	"strings"
)

// ParseInstruction parses line, a single IR instruction such as "  %0 = call i64 @f()".
func ParseInstruction(line string) *Instruction {
	inst := &Instruction{Raw: line}
	rhs := strings.TrimSpace(line)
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
	return inst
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

// extractSSAAssign splits "%name = rest" into the SSA name and the right-hand side.
func extractSSAAssign(trimmed string) (string, string) {
	if len(trimmed) < 2 || trimmed[0] != '%' {
		return "", ""
	}
	eqIdx := strings.Index(trimmed, " = ")
	if eqIdx < 0 {
		return "", ""
	}
	name := trimmed[:eqIdx]
	if !isValidSSAName(name) {
		return "", ""
	}
	return name, strings.TrimSpace(trimmed[eqIdx+3:])
}

// isValidSSAName reports whether name is a valid SSA name (e.g. "%foo").
func isValidSSAName(name string) bool {
	if len(name) < 2 || name[0] != '%' {
		return false
	}
	for i := 1; i < len(name); i++ {
		if !IsIdentChar(name[i]) {
			return false
		}
	}
	return true
}

// tryParseCall parses body, a call after its result's name, as LLVM's grammar has one:
// [tail | musttail | notail] call [flags] [cconv] [return attributes] <type> <callee>(<args>) [function attributes],
// in which the callee is a function, such as @main.f, or a value, such as %fp or inttoptr (i64 35 to ptr). It returns
// nil if body has no callee or argument list.
func tryParseCall(body string) *CallInst {
	marker, afterCall, _ := strings.Cut(body, "call ")
	ci := &CallInst{Tail: strings.TrimSpace(marker)}
	calleeStart, argsStart := callOperands(afterCall)
	if argsStart < 0 {
		return nil
	}
	ci.RetType = strings.TrimSpace(afterCall[:calleeStart])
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
	ci.Args = afterCall[argsStart+1 : argsEnd]
	return ci
}

// callOperands returns where the callee and the parenthesis of the arguments start in s, a call after its call
// keyword, or -1, -1 if s has no callee. The arguments' parenthesis is the first, outside others, that follows the
// callee: a function or local name, or the parenthesis of a constant expression, such as inttoptr (i64 35 to ptr). A
// parenthesis that follows anything else belongs to an attribute, such as dereferenceable(8), or a function type.
func callOperands(s string) (int, int) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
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

// tryParseGEP parses operands, a getelementptr's, returning nil if they are not a getelementptr's.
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

	ptrParts := strings.Fields(parts[1])
	if len(ptrParts) >= 2 {
		gi.PtrType = ptrParts[0]
		gi.Base = ptrParts[1]
	} else if len(ptrParts) == 1 {
		gi.Base = ptrParts[0]
	}

	gi.Indices = parts[2:]

	return gi
}

// parseAlloca parses operands, an alloca's.
func parseAlloca(operands string) *AllocaInst {
	end := typeEnd(operands)
	return &AllocaInst{Type: operands[:end], Align: parseAlignFromRest(operands[end:])}
}

// parseAlignFromRest extracts an alignment value from a trailing "align N" clause.
func parseAlignFromRest(rest string) int {
	idx := strings.Index(rest, "align ")
	if idx < 0 {
		return 0
	}
	start := idx + 6
	end := start
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == start {
		return 0
	}
	n, _ := strconv.Atoi(rest[start:end])
	return n
}
