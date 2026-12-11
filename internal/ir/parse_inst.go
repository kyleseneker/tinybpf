package ir

import (
	"strconv"
	"strings"
)

// ParseInstruction classifies and parses line, a single IR instruction such as "  %0 = call i64 @f()".
func ParseInstruction(line string) *Instruction {
	trimmed := strings.TrimSpace(line)
	inst := &Instruction{Raw: line}
	inst.Metadata = extractMetaAttachments(line)

	ssaName, afterAssign := extractSSAAssign(trimmed)
	inst.SSAName = ssaName

	work := afterAssign
	if work == "" {
		work = trimmed
	}

	switch {
	case strings.Contains(work, "call "):
		if ci := tryParseCall(work); ci != nil {
			inst.Kind = InstCall
			inst.Call = ci
			return inst
		}
	case strings.Contains(work, "getelementptr"):
		if gi := tryParseGEP(work); gi != nil {
			inst.Kind = InstGEP
			inst.GEP = gi
			return inst
		}
	case strings.Contains(work, "alloca "):
		if ai := tryParseAlloca(work); ai != nil {
			inst.Kind = InstAlloca
			inst.Alloca = ai
			return inst
		}
	}

	inst.Kind = InstOther
	return inst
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

// tryParseCall parses work, an instruction after its result's name, as a call, as LLVM's grammar has one:
// [tail | musttail | notail] call [flags] [cconv] [return attributes] <type> <callee>(<args>) [function attributes],
// in which the callee is a function, such as @main.f, or a value, such as %fp or inttoptr (i64 35 to ptr). It returns
// nil if work is not such a call.
func tryParseCall(work string) *CallInst {
	tail, afterCall, ok := strings.Cut(work, "call ")
	if !ok || tail != "" && tail != "tail " && tail != "musttail " && tail != "notail " {
		return nil
	}
	ci := &CallInst{Tail: strings.TrimSpace(tail)}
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
	argsEnd := findCloseParen(afterCall, argsStart)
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
			end := findCloseParen(s, i)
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

// tryParseGEP attempts to parse a getelementptr instruction, returning nil on failure.
func tryParseGEP(work string) *GEPInst {
	gepIdx := strings.Index(work, "getelementptr")
	if gepIdx < 0 {
		return nil
	}

	gi := &GEPInst{}
	after := strings.TrimSpace(work[gepIdx+len("getelementptr"):])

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

	parts := splitGEPOperands(after)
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

	for _, idx := range parts[2:] {
		idx = strings.TrimSpace(idx)
		if strings.HasPrefix(idx, "!") {
			break // trailing metadata attachments (", !dbg !N") end the index list
		}
		if metaIdx := strings.Index(idx, "!"); metaIdx > 0 {
			idx = strings.TrimSpace(idx[:metaIdx])
		}
		if idx != "" {
			gi.Indices = append(gi.Indices, idx)
		}
	}

	return gi
}

// tryParseAlloca attempts to parse an alloca instruction, returning nil on failure.
func tryParseAlloca(work string) *AllocaInst {
	allocaIdx := strings.Index(work, "alloca ")
	if allocaIdx < 0 {
		return nil
	}

	after := strings.TrimSpace(work[allocaIdx+7:])
	ai := &AllocaInst{}

	commaIdx := strings.IndexByte(after, ',')
	if commaIdx >= 0 {
		ai.Type = strings.TrimSpace(after[:commaIdx])
		rest := after[commaIdx+1:]
		ai.Align = parseAlignFromRest(rest)
	} else {
		metaIdx := strings.Index(after, "!")
		if metaIdx > 0 {
			ai.Type = strings.TrimSpace(after[:metaIdx])
		} else {
			ai.Type = after
		}
	}

	if strings.HasPrefix(ai.Type, "[") {
		brEnd := findMatchingBrace(ai.Type, '[', ']')
		if brEnd >= 0 {
			ai.Type = ai.Type[:brEnd+1]
		}
	}

	return ai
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

// splitGEPOperands splits a GEP operand list on commas, respecting nested delimiters.
func splitGEPOperands(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := range len(s) {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if f := strings.TrimSpace(s[start:]); f != "" {
		parts = append(parts, f)
	}
	return parts
}
