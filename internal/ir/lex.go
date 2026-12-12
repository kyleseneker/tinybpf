package ir

import "strings"

// closeBracket returns the index of the bracket that closes the one at s[i], a parenthesis, square bracket, brace, or
// angle bracket, or -1 if none does. Brackets in quoted text, such as c"a}b" or @"f(x)", don't count; LLVM writes a
// quote in a string as \22.
func closeBracket(s string, i int) int {
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '"':
			end := strings.IndexByte(s[j+1:], '"')
			if end < 0 {
				return -1
			}
			j += end + 1
		case '(', '[', '{', '<':
			depth++
		case ')', ']', '}', '>':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

// SplitOperands splits s, a list such as a call's arguments, a struct's fields, or an aggregate constant's elements,
// at its commas outside brackets and quoted text, and trims each operand. Empty operands are dropped.
func SplitOperands(s string) []string {
	var ops []string
	add := func(op string) {
		if op = strings.TrimSpace(op); op != "" {
			ops = append(ops, op)
		}
	}
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			end := strings.IndexByte(s[i+1:], '"')
			if end < 0 {
				i = len(s)
				break
			}
			i += end + 1
		case '(', '[', '{', '<':
			end := closeBracket(s, i)
			if end < 0 {
				i = len(s)
				break
			}
			i = end
		case ',':
			add(s[start:i])
			start = i + 1
		}
	}
	add(s[start:])
	return ops
}

// SplitTypedValue splits a typed value, such as "i32 7", "{ ptr, ptr } { ptr null, ptr @f }", or
// `%"bpf.Map[uint32, uint64]" zeroinitializer`, into its type and the rest.
func SplitTypedValue(s string) (string, string) {
	s = strings.TrimSpace(s)
	end := typeEnd(s)
	return strings.TrimSpace(s[:end]), strings.TrimSpace(s[end:])
}

// typeEnd returns where the type that s starts with ends: a named type such as %main.event or %"a b", a bracketed
// type such as [4 x i8], { i32, ptr }, or <{ i8 }>, or a word such as i32, ptr, or double.
func typeEnd(s string) int {
	switch {
	case s == "":
		return 0
	case s[0] == '%':
		return identEnd(s, 1)
	case strings.IndexByte("[{<", s[0]) >= 0:
		if end := closeBracket(s, 0); end >= 0 {
			return end + 1
		}
		return 0
	}
	return identEnd(s, 0)
}

// wordEnd returns where the word that s starts with ends: at the first space outside brackets and quoted text, so
// that dereferenceable(8) or "frame-pointer"="all" is one word.
func wordEnd(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t':
			return i
		case '"':
			end := strings.IndexByte(s[i+1:], '"')
			if end < 0 {
				return len(s)
			}
			i += end + 1
		case '(', '[', '{', '<':
			end := closeBracket(s, i)
			if end < 0 {
				return len(s)
			}
			i = end
		}
	}
	return len(s)
}
