package ir

import (
	"strconv"
	"strings"
)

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

// opensBracket reports whether s opens a bracket, outside quoted text, that it does not close, as the first line of a
// switch, whose cases follow one to a line, does.
func opensBracket(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			end := strings.IndexByte(s[i+1:], '"')
			if end < 0 {
				return false
			}
			i += end + 1
		case '(', '[', '{', '<':
			end := closeBracket(s, i)
			if end < 0 {
				return true
			}
			i = end
		}
	}
	return false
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

// ParseOperand parses s, a typed value such as "i32 7", "ptr nonnull align 8 @counts",
// "{ ptr, ptr } { ptr null, ptr @f }", or `%"bpf.Map[uint32, uint64]" zeroinitializer`, into its type, the attributes
// between them, and its value.
func ParseOperand(s string) Operand {
	s = strings.TrimSpace(s)
	end := typeEnd(s)
	rest := strings.TrimSpace(s[end:])
	p := prefixEnd(rest)
	return Operand{Type: s[:end], Attrs: strings.TrimSpace(rest[:p]), Value: strings.TrimSpace(rest[p:])}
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

// wordEnd returns where the word that s starts with ends: at the first space, line break, or comma outside brackets
// and quoted text, so that dereferenceable(8) or "frame-pointer"="all" is one word.
func wordEnd(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', ',':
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

// nextWord returns the bounds of the first word of s at or after i, or len(s), len(s) if there is none. Spaces, line
// breaks, and commas separate words.
func nextWord(s string, i int) (int, int) {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == ',') {
		i++
	}
	return i, i + wordEnd(s[i:])
}

// Words splits s, such as an attribute list or an instruction's operands, at spaces, line breaks, and commas outside
// brackets and quoted text, so that dereferenceable(8), "frame-pointer"="all", and { i32 1, i32 2 } are each one word.
func Words(s string) []string {
	var words []string
	for start, end := nextWord(s, 0); start < len(s); start, end = nextWord(s, end) {
		words = append(words, s[start:end])
	}
	return words
}

// clause returns the word that follows key in s, such as ".maps" for section in `global i32 0, section ".maps"`, or
// "" if key is not a word of s.
func clause(s, key string) string {
	words := Words(s)
	for i := 1; i < len(words); i++ {
		if words[i-1] == key {
			return words[i]
		}
	}
	return ""
}

// Align returns the alignment in s's align clause, such as 8 in "noalias align 8 ptr" or "i32, align 8", or 0 if s
// has none.
func Align(s string) int {
	n, _ := strconv.Atoi(clause(s, "align"))
	return n
}

// prefixEnd returns where the words that can come before a type in s end, such as after "noalias align 8 " in
// "noalias align 8 ptr".
func prefixEnd(s string) int {
	i := 0
	for {
		start, end := nextWord(s, i)
		name, _, _ := strings.Cut(s[start:end], "(")
		if !typePrefixes[name] {
			return start
		}
		if name == "align" || name == "cc" {
			_, end = nextWord(s, end)
		}
		i = end
	}
}

// typePrefixes are the words that can come before a type: in a define line, linkage, visibility, and calling
// convention keywords; in a call, fast-math flags and a calling convention; and the return or parameter attributes
// before a return type or an operand's value, such as noundef or align 8. An attribute with arguments, such as
// dereferenceable(8), is named by its word before the parenthesis.
var typePrefixes = map[string]bool{
	"private": true, "internal": true, "available_externally": true, "linkonce": true, "weak": true, "common": true,
	"appending": true, "extern_weak": true, "linkonce_odr": true, "weak_odr": true, "external": true,
	"dso_local": true, "dso_preemptable": true, "default": true, "hidden": true, "protected": true,
	"dllimport": true, "dllexport": true, "unnamed_addr": true, "local_unnamed_addr": true,
	"ccc": true, "fastcc": true, "coldcc": true, "cc": true,
	"nnan": true, "ninf": true, "nsz": true, "arcp": true, "contract": true, "afn": true, "reassoc": true, "fast": true,
	"noundef": true, "zeroext": true, "signext": true, "noext": true, "inreg": true, "noalias": true, "nonnull": true,
	"dereferenceable": true, "dereferenceable_or_null": true, "align": true, "alignstack": true, "range": true,
	"nofpclass": true, "byval": true, "byref": true, "preallocated": true, "inalloca": true, "sret": true,
	"elementtype": true, "captures": true, "nocapture": true, "nofree": true, "nest": true, "returned": true,
	"swiftself": true, "swiftasync": true, "swifterror": true, "immarg": true, "allocalign": true, "allocptr": true,
	"readnone": true, "readonly": true, "writeonly": true, "writable": true, "initializes": true,
	"dead_on_unwind": true, "dead_on_return": true,
}
