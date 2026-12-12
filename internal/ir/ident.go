package ir

import "strings"

// IsIdentChar reports whether c may appear in a bare identifier after its @ or % sigil, as LLVM's lexer reads one: a
// letter, a digit, or one of "-$._".
func IsIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '$' || c == '.' || c == '_'
}

// identEnd returns the end of the identifier at s[start], just after its @ or % sigil. A quoted name, such as
// @"github.com/kyleseneker/tinybpf/bpf.MapLookupElem", ends after its closing quote. It returns start if there is
// no identifier.
func identEnd(s string, start int) int {
	if start < len(s) && s[start] == '"' {
		if end := strings.IndexByte(s[start+1:], '"'); end >= 0 {
			return start + end + 2
		}
		return start
	}
	end := start
	for end < len(s) && IsIdentChar(s[end]) {
		end++
	}
	return end
}

// unquoteIdent strips the quotes from a quoted identifier name.
func unquoteIdent(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// quoteIdent returns name as LLVM writes it after an @ or % sigil: bare when it starts with no digit and each of its
// characters is a letter, a digit, or one of "-._", and quoted otherwise. LLVM's lexer also reads $ in a bare name,
// but its printer quotes one, as TinyGo's @"main$string" is.
func quoteIdent(name string) string {
	if name == "" || name[0] >= '0' && name[0] <= '9' {
		return `"` + name + `"`
	}
	for i := range len(name) {
		if c := name[i]; !IsIdentChar(c) || c == '$' {
			return `"` + name + `"`
		}
	}
	return name
}

// Ref returns the reference to the global or function named name, as LLVM writes it: @main.x, or @"main$string".
func Ref(name string) string {
	return "@" + quoteIdent(name)
}

// RefName returns the name of the global or function that ref, a reference such as @main.x or @"main$string",
// refers to, or "" if ref refers to none, as a local %x or a constant does.
func RefName(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || ref[0] != '@' {
		return ""
	}
	return unquoteIdent(ref[1:identEnd(ref, 1)])
}

// LocalRef returns the reference to the local value named name, as LLVM writes it: %data, or %"a b".
func LocalRef(name string) string {
	return "%" + quoteIdent(name)
}

// IsLocal reports whether v, a value, is a local value, such as %5, %data, or %"a b".
func IsLocal(v string) bool {
	return len(v) > 1 && v[0] == '%' && identEnd(v, 1) == len(v)
}

// LocalName returns the name of the local value v, such as data for %data or a b for %"a b", or "" if v is not one.
func LocalName(v string) string {
	if !IsLocal(v) {
		return ""
	}
	return unquoteIdent(v[1:])
}

// globalRef is a reference to a global or function in IR text: the text from start to end refers to name.
type globalRef struct {
	start, end int
	name       string
}

// globalRefSpans returns the references to globals and functions in s, IR text, in order: each @ and the name after it,
// outside quoted text, such as a string constant, a quoted local name, or an attribute's value, and comments.
func globalRefSpans(s string) []globalRef {
	var refs []globalRef
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			end := strings.IndexByte(s[i+1:], '"')
			if end < 0 {
				return refs
			}
			i += end + 1
		case ';':
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				return refs
			}
			i += end
		case '@':
			if end := identEnd(s, i+1); end > i+1 {
				refs = append(refs, globalRef{start: i, end: end, name: unquoteIdent(s[i+1 : end])})
				i = end - 1
			}
		}
	}
	return refs
}

// GlobalRefs returns the name of each global or function that s, IR text, refers to, in order, once for each time s
// refers to it.
func GlobalRefs(s string) []string {
	var names []string
	for _, r := range globalRefSpans(s) {
		names = append(names, r.name)
	}
	return names
}

// RenameRefs returns s, IR text, with each reference to a global or function that renames maps from its old name to
// a new one referring to it by its new name.
func RenameRefs(s string, renames map[string]string) string {
	var b strings.Builder
	last := 0
	for _, r := range globalRefSpans(s) {
		if name, ok := renames[r.name]; ok {
			b.WriteString(s[last:r.start])
			b.WriteString(Ref(name))
			last = r.end
		}
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}
