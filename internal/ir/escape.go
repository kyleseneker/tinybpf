package ir

import (
	"strconv"
	"strings"
)

// EscapeString returns s as LLVM writes it between the quotes of a string in IR: a printable ASCII character
// other than a backslash or a quote as itself, and any other byte as a backslash and two hex digits.
func EscapeString(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 0x20 && c <= 0x7e && c != '\\' && c != '"' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('\\')
		b.WriteByte("0123456789ABCDEF"[c>>4])
		b.WriteByte("0123456789ABCDEF"[c&0xf])
	}
	return b.String()
}

// UnescapeString returns the string an LLVM IR string's text between its quotes, s, holds: a backslash and two
// hex digits are the byte they spell, and two backslashes one backslash.
func UnescapeString(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '\\' {
			b.WriteByte('\\')
			i++
			continue
		}
		if s[i] == '\\' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
