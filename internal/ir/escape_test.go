package ir

import "testing"

func TestEscapeString(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"plain text", "plain text"},
		{"a \"quote\" and a \\", `a \22quote\22 and a \5C`},
		{"line\n\ttab", `line\0A\09tab`},
		{"é", `\C3\A9`},
	}
	for _, tt := range tests {
		if got := EscapeString(tt.in); got != tt.want {
			t.Errorf("EscapeString(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestUnescapeString(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"plain text", "plain text"},
		{`a \22quote\22 and a \5C`, "a \"quote\" and a \\"},
		{`two backslashes \\ are one`, `two backslashes \ are one`},
		{`line\0A\09tab`, "line\n\ttab"},
		{`\C3\A9`, "é"},
		{`not hex \zz, and an end \4`, `not hex \zz, and an end \4`},
	}
	for _, tt := range tests {
		if got := UnescapeString(tt.in); got != tt.want {
			t.Errorf("UnescapeString(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
