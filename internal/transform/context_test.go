package transform

import (
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestIsContextParam(t *testing.T) {
	tests := []struct {
		param string
		want  bool
	}{
		{"ptr %context", true},
		{"ptr readnone captures(none) %context", true},
		{"ptr", true},
		{"ptr captures(none)", true},
		{"ptr %ctx", false},
		{"i64 %context", false},
		{"%context", false},
		{"ptr %context2", false},
		{"ptrx", false},
	}
	for _, tt := range tests {
		t.Run(tt.param, func(t *testing.T) {
			if got := isContextParam(tt.param); got != tt.want {
				t.Errorf("isContextParam(%q) = %v, want %v", tt.param, got, tt.want)
			}
		})
	}
}

func TestStripContextParam(t *testing.T) {
	tests := []struct {
		params  string
		want    string
		wantHad bool
	}{
		{"i32, ptr", "i32", true},
		{"ptr", "", true},
		{"ptr, i64, i64, i64, i64, ptr", "ptr, i64, i64, i64, i64", true},
		{"i32 %x, ptr %context", "i32 %x", true},
		{"ptr %ctx, ptr readnone captures(none) %context", "ptr %ctx", true},
		{"ptr %ctx", "ptr %ctx", false},
		{"i32, i64", "i32, i64", false},
		{"i32, ptrx", "i32, ptrx", false},
		{"", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.params, func(t *testing.T) {
			if got, had := stripContextParam(tt.params); got != tt.want || had != tt.wantHad {
				t.Errorf("stripContextParam(%q) = %q, %v, want %q, %v", tt.params, got, had, tt.want, tt.wantHad)
			}
		})
	}
}

func TestStripContextArg(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"ptr undef", ""},
		{"ptr nonnull %sa, i32 16, ptr %5, ptr undef", "ptr nonnull %sa, i32 16, ptr %5"},
		{
			"ptr nonnull @main.events, ptr nonnull %ev, i64 16, i64 0, ptr undef",
			"ptr nonnull @main.events, ptr nonnull %ev, i64 16, i64 0",
		},
		{"i32 42", "i32 42"},
		{"ptr undef, i64 1", "ptr undef, i64 1"},
		{"i64 1, ptr undef, i32 2", "i64 1, ptr undef, i32 2"},
		{"", ""},
	}
	operands := func(s string) []ir.Operand {
		var ops []ir.Operand
		for _, a := range ir.SplitOperands(s) {
			ops = append(ops, ir.ParseOperand(a))
		}
		return ops
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := stripContextArg(operands(tt.in)); !slices.Equal(got, operands(tt.want)) {
				t.Errorf("stripContextArg(%q) = %v, want %q", tt.in, got, tt.want)
			}
		})
	}
}
