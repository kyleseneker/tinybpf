package fail

import (
	"errors"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
)

func TestWrap(t *testing.T) {
	inner := errors.New("underlying")
	got := Wrap(diag.StageInput, inner, "try something")
	want := &diag.Error{Stage: diag.StageInput, Err: inner, Hint: "try something"}
	if *got != *want {
		t.Errorf("Wrap = %+v, want %+v", got, want)
	}
}

func TestWrapCmd(t *testing.T) {
	inner := errors.New("exit 1")
	got := WrapCmd(diag.StageLink, inner, "llvm-link a.ll", "link error", "check IR")
	want := &diag.Error{Stage: diag.StageLink, Err: inner, Command: "llvm-link a.ll", Stderr: "link error",
		Hint: "check IR"}
	if *got != *want {
		t.Errorf("WrapCmd = %+v, want %+v", got, want)
	}
}

func TestWrapErrors(t *testing.T) {
	tests := []struct {
		name    string
		errs    []error
		wantNil bool
	}{
		{"nil for empty", nil, true},
		{"nil for zero-length", []error{}, true},
		{"non-nil for errors", []error{errors.New("a")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := WrapErrors(diag.StageTransform, tt.errs, "hint")
			if tt.wantNil {
				if got != nil {
					t.Fatalf("WrapErrors = %v, want nil", got)
				}
				return
			}
			var errs *diag.Errors
			if !errors.As(got, &errs) || errs.Stage != diag.StageTransform || errs.Hint != "hint" ||
				len(errs.Errs) != len(tt.errs) {
				t.Errorf("WrapErrors = %#v, want the transform's errors with the hint", got)
			}
		})
	}
}
