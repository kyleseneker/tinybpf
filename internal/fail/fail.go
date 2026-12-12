// Package fail builds the errors tinybpf's packages return: diag's, attributed to the stage that failed, with a hint.
package fail

import "github.com/kyleseneker/tinybpf/diag"

// BugHint is the hint for an error that tinybpf, not the program, causes.
const BugHint = "this is a tinybpf bug; please report it with the Go source"

// Wrap returns err as stage's error, with hint.
func Wrap(stage diag.Stage, err error, hint string) *diag.Error {
	return &diag.Error{Stage: stage, Err: err, Hint: hint}
}

// WrapCmd returns err, the failure of command, which wrote stderr, as stage's error, with hint.
func WrapCmd(stage diag.Stage, err error, command, stderr, hint string) *diag.Error {
	return &diag.Error{Stage: stage, Err: err, Command: command, Stderr: stderr, Hint: hint}
}

// WrapErrors returns errs, stage's problems, as one error with hint, or nil if there are none.
func WrapErrors(stage diag.Stage, errs []error, hint string) error {
	if len(errs) == 0 {
		return nil
	}
	return &diag.Errors{Stage: stage, Errs: errs, Hint: hint}
}
