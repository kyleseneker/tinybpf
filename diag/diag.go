// Package diag provides structured, stage-attributed error types for the tinybpf pipeline.
package diag

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Stage identifies which pipeline step produced an error.
type Stage string

const (
	StageConfig    Stage = "config"              // checking the build's settings
	StageDiscover  Stage = "discover-tools"      // finding the LLVM tools
	StageInput     Stage = "input-normalization" // input file format conversion
	StageLink      Stage = "llvm-link"           // IR module linking
	StageTransform Stage = "transform"           // AST-based IR transformation passes
	StageOpt       Stage = "opt"                 // LLVM optimization pipeline
	StageCodegen   Stage = "llc"                 // BPF bytecode generation
	StageFinalize  Stage = "finalize"            // writing the object, without its DWARF
	StageValidate  Stage = "elf-validate"        // output ELF structure validation
	StageCompile   Stage = "tinygo-compile"      // TinyGo compilation to LLVM IR
)

// Error is a structured pipeline error carrying stage context and a user-facing hint.
type Error struct {
	// Stage identifies which pipeline step produced the error.
	Stage Stage
	// Command is the shell command that failed (empty for non-command errors).
	Command string
	// Stderr is the captured standard error output from the failed command.
	Stderr string
	// Hint is a user-facing suggestion for resolving the error.
	Hint string
	// Err is the underlying error.
	Err error
}

// Error formats the diagnostic: the error, the command that failed and its output, if any, and the hint. A failed
// command's error names the tool, as in "llc failed: exit status 1".
func (e *Error) Error() string {
	var b strings.Builder
	if e.Command != "" {
		fmt.Fprintf(&b, "%s failed", toolName(e.Command))
		if e.Err != nil {
			fmt.Fprintf(&b, ": %v", e.Err)
		}
		fmt.Fprintf(&b, "\ncommand: %s", e.Command)
	} else if e.Err != nil {
		b.WriteString(e.Err.Error())
	}
	if e.Stderr != "" {
		b.WriteString("\noutput:\n")
		b.WriteString(indent(trimLong(e.Stderr, 20)))
	}
	writeHint(&b, e.Hint)
	return b.String()
}

// toolName returns the name of the program a command runs, without its directory or the environment assignments,
// such as GOOS=linux, before it.
func toolName(command string) string {
	word, rest := cutWord(command)
	for rest != "" {
		if name, _, ok := strings.Cut(word, "="); !ok || strings.Contains(name, "/") {
			break
		}
		word, rest = cutWord(rest)
	}
	if word == "" {
		return command
	}
	return filepath.Base(word)
}

// cutWord returns the first word of command, as a shell reads it, without its quotes, and the words after it.
func cutWord(command string) (word, rest string) {
	var b strings.Builder
	var quote rune
	for i, c := range command {
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case quote == 0 && c == ' ':
			return b.String(), strings.TrimLeft(command[i:], " ")
		default:
			b.WriteRune(c)
		}
	}
	return b.String(), ""
}

// indent indents each line of s by two spaces.
func indent(s string) string {
	return "  " + strings.ReplaceAll(s, "\n", "\n  ")
}

// writeHint appends hint to b on a line of its own, if there is one.
func writeHint(b *strings.Builder, hint string) {
	if hint != "" {
		b.WriteString("\nhint: ")
		b.WriteString(hint)
	}
}

// Unwrap returns the underlying error for use with [errors.Is] and [errors.As].
func (e *Error) Unwrap() error {
	return e.Err
}

// IsStage reports whether err is a diag.Error or diag.Errors from the given stage.
func IsStage(err error, stage Stage) bool {
	var derr *Error
	if errors.As(err, &derr) {
		return derr.Stage == stage
	}
	var merr *Errors
	if errors.As(err, &merr) {
		return merr.Stage == stage
	}
	return false
}

// Errors aggregates multiple errors from a single stage so all problems are reported at once.
type Errors struct {
	// Stage identifies which pipeline step produced the errors.
	Stage Stage
	// Errs contains the individual errors from the pass.
	Errs []error
	// Hint is a user-facing suggestion for resolving the errors.
	Hint string
}

// Error formats the aggregated diagnostics: a single error as it is, or several as a list, and the hint.
func (e *Errors) Error() string {
	var b strings.Builder
	if len(e.Errs) == 1 {
		b.WriteString(e.Errs[0].Error())
	} else {
		fmt.Fprintf(&b, "%d problems:", len(e.Errs))
		for _, err := range e.Errs {
			fmt.Fprintf(&b, "\n  %v", err)
		}
	}
	writeHint(&b, e.Hint)
	return b.String()
}

// Unwrap returns the individual errors for use with [errors.Is] and [errors.As].
func (e *Errors) Unwrap() []error {
	return e.Errs
}

// trimLong truncates s to maxLines, appending a truncation marker if needed.
func trimLong(s string, maxLines int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) <= maxLines {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[:maxLines], "\n") + "\n...(truncated)"
}
