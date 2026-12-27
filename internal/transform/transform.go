// Package transform converts TinyGo-emitted LLVM IR into BPF-compatible IR via structured AST rewrites.
package transform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/files"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// Options configures the IR transformation pass.
type Options struct {
	Programs    map[string]string // each program the build names, and its section, or "" for none
	ProgramType string            // the program type that every program's section must be of, or "" for any
	Verbose     bool
	Stdout      io.Writer
	DumpDir     string
	// Opt runs LLVM's opt with args, which name no files, on the module text ir, and returns the text of the module
	// it writes. extract-programs and cleanup run fixed pipelines of LLVM's dead-code passes with it, and
	// inline-remaining runs OptRuns.
	Opt func(ir string, args ...string) (string, error)
	// OptRuns holds the arguments of each run of opt that optimizes the module Run writes.
	OptRuns [][]string
}

// TinyGoFlags are the TinyGo build flags of the IR the transform reads: -gc=none and -scheduler=none leave out the
// garbage collector and the goroutine scheduler, which BPF can't run, -panic=trap makes a panic a trap, which the
// transform turns into the program returning 0, and -opt=0 keeps the typed field accesses the CO-RE stages relocate.
var TinyGoFlags = []string{"-gc=none", "-scheduler=none", "-panic=trap", "-opt=0"}

// Run transforms the IR in inputLL, the module TinyGo's IR was linked into, for opt, and writes it to outputLL. Its
// errors are the transform stage's.
func Run(ctx context.Context, inputLL, outputLL string, opts Options) error {
	return runFile(ctx, inputLL, outputLL, preOptStages(opts), 0, opts, diag.StageTransform,
		"check that the input IR was produced by TinyGo with "+strings.Join(TinyGoFlags, " "))
}

// RunPostOpt transforms the IR in inputLL, opt's output, for llc, and writes it to outputLL. Its --dump-ir snapshots
// are numbered after Run's, and its errors are the opt stage's.
func RunPostOpt(ctx context.Context, inputLL, outputLL string, opts Options) error {
	return runFile(ctx, inputLL, outputLL, postOptStages(opts), len(preOptStages(opts)), opts, diag.StageOpt,
		fail.BugHint)
}

// runFile runs stages on the IR in inputLL and writes the result to outputLL, numbering their snapshots after the
// dumped snapshots an earlier run wrote. Its errors are stage's, with parseHint for IR it cannot read.
func runFile(ctx context.Context, inputLL, outputLL string, stages []moduleStage, dumped int, opts Options,
	stage diag.Stage, parseHint string) error {
	data, err := os.ReadFile(filepath.Clean(inputLL))
	if err != nil {
		return fail.Wrap(stage, fmt.Errorf("read input: %w", err), "")
	}
	m, err := ir.Parse(string(data))
	if err != nil {
		return fail.Wrap(stage, fmt.Errorf("parse IR: %w", err), parseHint)
	}
	if err := runStages(ctx, m, stages, dumped, opts, stage); err != nil {
		return err
	}
	if err := files.Write(outputLL, []byte(ir.Serialize(m))); err != nil {
		return fail.Wrap(stage, err, "")
	}
	return nil
}

// runStages runs stages on m in order, stopping at the first error or when ctx is done, and writes a snapshot of m
// after each to opts.DumpDir when it is set, numbered after the dumped snapshots an earlier run wrote. An error a
// stage returns without a diagnosis of the program, such as one of the IR's shape, becomes stage's, as tinybpf's bug,
// unless ctx is done, which caused it.
func runStages(ctx context.Context, m *ir.Module, stages []moduleStage, dumped int, opts Options,
	stage diag.Stage) error {
	for i, s := range stages {
		if err := s.fn(m); err != nil {
			var one *diag.Error
			var many *diag.Errors
			if errors.As(err, &one) || errors.As(err, &many) || ctx.Err() != nil {
				return err
			}
			return fail.Wrap(stage, fmt.Errorf("%s: %w", s.name, err), fail.BugHint)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if opts.DumpDir != "" {
			path := filepath.Join(opts.DumpDir, fmt.Sprintf("%02d-%s.ll", dumped+i+1, s.name))
			if err := dumpModule(m, path, opts); err != nil {
				return fail.Wrap(stage, fmt.Errorf("writing a --dump-ir snapshot: %w", err), "")
			}
		}
	}
	return nil
}

// dumpModule writes m to path, a --dump-ir snapshot, and logs it in verbose mode.
func dumpModule(m *ir.Module, path string, opts Options) error {
	data := ir.Serialize(m)
	if err := files.Write(path, []byte(data)); err != nil {
		return err
	}
	fmt.Fprintf(opts.log(), "[dump-ir] %s (%d lines)\n", filepath.Base(path), len(strings.Split(data, "\n")))
	return nil
}

// log returns the writer for progress messages: Stdout in verbose mode, and otherwise none.
func (o Options) log() io.Writer {
	if o.Verbose && o.Stdout != nil {
		return o.Stdout
	}
	return io.Discard
}

// moduleIDPrefix starts the comment naming a module, the first line of its text.
const moduleIDPrefix = "; ModuleID = "

// optModule runs opt with args on m, through opt, and replaces m with the module opt writes. That module keeps m's ID:
// opt names it after the file it read, which a build's work directory holds.
func optModule(m *ir.Module, opt func(string, ...string) (string, error), args ...string) error {
	in := ir.Serialize(m)
	out, err := opt(in, args...)
	if err != nil {
		return err
	}
	if id, rest, ok := strings.Cut(out, "\n"); ok && strings.HasPrefix(id, moduleIDPrefix) {
		out = rest
		if id, _, _ := strings.Cut(in, "\n"); strings.HasPrefix(id, moduleIDPrefix) {
			out = id + "\n" + out
		}
	}
	parsed, err := ir.Parse(out)
	if err != nil {
		return fmt.Errorf("parse opt's output: %w", err)
	}
	*m = *parsed
	return nil
}
