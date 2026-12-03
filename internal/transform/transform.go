// Package transform converts TinyGo-emitted LLVM IR into BPF-compatible IR via structured AST rewrites.
package transform

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// Options configures the IR transformation pass.
type Options struct {
	Programs []string
	Sections map[string]string
	Verbose  bool
	Stdout   io.Writer
	DumpDir  string
}

// Run reads a .ll file, applies all transformations, and writes the result.
func Run(ctx context.Context, inputLL, outputLL string, opts Options) error {
	data, err := os.ReadFile(inputLL)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	module, err := ir.Parse(string(data))
	if err != nil {
		return fmt.Errorf("parse IR: %w", err)
	}
	if err := transformModule(ctx, module, opts); err != nil {
		return err
	}
	return os.WriteFile(filepath.Clean(outputLL), []byte(ir.Serialize(module)), 0o600) //nolint:gosec // outputLL is a CLI-supplied build artifact path
}

// transformModule applies the full IR transformation pipeline to a parsed module.
func transformModule(ctx context.Context, m *ir.Module, opts Options) error {
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}

	dumpSeq := 0
	dump := func(stage string) {
		if opts.DumpDir == "" {
			return
		}
		dumpSeq++
		name := fmt.Sprintf("%02d-%s.ll", dumpSeq, stage)
		path := filepath.Join(opts.DumpDir, name)
		data := ir.Serialize(m)
		if err := os.WriteFile(filepath.Clean(path), []byte(data), 0o600); err != nil { //nolint:gosec // path is under the configured dump-IR dir
			if opts.Verbose {
				fmt.Fprintf(opts.Stdout, "[dump-ir] failed to write %s: %v\n", path, err)
			}
			return
		}
		if opts.Verbose {
			fmt.Fprintf(opts.Stdout, "[dump-ir] %s (%d lines)\n", name, len(strings.Split(data, "\n")))
		}
	}

	stages := buildModuleStages(opts)
	for _, s := range stages {
		if err := s.fn(m); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		dump(s.name)
	}
	return nil
}

// transformLines applies the full IR transformation pipeline to text lines.
func transformLines(ctx context.Context, lines []string, opts Options) ([]string, error) {
	module, err := ir.Parse(strings.Join(lines, "\n"))
	if err != nil {
		return nil, fmt.Errorf("parse IR: %w", err)
	}
	if err := transformModule(ctx, module, opts); err != nil {
		return nil, err
	}
	return strings.Split(ir.Serialize(module), "\n"), nil
}
