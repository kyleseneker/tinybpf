package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// input is a file to normalize: where it is, the name errors give it, and the name, unique in the work dir, of the
// files made from it. An archive's member is in the work dir, under a name with the member's extension.
type input struct {
	path, name, work string
}

// inputKind is what an input holds, by its extension.
type inputKind int

const (
	moduleInput  inputKind = iota // .ll or .bc: an LLVM module
	objectInput                   // .o: an ELF object that embeds an LLVM module, or a module itself
	archiveInput                  // .a: an archive of inputs
)

// kindOf returns the kind of in, by the extension of its path.
func kindOf(in input) (inputKind, error) {
	switch strings.ToLower(filepath.Ext(in.path)) {
	case ".ll", ".bc":
		return moduleInput, nil
	case ".o":
		return objectInput, nil
	case ".a":
		return archiveInput, nil
	}
	return 0, fail.Wrap(diag.StageInput, fmt.Errorf("unsupported input format %q", in.name),
		"supported inputs are .ll, .bc, .o, and .a")
}

// normalizeInputs resolves the inputs to the LLVM modules llvm-link reads, in the inputs' order, up to cfg.Jobs
// inputs at once. It reports every input it cannot resolve.
func normalizeInputs(ctx context.Context, cfg Config, tools llvm.Tools, workDir string) ([]string, error) {
	modules := make([][]string, len(cfg.Inputs))
	errs := make([]error, len(cfg.Inputs))
	sem := make(chan struct{}, max(cfg.Jobs, 1))
	var wg sync.WaitGroup
	for i, path := range cfg.Inputs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			in := input{path: path, name: path, work: strconv.Itoa(i) + "_" + filepath.Base(path)}
			modules[i], errs[i] = normalizeInput(ctx, cfg, tools, workDir, in)
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return slices.Concat(modules...), nil
}

// normalizeInput resolves in to its LLVM modules.
func normalizeInput(ctx context.Context, cfg Config, tools llvm.Tools, workDir string, in input) ([]string, error) {
	kind, err := kindOf(in)
	if err != nil {
		return nil, err
	}
	switch kind {
	case objectInput:
		module, err := extractBitcode(in, workDir)
		if err != nil {
			return nil, err
		}
		return []string{module}, nil
	case archiveInput:
		return expandArchive(ctx, cfg, tools, workDir, in)
	}
	return []string{in.path}, nil
}

// expandArchive extracts the members of the archive in with llvm-ar, and resolves each, named as in lib.a(prog.o),
// to its LLVM modules.
func expandArchive(ctx context.Context, cfg Config, tools llvm.Tools, workDir string, in input) ([]string, error) {
	if tools.LLVMAr == "" {
		return nil, fail.Wrap(diag.StageInput, fmt.Errorf("archive input %q requires llvm-ar", in.name),
			"install llvm-ar or pass --llvm-ar")
	}
	list, err := llvm.Run(ctx, cfg.Timeout, tools.LLVMAr, "t", in.path)
	if err != nil {
		return nil, fail.WrapCmd(diag.StageInput, err, list.Command, list.Stderr, "")
	}
	var modules []string
	for i, line := range strings.Split(strings.TrimSpace(list.Stdout), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		res, err := llvm.Run(ctx, cfg.Timeout, tools.LLVMAr, "p", in.path, name)
		if err != nil {
			return nil, fail.WrapCmd(diag.StageInput, err, res.Command, res.Stderr, "")
		}
		work := in.work + "_" + strconv.Itoa(i) + "_" + sanitizeName(name)
		member := input{path: filepath.Join(workDir, work), name: in.name + "(" + name + ")", work: work}
		if err := os.WriteFile(member.path, []byte(res.Stdout), 0o600); err != nil {
			return nil, fail.Wrap(diag.StageInput, fmt.Errorf("writing %s: %w", member.name, err), "")
		}
		mods, err := normalizeInput(ctx, cfg, tools, workDir, member)
		if err != nil {
			return nil, err
		}
		modules = append(modules, mods...)
	}
	if len(modules) == 0 {
		return nil, fail.Wrap(diag.StageInput, fmt.Errorf("archive %q has no members", in.name), "")
	}
	return modules, nil
}

// bitcodeHint is the hint of an object input that holds no LLVM bitcode.
const bitcodeHint = "compile the object with -flto or -fembed-bitcode, or pass its .ll or .bc"

// extractBitcode returns the LLVM module the object in holds: the object itself, if it is bitcode, as clang -flto
// writes, or else the bitcode its .llvmbc section embeds, which it writes to the work dir.
func extractBitcode(in input, workDir string) (string, error) {
	data, err := os.ReadFile(in.path)
	if err != nil {
		return "", fail.Wrap(diag.StageInput, fmt.Errorf("reading %s: %w", in.name, err), "")
	}
	if isBitcode(data) {
		return in.path, nil
	}
	f, err := object.Parse(data)
	if err != nil {
		return "", fail.Wrap(diag.StageInput, fmt.Errorf("reading %s as an ELF object: %w", in.name, err), bitcodeHint)
	}
	bc, err := f.Bitcode()
	if err != nil {
		return "", fail.Wrap(diag.StageInput, fmt.Errorf("reading %s: %w", in.name, err), bitcodeHint)
	}
	out := filepath.Join(workDir, in.work+".bc")
	if err := os.WriteFile(out, bc, 0o600); err != nil { //nolint:gosec // G703 flags any write of an input's bytes
		return "", fail.Wrap(diag.StageInput, fmt.Errorf("writing the bitcode of %s: %w", in.name, err), "")
	}
	return out, nil
}

// isBitcode reports whether data is LLVM bitcode, bare or in the wrapper Darwin's tools write.
func isBitcode(data []byte) bool {
	return bytes.HasPrefix(data, []byte("BC\xc0\xde")) || bytes.HasPrefix(data, []byte{0xde, 0xc0, 0x17, 0x0b})
}

var nameReplacer = strings.NewReplacer("/", "_", "\\", "_", " ", "_")

// sanitizeName replaces path separators and spaces with underscores.
func sanitizeName(s string) string {
	return nameReplacer.Replace(s)
}
