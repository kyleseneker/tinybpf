package pipeline

import (
	"bytes"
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
	"github.com/kyleseneker/tinybpf/internal/files"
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

// normalizeInputs resolves inputs to the LLVM modules llvm-link reads, in the inputs' order, up to cfg.Jobs inputs
// at once. It reports every input it cannot resolve.
func (rc *runContext) normalizeInputs(inputs []string) ([]string, error) {
	modules := make([][]string, len(inputs))
	errs := make([]error, len(inputs))
	sem := make(chan struct{}, rc.cfg.Jobs)
	var wg sync.WaitGroup
	for i, path := range inputs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			in := input{path: path, name: path, work: strconv.Itoa(i) + "_" + filepath.Base(path)}
			modules[i], errs[i] = rc.normalizeInput(in)
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return slices.Concat(modules...), nil
}

// normalizeInput resolves in to its LLVM modules.
func (rc *runContext) normalizeInput(in input) ([]string, error) {
	kind, err := kindOf(in)
	if err != nil {
		return nil, err
	}
	switch kind {
	case objectInput:
		module, err := extractBitcode(in, rc.workDir)
		if err != nil {
			return nil, err
		}
		return []string{module}, nil
	case archiveInput:
		return rc.expandArchive(in)
	}
	return []string{in.path}, nil
}

// expandArchive extracts the members of the archive in with llvm-ar, and resolves each, named as in lib.a(prog.o),
// to its LLVM modules.
func (rc *runContext) expandArchive(in input) ([]string, error) {
	if rc.cfg.Tools.LLVMAr == "" {
		return nil, fail.Wrap(diag.StageInput, fmt.Errorf("archive input %q requires llvm-ar", in.name),
			"install llvm-ar, or name it with Config.Toolchain.LLVMAr")
	}
	list, err := rc.runTool(diag.StageInput, nil, rc.cfg.Tools.LLVMAr, []string{"t", in.path}, nil)
	if err != nil {
		return nil, err
	}
	var modules []string
	for i, line := range strings.Split(strings.TrimSpace(list.Stdout), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		res, err := rc.runTool(diag.StageInput, nil, rc.cfg.Tools.LLVMAr, []string{"p", in.path, name}, nil)
		if err != nil {
			return nil, err
		}
		work := in.work + "_" + strconv.Itoa(i) + "_" + sanitizeName(name)
		member := input{path: filepath.Join(rc.workDir, work), name: in.name + "(" + name + ")", work: work}
		if err := files.Write(member.path, []byte(res.Stdout)); err != nil {
			return nil, fail.Wrap(diag.StageInput, fmt.Errorf("writing %s: %w", member.name, err), "")
		}
		mods, err := rc.normalizeInput(member)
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
	if err := files.Write(out, bc); err != nil {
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
