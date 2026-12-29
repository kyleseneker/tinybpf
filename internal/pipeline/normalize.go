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

// newInput returns the ith of Config.Inputs, path.
func newInput(i int, path string) input {
	return input{path: fileArg(path), name: path, work: strconv.Itoa(i) + "_" + filepath.Base(path)}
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
			modules[i], errs[i] = rc.normalizeInput(newInput(i, path))
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return slices.Concat(modules...), nil
}

// fileArg returns path as LLVM's tools take it for a file: they take -x.ll for an option, and @x.ll for a file of
// arguments, but not ./-x.ll.
func fileArg(path string) string {
	if strings.HasPrefix(path, "-") || strings.HasPrefix(path, "@") {
		return "./" + path
	}
	return path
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
	nth := make(map[string]int) // how many members of each name came so far
	for i, line := range strings.Split(strings.TrimSpace(list.Stdout), "\n") {
		name := strings.TrimSpace(line)
		if name == "" {
			continue
		}
		if name[0] == '-' || name[0] == '@' {
			return nil, fail.Wrap(diag.StageInput, fmt.Errorf("%s has a member named %q, which llvm-ar would take for "+
				"an option or a file of arguments", in.name, name), "rename the member's file and make the archive again")
		}
		nth[name]++
		work := in.work + "_" + strconv.Itoa(i) + "_" + sanitizeName(name)
		member := input{path: filepath.Join(rc.workDir, work), name: in.name + "(" + name + ")", work: work}
		data, err := rc.readMember(in.path, name, nth[name], work)
		if err != nil {
			return nil, err
		}
		if err := files.Write(member.path, data); err != nil {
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

// readMember returns the contents of the nth, from 1, of the members named name of the archive at path. llvm-ar prints
// only the first of them, so it extracts the others, to work.x in the work dir. It extracts nothing from a thin archive,
// whose members it can only print, but their names are paths, which differ.
func (rc *runContext) readMember(path, name string, nth int, work string) ([]byte, error) {
	if nth == 1 {
		res, err := rc.runTool(diag.StageInput, nil, rc.cfg.Tools.LLVMAr, []string{"p", path, name}, nil)
		if err != nil {
			return nil, err
		}
		return []byte(res.Stdout), nil
	}
	dir := filepath.Join(rc.workDir, work+".x")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fail.Wrap(diag.StageInput, err, "")
	}
	args := []string{"xN", strconv.Itoa(nth), "--output", dir, path, name}
	if _, err := rc.runTool(diag.StageInput, nil, rc.cfg.Tools.LLVMAr, args, nil); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, filepath.Base(name)))
	if err != nil {
		return nil, fail.Wrap(diag.StageInput, fmt.Errorf("reading an archive's member: %w", err), "")
	}
	return data, nil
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
