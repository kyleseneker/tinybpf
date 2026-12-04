package pipeline

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/llvm"
)

// injectBTF runs pahole -J on the output object to embed BTF type information unless llc already emitted it.
func injectBTF(ctx context.Context, cfg Config, tools llvm.Tools) error {
	if raw, err := readELFBTF(cfg.Output); err == nil && raw != nil && validBTF(raw) {
		if cfg.Verbose && cfg.Stdout != nil {
			fmt.Fprintln(cfg.Stdout, "[btf] .BTF already present (emitted by llc from debug info); skipping pahole -J")
		}
		return nil
	}
	if tools.Pahole == "" {
		return diag.Wrap(diag.StageBTF, fmt.Errorf("pahole not found"),
			"install pahole or pass --pahole when using --btf")
	}

	res, err := llvm.Run(ctx, cfg.Timeout, tools.Pahole, "-J", cfg.Output)
	if cfg.Verbose && strings.TrimSpace(res.Stderr) != "" {
		fmt.Fprintf(cfg.Stderr, "%s\n", res.Stderr)
	}
	if err != nil {
		return diag.WrapCmd(diag.StageBTF, err, res.Command, res.Stderr, "")
	}
	return nil
}

// injectKfuncBTF augments the ELF's .BTF section with FUNC entries for kfunc
// externs, copying signatures from the kernel's vmlinux BTF. Without these
// entries libbpf cannot resolve the kfunc at load time (BTF FUNC lookup fails
// with -ENOENT). pahole generates BTF from DWARF, which TinyGo does not emit
// for extern-only declarations, so we have to add them ourselves.
func (rc *runContext) injectKfuncBTF() error {
	kfuncs, err := findUndefinedFuncSymbols(rc.cfg.Output)
	if err != nil {
		return diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's kfunc calls: %w", err), "")
	}
	if len(kfuncs) == 0 {
		return nil
	}
	kernelSpec := loadKernelBTFOrSkip(rc.cfg.Stderr, kfuncs)
	if kernelSpec == nil {
		return nil
	}
	raw, err := readELFBTF(rc.cfg.Output)
	if err != nil {
		return diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	if raw == nil {
		return diag.Wrap(diag.StageBTF, fmt.Errorf("object calls kfuncs %v but has no .BTF section", kfuncs),
			"llc emits .BTF from debug info; build without stripping debug info (TinyGo emits it unless -no-debug is set), or pass --btf to generate it with pahole")
	}
	newBTF, added, err := appendKfuncBTF(raw, kernelSpec, kfuncs)
	if err != nil || newBTF == nil {
		return err
	}
	if err := replaceELFSection(rc.ctx, rc.cfg, rc.tools.Objcopy, rc.cfg.Output, ".BTF", newBTF); err != nil {
		return diag.Wrap(diag.StageBTF, fmt.Errorf("writing the object's .BTF section: %w", err), "")
	}
	fmt.Fprintf(rc.verboseLog(), "[btf] injected %d kfunc FUNC entries from kernel BTF (%s)\n",
		added, strings.Join(kfuncs, ", "))
	return nil
}

// loadKernelBTFOrSkip returns the kernel BTF spec, or nil with a warning on w when the host cannot provide one, as on
// macOS: the object's kfuncs then have no BTF, without which a loader cannot resolve them.
func loadKernelBTFOrSkip(w io.Writer, kfuncs []string) *btf.Spec {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		if w != nil {
			fmt.Fprintf(w, "warning: the object calls kfuncs (%s) but has no BTF for them, which loaders need: this "+
				"machine has no kernel BTF (%v); build on Linux with CONFIG_DEBUG_INFO_BTF=y\n",
				strings.Join(kfuncs, ", "), err)
		}
		return nil
	}
	return spec
}

// externKfunc copies a kfunc's signature from kernel BTF as an extern FUNC.
func externKfunc(kernelSpec *btf.Spec, name string) (*btf.Func, error) {
	var kernelFn *btf.Func
	if err := kernelSpec.TypeByName(name, &kernelFn); err != nil {
		return nil, diag.Wrap(diag.StageBTF, fmt.Errorf("kfunc %q not found in kernel BTF: %w", name, err),
			"ensure the kernel registers it (kernel >= 6.1 for task kfuncs)")
	}
	return &btf.Func{
		Name:    kernelFn.Name,
		Type:    kernelFn.Type,
		Linkage: btf.ExternFunc,
		Tags:    []string{"kfunc"},
	}, nil
}

// findUndefinedFuncSymbols returns the names of undefined function symbols in
// the ELF. In a tinybpf-compiled program these are kfunc externs -- helpers
// are lowered to inttoptr calls during transform and don't appear as symbols.
func findUndefinedFuncSymbols(elfPath string) ([]string, error) {
	f, err := elf.Open(filepath.Clean(elfPath))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	syms, err := f.Symbols()
	if err != nil {
		// SHT_SYMTAB may be absent on stripped objects; not fatal for our purposes.
		if errors.Is(err, elf.ErrNoSymbols) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range syms {
		if s.Section != elf.SHN_UNDEF {
			continue
		}
		if elf.ST_TYPE(s.Info) != elf.STT_NOTYPE && elf.ST_TYPE(s.Info) != elf.STT_FUNC {
			continue
		}
		if s.Name == "" || seen[s.Name] {
			continue
		}
		seen[s.Name] = true
		out = append(out, s.Name)
	}
	return out, nil
}

// validBTF reports whether raw is BTF that cilium/ebpf can read.
func validBTF(raw []byte) bool {
	_, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	return err == nil
}

// readELFBTF returns the contents of the ELF's .BTF section, or nil if it has none.
func readELFBTF(elfPath string) ([]byte, error) {
	f, err := elf.Open(filepath.Clean(elfPath))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sec := f.Section(".BTF")
	if sec == nil {
		return nil, nil
	}
	return sec.Data()
}

// replaceELFSection rewrites the named section of the ELF at path using
// llvm-objcopy --update-section. objcopyPath must point at llvm-objcopy; GNU
// objcopy also supports --update-section but isn't guaranteed to be installed.
func replaceELFSection(ctx context.Context, cfg Config, objcopyPath, elfPath, sectionName string, data []byte) error {
	if objcopyPath == "" {
		objcopyPath = "llvm-objcopy"
	}
	tmp, err := os.CreateTemp("", "tinybpf-btf-*.bin")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_, err = llvm.Run(ctx, cfg.Timeout, objcopyPath, "--update-section", sectionName+"="+tmpPath, elfPath)
	return err
}
