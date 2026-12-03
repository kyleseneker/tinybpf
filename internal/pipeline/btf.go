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
	if spec, err := loadELFBTFSection(cfg.Output); err == nil && spec != nil {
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
	progSpec, err := loadELFBTFSection(rc.cfg.Output)
	if err != nil {
		return diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	if progSpec == nil {
		return diag.Wrap(diag.StageBTF, fmt.Errorf("object calls kfuncs %v but has no .BTF section", kfuncs),
			"llc emits .BTF from debug info; build without stripping debug info (TinyGo emits it unless -no-debug is set), or pass --btf to generate it with pahole")
	}
	builder, added, err := buildAugmentedBTF(progSpec, kernelSpec, kfuncs)
	if err != nil {
		return err
	}
	if builder == nil {
		return nil
	}
	newBTF, err := builder.Marshal(nil, nil)
	if err != nil {
		return diag.Wrap(diag.StageBTF, fmt.Errorf("encoding the object's BTF with its kfuncs: %w", err), "")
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

// buildAugmentedBTF constructs a Builder seeded with all existing program BTF
// types, then adds an extern FUNC entry for each requested kfunc (skipping any
// the program already declares) and lists each in a .ksyms DATASEC. Returns the
// builder (nil when the BTF needs no change) and the count of added FUNC entries.
func buildAugmentedBTF(progSpec, kernelSpec *btf.Spec, kfuncs []string) (*btf.Builder, int, error) {
	existing, ksyms, err := splitKsyms(progSpec)
	if err != nil {
		return nil, 0, err
	}
	builder, err := btf.NewBuilder(existing, nil)
	if err != nil {
		return nil, 0, diag.Wrap(diag.StageBTF, fmt.Errorf("copying the object's BTF: %w", err), "")
	}

	added := 0
	for _, name := range kfuncs {
		var already *btf.Func
		if err := progSpec.TypeByName(name, &already); err == nil {
			ksyms.add(already)
			continue
		}
		fn, err := externKfunc(kernelSpec, name)
		if err != nil {
			return nil, 0, err
		}
		if _, err := builder.Add(fn); err != nil {
			return nil, 0, diag.Wrap(diag.StageBTF, fmt.Errorf("adding kfunc %s to the object's BTF: %w", name, err), "")
		}
		ksyms.add(fn)
		added++
	}
	if added == 0 && !ksyms.grew {
		return nil, 0, nil
	}
	if _, err := builder.Add(ksyms.sec); err != nil {
		return nil, 0, diag.Wrap(diag.StageBTF, fmt.Errorf("adding the .ksyms section to the object's BTF: %w", err), "")
	}
	return builder, added, nil
}

// ksymsSec accumulates the ".ksyms" DATASEC entries for kfunc externs.
type ksymsSec struct {
	sec  *btf.Datasec
	have map[btf.Type]bool
	grew bool
}

// add lists fn in the DATASEC if it is not already present.
func (k *ksymsSec) add(fn *btf.Func) {
	if k.have[fn] {
		return
	}
	k.sec.Vars = append(k.sec.Vars, btf.VarSecinfo{Type: fn})
	k.have[fn] = true
	k.grew = true
}

// splitKsyms returns the program's BTF types without .ksyms and a ksymsSec seeded with its entries.
func splitKsyms(progSpec *btf.Spec) ([]btf.Type, *ksymsSec, error) {
	ksyms := &ksymsSec{sec: &btf.Datasec{Name: ".ksyms"}, have: map[btf.Type]bool{}}
	var existing []btf.Type
	for t, err := range progSpec.All() {
		if err != nil {
			return nil, nil, diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's BTF: %w", err), "")
		}
		if ds, ok := t.(*btf.Datasec); ok && ds.Name == ".ksyms" {
			for _, v := range ds.Vars {
				ksyms.sec.Vars = append(ksyms.sec.Vars, v)
				ksyms.have[v.Type] = true
			}
			continue
		}
		existing = append(existing, t)
	}
	return existing, ksyms, nil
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

// loadELFBTFSection reads the ELF's .BTF section and parses it via cilium/ebpf.
// Returns (nil, nil) if the section is absent.
func loadELFBTFSection(elfPath string) (*btf.Spec, error) {
	f, err := elf.Open(filepath.Clean(elfPath))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sec := f.Section(".BTF")
	if sec == nil {
		return nil, nil
	}
	data, err := sec.Data()
	if err != nil {
		return nil, err
	}
	return btf.LoadSpecFromReader(bytes.NewReader(data))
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
