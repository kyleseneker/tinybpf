package pipeline

import (
	"fmt"
	"io"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// injectBTF returns f, the codegen object, or, if llc emitted no BTF that loaders read, the object pahole -J makes of a
// copy of it in the work directory.
func (rc *runContext) injectBTF(f *object.File) (*object.File, error) {
	if f.HasBTF() {
		fmt.Fprintln(rc.verboseLog(), "[btf] .BTF already present (emitted by llc from debug info); skipping pahole -J")
		return f, nil
	}
	if rc.tools.Pahole == "" {
		return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("pahole not found"),
			"install pahole or pass --pahole when using --btf")
	}
	obj := rc.artifacts.FinalObj
	if err := copyFile(rc.artifacts.CodegenObj, obj); err != nil {
		return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("writing %s: %w", obj, err), "")
	}
	res, err := llvm.Run(rc.ctx, rc.cfg.Timeout, rc.tools.Pahole, "-J", obj)
	if rc.cfg.Verbose && strings.TrimSpace(res.Stderr) != "" {
		fmt.Fprintf(rc.cfg.Stderr, "%s\n", res.Stderr)
	}
	if err != nil {
		return nil, fail.WrapCmd(diag.StageBTF, err, res.Command, res.Stderr, "")
	}
	f, err = object.Read(obj)
	if err != nil {
		return nil, fail.Wrap(diag.StageBTF, err, "")
	}
	return f, nil
}

// kfuncBTF returns f's .BTF section with an extern FUNC for each kfunc f calls, copying its signature from the
// kernel's BTF, or nil if f calls none or the host has no kernel BTF. Without these entries libbpf cannot resolve the
// kfunc at load time (BTF FUNC lookup fails with -ENOENT). pahole generates BTF from DWARF, which TinyGo does not emit
// for extern-only declarations, so we have to add them ourselves.
func (rc *runContext) kfuncBTF(f *object.File) ([]byte, error) {
	kfuncs, err := f.Kfuncs()
	if err != nil {
		return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("reading the object's kfunc calls: %w", err), "")
	}
	if len(kfuncs) == 0 {
		return nil, nil
	}
	kernelSpec := loadKernelBTFOrSkip(rc.cfg.Stderr, kfuncs)
	if kernelSpec == nil {
		return nil, nil
	}
	newBTF, added, err := f.KfuncBTF(kernelSpec, kfuncs)
	if err != nil || newBTF == nil {
		return nil, err
	}
	fmt.Fprintf(rc.verboseLog(), "[btf] injected %d kfunc FUNC entries from kernel BTF (%s)\n",
		added, strings.Join(kfuncs, ", "))
	return newBTF, nil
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
