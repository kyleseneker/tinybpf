package pipeline

import (
	"fmt"
	"io"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// kfuncBTF returns f's .BTF section with an extern FUNC for each kfunc f calls, copying its signature from the
// kernel's BTF, or nil if f calls none or the host has no kernel BTF. Without these entries libbpf cannot resolve the
// kfunc at load time (BTF FUNC lookup fails with -ENOENT). llc's BTF, from the debug info, has none, as TinyGo emits no
// debug info for an extern-only declaration.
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

// loadKernelSpec loads the kernel's BTF, as btf.LoadKernelSpec does; tests give it a kernel's of their own.
var loadKernelSpec = btf.LoadKernelSpec

// loadKernelBTFOrSkip returns the kernel BTF spec, or nil with a warning on w when the host cannot provide one, as on
// macOS: the object's kfuncs then have no BTF, without which a loader cannot resolve them.
func loadKernelBTFOrSkip(w io.Writer, kfuncs []string) *btf.Spec {
	spec, err := loadKernelSpec()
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
