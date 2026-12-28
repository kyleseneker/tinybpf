package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/object"
)

const (
	bpfDatalayoutValue = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
	bpfTripleValue     = "bpf"
)

// strippedAttrPrefixes lists attribute prefixes that are invalid for BPF targets.
var strippedAttrPrefixes = []string{
	`"target-cpu"`,
	`"target-features"`,
	`allockind(`,
	`allocsize(`,
	`"alloc-family"`,
	// uwtable gives a function an unwind table, which llc emits as an .eh_frame section, as TinyGo marks linux/amd64
	// functions; BPF has no unwinding.
	`uwtable`,
}

// moduleRewriteModule sets BPF target properties, strips invalid attributes, and forbids jump tables.
func moduleRewriteModule(m *ir.Module) error {
	if err := retargetModule(m); err != nil {
		return err
	}
	stripAttributesModule(m)
	forbidJumpTables(m)
	return nil
}

// forbidJumpTables marks each function of m for llc to compile its switches to comparisons, as clang's -fno-jump-tables
// does. For CPU v4, llc would compile one of many cases to a jump table, which loaders can't read.
func forbidJumpTables(m *ir.Module) {
	for _, fn := range m.Functions {
		fn.Attrs = strings.TrimSpace(fn.Attrs + ` "no-jump-tables"="true"`)
	}
}

// retargetModule sets the module's data layout and triple to BPF's, and records the architecture it was built for, as
// recordArch does. It fails when the module was built for a target that is not 64-bit little-endian, as BPF is, since
// its ints, pointers, and struct layouts then differ from the kernel's.
func retargetModule(m *ir.Module) error {
	if err := checkDataLayout(m.DataLayout); err != nil {
		return fail.WrapErrors(diag.StageTransform, []error{err},
			"a package build compiles for amd64 or arm64, as Config.Arch names; compile IR from elsewhere for one of them")
	}
	recordArch(m)
	m.DataLayout = bpfDatalayoutValue
	m.Triple = bpfTripleValue
	return nil
}

// tripleArches maps the architecture of a target triple to its GOARCH, for those tinybpf builds objects for.
var tripleArches = map[string]string{"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}

// recordArch records the GOARCH of the module's triple, the architecture of the kernels the object is for, in the
// object's .comment section, as "tinybpf arch=amd64", where a compiler names itself. The layout of bpf.PtRegs and the
// syscall package's constants follow it, so a loader that embeds the object builds only for it. A module of another
// triple, or of BPF's, records none.
func recordArch(m *ir.Module) {
	arch, ok := tripleArches[strings.SplitN(m.Triple, "-", 2)[0]]
	if !ok {
		return
	}
	at := 0
	for i, e := range m.Entries {
		if e.Kind == ir.TopTriple {
			at = i + 1
			break
		}
	}
	asm := []ir.TopLevelEntry{
		{Kind: ir.TopModuleAsm, Raw: `module asm ".section .comment,\22MS\22,@progbits,1"`},
		{Kind: ir.TopModuleAsm, Raw: `module asm ".asciz \22` + object.ArchPrefix + arch + `\22"`},
	}
	m.Entries = append(m.Entries[:at], append(asm, m.Entries[at:]...)...)
}

// moduleArch returns the GOARCH that recordArch recorded in m, or "" if it recorded none.
func moduleArch(m *ir.Module) string {
	for _, e := range m.Entries {
		if e.Kind == ir.TopModuleAsm {
			if _, arch, ok := strings.Cut(e.Raw, object.ArchPrefix); ok {
				arch, _, _ = strings.Cut(arch, `\22`)
				return arch
			}
		}
	}
	return ""
}

// checkDataLayout returns an error unless layout, a module's data layout, is little-endian with 64-bit pointers in
// address space 0, or is empty, as in IR written by hand.
func checkDataLayout(layout string) error {
	for _, spec := range strings.Split(layout, "-") {
		if spec == "E" {
			return fmt.Errorf("the module was built for a big-endian target (data layout %q), and BPF is little-endian", layout)
		}
		fields := strings.Split(spec, ":")
		if (fields[0] == "p" || fields[0] == "p0") && len(fields) > 1 && fields[1] != "64" {
			return fmt.Errorf("the module was built for a target with %s-bit pointers (data layout %q), and BPF's "+
				"are 64-bit", fields[1], layout)
		}
	}
	return nil
}

// stripAttributesModule removes target-specific attributes from attribute groups
// by tokenizing the body and filtering out BPF-invalid entries. LLVM's `opt`
// rejects empty attribute groups (`attributes #N = {  }`), so if stripping
// empties a group we substitute `nounwind` — benign and always true for BPF.
func stripAttributesModule(m *ir.Module) {
	for _, ag := range m.AttrGroups {
		tokens := ir.Words(ag.Body)
		filtered := make([]string, 0, len(tokens))
		changed := false
		for _, tok := range tokens {
			if isStrippedAttr(tok) {
				changed = true
				continue
			}
			filtered = append(filtered, tok)
		}
		if changed {
			if len(filtered) == 0 {
				filtered = []string{"nounwind"}
			}
			ag.Body = strings.Join(filtered, " ")
		}
	}
}

// isStrippedAttr reports whether an attribute token should be removed for BPF.
func isStrippedAttr(tok string) bool {
	for _, prefix := range strippedAttrPrefixes {
		if strings.HasPrefix(tok, prefix) {
			return true
		}
	}
	return false
}
