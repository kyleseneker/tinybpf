package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// maxBPFCallArgs is the number of arguments a BPF call passes, in R1 to R5.
const maxBPFCallArgs = 5

// forceInlineModule marks alwaysinline each function that must be inlined into its callers, so that opt inlines it,
// as C BPF code marks such functions __always_inline: one that a BPF call cannot express, and a subprogram that can
// panic, since a panic ends the program, which a subprogram cannot do for the program that called it.
func forceInlineModule(m *ir.Module) error {
	noInline := noInlineAttrRefs(m)
	metaByID := metadataByID(m)
	var errs []error
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		reason := mustInline(fn, metaByID)
		if reason == "" {
			continue
		}
		if noInline[fn.AttrRef] || hasAttr(fn.Attrs, "noinline") {
			errs = append(errs, fmt.Errorf("function %s %s and is marked noinline", fn.Name, reason))
			continue
		}
		if !hasAttr(fn.Attrs, "alwaysinline") {
			fn.AddAttribute("alwaysinline")
		}
	}
	return diag.WrapErrors(diag.StageTransform, "force-inline", errs,
		"remove //go:noinline from the function: one that can panic is inlined into the programs that call it, "+
			"since a panic ends the program, and one that returns or takes a struct by value, or has more than five "+
			"parameters, since a BPF call cannot, unless it takes and returns pointers instead")
}

// mustInline returns why fn must be inlined into its callers, or "" if it need not be.
func mustInline(fn *ir.Function, metaByID map[int]*ir.MetadataNode) string {
	if reason := bpfCallUnsupported(fn); reason != "" {
		return reason + ", which a BPF call cannot do,"
	}
	if fn.Section != ".text" {
		return "" // a program, where a panic returns
	}
	ir.EnsureBlocks(fn)
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if unquotedCallee(inst) == panicCallee {
				return "can panic" + atSource(metaByID, inst.Raw)
			}
		}
	}
	return ""
}

// bpfCallUnsupported returns why a BPF call cannot call fn, or "" if it can. A BPF function returns one register and
// takes at most five, so a BPF call cannot express a function that returns an aggregate, as a Go function returning a
// struct or several values does, or that takes one by value, or that has more than five parameters, counting
// TinyGo's context parameter.
func bpfCallUnsupported(fn *ir.Function) string {
	if isAggregateType(fn.RetType) {
		return "returns an aggregate"
	}
	params := fn.ParamList()
	if len(params) > maxBPFCallArgs {
		return fmt.Sprintf("has %d parameters", len(params))
	}
	for _, p := range params {
		if isAggregateType(p) {
			return "takes an aggregate by value"
		}
	}
	return ""
}

// isAggregateType reports whether an LLVM type, or a parameter starting with one, is a struct or array type.
func isAggregateType(t string) bool {
	t = strings.TrimSpace(t)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "<{") || strings.HasPrefix(t, "[") ||
		strings.HasPrefix(t, "%")
}

// hasAttr reports whether a space-separated attribute list contains attr.
func hasAttr(attrs, attr string) bool {
	for _, a := range strings.Fields(attrs) {
		if a == attr {
			return true
		}
	}
	return false
}
