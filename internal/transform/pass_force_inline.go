package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// maxBPFCallArgs is the number of arguments a BPF call passes, in R1 to R5.
const maxBPFCallArgs = 5

// forceInlineModule marks alwaysinline each function that a BPF call cannot express, so that opt inlines it into its
// callers, as C BPF code marks such functions __always_inline. A BPF function returns one register and takes at most
// five, so this covers a function that returns an aggregate, as a Go function returning a struct or several values
// does, or that takes one by value, or that has more than five parameters, counting TinyGo's context parameter.
func forceInlineModule(m *ir.Module) error {
	noInline := noInlineAttrRefs(m)
	var errs []error
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		reason := bpfCallUnsupported(fn)
		if reason == "" {
			continue
		}
		if noInline[fn.AttrRef] || hasAttr(fn.Attrs, "noinline") {
			errs = append(errs, fmt.Errorf("function %s %s, which a BPF call cannot do, and is marked noinline", fn.Name, reason))
			continue
		}
		if !hasAttr(fn.Attrs, "alwaysinline") {
			fn.AddAttribute("alwaysinline")
		}
	}
	return diag.WrapErrors(diag.StageTransform, "force-inline", errs,
		"remove //go:noinline from the function, or return a pointer instead of a value")
}

// bpfCallUnsupported returns why a BPF call cannot call fn, or "" if it can.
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
