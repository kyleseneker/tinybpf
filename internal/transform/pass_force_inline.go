package transform

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// maxBPFCallArgs is the number of arguments a BPF call passes, in R1 to R5.
const maxBPFCallArgs = 5

// funcParamSuffix ends the name TinyGo gives the function of a parameter that is a Go function, such as
// %callback.funcptr, which follows its closure context, %callback.context.
const funcParamSuffix = ".funcptr"

// forceInlineModule marks alwaysinline each function that must be inlined into its callers, so that opt inlines it,
// as C BPF code marks such functions __always_inline: one that a BPF call cannot express, a program that another function
// calls, a subprogram that can panic, since a panic ends the program, which a subprogram cannot do for the program that
// called it, and a string comparison, as clang compiles C's memcmp.
func forceInlineModule(m *ir.Module) error {
	noInline, users := noInlineAttrRefs(m), functionUsers(m)
	var errs []error
	for _, fn := range m.Functions {
		reason, loc := mustInline(m, fn)
		if reason == "" || isProgram(fn) && len(users[fn.Name]) == 0 {
			continue
		}
		if isNoInline(fn, noInline) {
			errs = append(errs, fmt.Errorf("function %s %s and is marked noinline%s", fn.Name, reason, goLine(loc)))
			continue
		}
		markAlwaysInline(fn)
	}
	return fail.WrapErrors(diag.StageTransform, errs,
		"remove //go:noinline from the function: one that can panic is inlined into the programs that call it, "+
			"since a panic ends the program, a program into the functions that call it, and one that takes a function, "+
			"returns or takes a struct by value, or has more than five parameters, since a BPF call cannot, unless it "+
			"takes and returns pointers instead")
}

// isNoInline reports whether fn is marked noinline, itself or by its attribute group, which refs, noInlineAttrRefs',
// holds.
func isNoInline(fn *ir.Function, refs map[string]bool) bool {
	return refs[fn.AttrRef()] || hasAttr(fn.Attrs, "noinline")
}

// markAlwaysInline marks fn alwaysinline.
func markAlwaysInline(fn *ir.Function) {
	if !hasAttr(fn.Attrs, "alwaysinline") {
		fn.Attrs = strings.TrimSpace(fn.Attrs + " alwaysinline")
	}
}

// mustInline returns why fn, a function of m, must be inlined into its callers, or "" if it need not be, and the Go
// line of the reason: fn's, or that of a panic in it. A global function is never inlined: global-functions fails for one
// a BPF call cannot call, and unreachable for one that can panic.
func mustInline(m *ir.Module, fn *ir.Function) (reason, loc string) {
	if isGlobalFunc(fn) {
		return "", ""
	}
	if isProgram(fn) {
		return "is a program, which only the kernel can call,", funcLoc(m, fn)
	}
	if reason := bpfCallUnsupported(fn); reason != "" {
		return reason + ", which a BPF call cannot do,", funcLoc(m, fn)
	}
	if isStringComparison(fn.Name) {
		return "compares strings, which C's memcmp does inline,", ""
	}
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.CalleeName() == panicCallee {
				return "can panic", sourceLoc(m, inst)
			}
		}
	}
	return "", ""
}

// bpfCallUnsupported returns why a BPF call cannot call fn, or "" if it can. A BPF function returns one register and
// takes at most five, so a BPF call cannot express a function that returns an aggregate, as a Go function returning a
// struct or several values does, or that takes one by value, or that has more than five parameters, counting
// TinyGo's context parameter. Nor can it pass a Go function, which the function called could not call, and whose
// closure context is undefined if it captures nothing; inlined, the function calls the one it is given, or gives it
// to a helper as its callback.
func bpfCallUnsupported(fn *ir.Function) string {
	if isAggregateType(fn.RetType) {
		return "returns an aggregate"
	}
	params := fn.ParamList()
	if len(params) > maxBPFCallArgs {
		return fmt.Sprintf("has %d parameters", len(params))
	}
	for _, p := range params {
		param := ir.ParseOperand(p)
		if isAggregateType(param.Type) {
			return "takes an aggregate by value"
		}
		if strings.HasSuffix(ir.LocalName(param.Value), funcParamSuffix) {
			return "takes a function"
		}
	}
	return ""
}

// isAggregateType reports whether t, an LLVM type, is a struct or array type.
func isAggregateType(t string) bool {
	typ, err := ir.ParseType(t)
	return err == nil && typ.Aggregate()
}

// hasAttr reports whether attrs, an attribute list such as "nounwind noinline", has attr.
func hasAttr(attrs, attr string) bool {
	return slices.Contains(ir.Words(attrs), attr)
}
