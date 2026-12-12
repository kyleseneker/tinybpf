package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// TinyGo gives each Go function it compiles that is not exported one more parameter, last: a ptr to a closure's
// context, named %context in the function's definition, for which a direct call passes ptr undef. A BPF function has
// no closures, so the stages that give a Go function a BPF signature, a program's or a kfunc's, or that rewrite a call
// to one into a helper's or an intrinsic's, remove it.

// contextParam is the name of the context parameter in a function's definition.
const contextParam = "%context"

// contextArg is the context argument a direct call passes.
var contextArg = ir.Operand{Type: "ptr", Value: "undef"}

// isContextParam reports whether param, the last parameter of a Go function TinyGo compiled, is the context: a ptr,
// with any attributes, such as the readnone captures(none) TinyGo 0.45 adds, named %context in a definition and
// unnamed in a declaration.
func isContextParam(param string) bool {
	op := ir.ParseOperand(param)
	return op.Type == "ptr" && (op.Value == contextParam || op.Value == "")
}

// stripContextParam returns params, the parameters of a Go function TinyGo compiled, without the context, and reports
// whether they had it.
func stripContextParam(params string) (string, bool) {
	ps := ir.SplitOperands(params)
	if n := len(ps); n > 0 && isContextParam(ps[n-1]) {
		return strings.Join(ps[:n-1], ", "), true
	}
	return params, false
}

// stripContextArg returns args, the arguments of a direct call to a Go function TinyGo compiled, without the context.
func stripContextArg(args []ir.Operand) []ir.Operand {
	if n := len(args); n > 0 && args[n-1] == contextArg {
		return args[:n-1]
	}
	return args
}
