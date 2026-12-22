package transform

import (
	"errors"
	"fmt"
	"slices"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// helperCallback is the callback a helper takes: the index of its argument, and whether the next argument is the
// context the helper calls it with, a pointer to the stack.
type helperCallback struct {
	arg     int
	context bool
}

// callbackHint is the hint for helper calls whose callback the kernel cannot call.
const callbackHint = "give a helper a function, a function literal, or a method of a local variable, and wrap any other " +
	"method in a function literal, as func(i uint64) int64 { return v.step(i) }; a timer's callback runs after the " +
	"program, so keep what it needs in its map's value"

// callbacksModule passes each helper that takes a callback, such as bpf_loop, the function and context the kernel
// calls it with. TinyGo passes a Go function as its closure context, then the function, and gives every Go function
// its context as its last parameter, which is where the kernel passes a callback's: so the variables a function
// literal captures, which are on the program's stack, are the callback_ctx a C program would declare a struct for. A
// function without a context gets null. It fails the build for a callback that is not a function, and for a context
// the kernel does not take: one that is not on the stack, or any for a helper that takes none, such as
// bpf_timer_set_callback. It runs after opt, which inlines a map's methods, so the callback is the one a program names.
func callbacksModule(m *ir.Module) error {
	globals := m.GlobalsByName()
	var errs []error
	eachHelperCall(m, func(id int64, inst *ir.Instruction, defs map[string]*ir.Instruction) {
		cb, ok := bpfHelperCallbacks[id]
		if !ok {
			return
		}
		if err := lowerCallback(inst.Call, cb, defs, globals); err != nil {
			errs = append(errs, fmt.Errorf("bpf_%s %w%s", bpfHelperNames[id], err, goLine(sourceLoc(m, inst))))
		}
	})
	return fail.WrapErrors(diag.StageOpt, errs, callbackHint)
}

// lowerCallback gives call, of a helper that takes the callback cb, the callback's function and then its context, if
// the helper takes one, in place of a Go function's context and then the function. defs defines the local values of the
// function that makes the call, and globals holds the module's.
func lowerCallback(call *ir.CallInst, cb helperCallback, defs map[string]*ir.Instruction,
	globals map[string]*ir.Global) error {
	if len(call.Args) < cb.arg+2 {
		return errors.New("is not given a Go function as its callback")
	}
	context, function := call.Args[cb.arg], call.Args[cb.arg+1]
	for _, src := range valueSources(function.Value, defs) {
		if what := describeSource(src, defs, globals); what != "" {
			return fmt.Errorf("is given %s, not a function, as its callback", what)
		}
	}
	args := slices.Clone(call.Args[:cb.arg])
	args = append(args, function)
	switch {
	case !captures(context.Value, defs):
		if cb.context {
			args = append(args, ir.Operand{Type: "ptr", Value: "null"})
		}
	case !cb.context:
		return errors.New("is given a callback that uses the program's local variables, which are gone when it runs")
	default:
		for _, src := range valueSources(context.Value, defs) {
			if what := offStack(src, defs, globals); what != "" {
				return fmt.Errorf("is given a method of %s, not of a local variable, as its callback", what)
			}
		}
		args = append(args, context)
	}
	call.Args = append(args, call.Args[cb.arg+2:]...)
	return nil
}

// captures reports whether context, a Go function's closure context, holds anything: TinyGo leaves the context of a
// function that captures nothing undefined.
func captures(context string, defs map[string]*ir.Instruction) bool {
	return slices.ContainsFunc(valueSources(context, defs), func(src string) bool {
		return src != "null" && !isUndefined(src)
	})
}

// offStack describes src, one of valueSources' values, if it is certainly not a pointer to the stack, as a method
// value's receiver may be: a variable, what a call such as a map's lookup returned, or an integer. It returns "" for a
// pointer to the stack and for a value it cannot tell about, such as a parameter or a load.
func offStack(src string, defs map[string]*ir.Instruction, globals map[string]*ir.Global) string {
	def := defs[src]
	switch {
	case globals[ir.RefName(src)] != nil:
		return describeSource(src, defs, globals)
	case src == "null" || isUndefined(src):
		return "" // of a function that captures nothing, which a program chooses instead of one that does
	case !ir.IsLocal(src) || def != nil && def.Op == "inttoptr":
		return "an integer"
	case def != nil && def.Call != nil:
		return "what a call returned"
	}
	return ""
}
