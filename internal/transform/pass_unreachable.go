package transform

import (
	"fmt"
	"io"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rewriteUnreachableModule ends each panic path, a call to panicCallee, with a
// return of 0 from its program, strips @llvm.trap calls, and replaces any other
// unreachable terminator with a default ret for the enclosing function's return
// type; the BPF llc backend rejects all three. It fails if a panic path is left
// in a subprogram, which opt did not inline into a program: the subprogram
// could not end the program that called it.
func rewriteUnreachableModule(m *ir.Module, w io.Writer) error {
	metaByID := metadataByID(m)
	var errs []error
	total, panics := 0, 0
	for _, fn := range m.Functions {
		n, p, first := rewriteUnreachableInFunction(fn)
		total += n
		panics += p
		if p > 0 && fn.Section == ".text" {
			errs = append(errs, fmt.Errorf("function %s can panic%s, but it is not inlined into a program, so a "+
				"panic could not end the program", fn.Name, atSource(metaByID, first)))
		}
	}
	removeTrapDeclare(m)
	removePanicDeclare(m)
	if len(errs) > 0 {
		return diag.WrapErrors(diag.StageOpt, "unreachable", errs,
			"a function whose address is taken, such as a callback, is not inlined; check the condition that panics "+
				"before the call and return instead")
	}
	if panics > 0 && w != nil {
		fmt.Fprintf(w, "[opt-scrub] %d panic path(s) end their program with a return of 0\n", panics)
	}
	if other := total - panics; other > 0 && w != nil {
		fmt.Fprintf(w, "[opt-scrub] replaced %d unreachable terminator(s) with a default return\n", other)
	}
	return nil
}

// rewriteUnreachableInFunction removes panicCallee and @llvm.trap calls and
// replaces unreachable instructions with default ret instructions in fn's
// blocks. It returns the number of rewrites, how many were panic paths, and the
// first panic call's text.
func rewriteUnreachableInFunction(fn *ir.Function) (int, int, string) {
	count, panics, first := 0, 0, ""
	retStmt := defaultRetForType(fn.RetType)
	for _, block := range fn.Blocks {
		kept := block.Instructions[:0]
		for _, inst := range block.Instructions {
			if unquotedCallee(inst) == panicCallee {
				if panics == 0 {
					first = inst.Raw
				}
				panics++
				continue
			}
			if unquotedCallee(inst) == "llvm.trap" {
				count++
				continue
			}
			if isUnreachable(inst) {
				indent := leadingWhitespace(inst.Raw)
				inst.Raw = indent + retStmt
				inst.Modified = true
				count++
			}
			kept = append(kept, inst)
		}
		block.Instructions = kept
	}
	if count > 0 || panics > 0 {
		fn.Modified = true
	}
	return count, panics, first
}

// removePanicDeclare marks the declaration of panicCallee as removed.
func removePanicDeclare(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if !e.Removed && e.Kind == ir.TopDeclare && e.Declare != nil && e.Declare.Name == panicCallee {
			e.Removed = true
		}
	}
}

// removeTrapDeclare marks `declare void @llvm.trap()` as removed.
func removeTrapDeclare(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed || e.Kind != ir.TopDeclare || e.Declare == nil {
			continue
		}
		if e.Declare.Name == "llvm.trap" {
			e.Removed = true
		}
	}
}

// leadingWhitespace returns the leading whitespace characters of line.
func leadingWhitespace(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// defaultRetForType returns a ret instruction for the given LLVM return type.
func defaultRetForType(retType string) string {
	if isAggregateType(retType) {
		return "ret " + retType + " zeroinitializer"
	}
	switch retType {
	case "", "void":
		return "ret void"
	case "ptr":
		return "ret ptr null"
	case "float", "double", "half":
		return "ret " + retType + " 0.0"
	default:
		return "ret " + retType + " 0"
	}
}
