package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// callRewrite returns the instructions that replace inst, a call of a function of the bpf package.
type callRewrite func(inst *ir.Instruction) ([]*ir.Instruction, error)

// rewriteBPFCalls replaces each call in m of a function of the bpf package that stands for something no Go does, with
// what the function's rewrite, by its name, such as KsymExists, returns. It returns the rewrites' errors, and one for
// each use of such a function other than by a call. The stages that run it do so before extract-programs, which deletes
// the instances of generic functions that it leaves uncalled.
func rewriteBPFCalls(m *ir.Module, rewrites map[string]callRewrite) []error {
	var errs []error
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			insts := make([]*ir.Instruction, 0, len(block.Instructions))
			for _, inst := range block.Instructions {
				callee := inst.CalleeName()
				for _, ref := range ir.GlobalRefs(inst.String()) {
					if name := bpfIdent(ref); rewrites[name] != nil && ref != callee {
						errs = append(errs, fmt.Errorf("bpf.%s is used other than by a call%s; call it", name,
							goLine(sourceLoc(m, inst))))
					}
				}
				rewrite := rewrites[bpfIdent(callee)]
				if rewrite == nil {
					insts = append(insts, inst)
					continue
				}
				replacement, err := rewrite(inst)
				if err != nil {
					errs = append(errs, err)
				}
				insts = append(insts, replacement...)
			}
			block.Instructions = insts
		}
	}
	return errs
}

// bpfIdent returns the Go name of the function or type of the bpf package that the one named name is, or is an instance
// of, such as CoreEnumValue for bpf.CoreEnumValue[named:main.bpfCoreCgroupSubsysID], or "" if it is none.
func bpfIdent(name string) string {
	ident, ok := strings.CutPrefix(name, bpfPackage+".")
	if !ok {
		return ""
	}
	ident, _, _ = strings.Cut(ident, "[")
	return ident
}
