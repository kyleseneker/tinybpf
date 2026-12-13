package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rewriteKsymExistsModule replaces each call to bpf.KsymExists with a comparison of its symbol's address with null, as
// clang compiles bpf_ksym_exists, and makes the symbol weak, as C's __weak does, so a loader gives a symbol the kernel
// lacks the address 0 instead of failing the load. It runs before extract-programs, which deletes the check's generic
// functions it leaves uncalled.
func rewriteKsymExistsModule(m *ir.Module) error {
	var errs []error
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			insts := block.Instructions[:0]
			for _, inst := range block.Instructions {
				callee := inst.CalleeName()
				for _, ref := range ir.GlobalRefs(inst.String()) {
					if isKsymExists(ref) && ref != callee {
						errs = append(errs, fmt.Errorf("bpf.KsymExists is used other than by a call%s; call it",
							goLine(sourceLoc(m, inst))))
					}
				}
				if isKsymExists(callee) {
					check, err := ksymCheck(m, inst)
					if err != nil {
						errs = append(errs, err)
					}
					if check == nil {
						continue
					}
					inst = check
				}
				insts = append(insts, inst)
			}
			block.Instructions = insts
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, "")
}

// isKsymExists reports whether the function named name is an instance of bpf.KsymExists.
func isKsymExists(name string) bool {
	return strings.HasPrefix(name, bpfPackage+".KsymExists[")
}

// ksymCheck makes weak the symbol that inst, a call of m's to bpf.KsymExists, checks, and returns the comparison of
// its address with null that replaces inst, or nil if inst's result is unused. The symbol must be a kfunc or a
// //go:extern variable other than a kconfig variable, which loaders must resolve.
func ksymCheck(m *ir.Module, inst *ir.Instruction) (*ir.Instruction, error) {
	name := ksymArg(inst)
	switch {
	case makeWeak(m, name):
	case isKconfigName(name):
		return nil, fmt.Errorf("bpf.KsymExists can't check %s, a kconfig variable, which loaders must resolve%s",
			name, goLine(sourceLoc(m, inst)))
	default:
		return nil, fmt.Errorf("bpf.KsymExists needs a kfunc or the address of a //go:extern variable%s; pass one, "+
			"such as bpfKfuncBpfTaskFromPid", goLine(sourceLoc(m, inst)))
	}
	if inst.SSAName == "" {
		return nil, nil
	}
	return ir.ParseInstruction(fmt.Sprintf("  %s = icmp ne ptr %s, null%s", inst.SSAName, ir.Ref(name),
		dbgAttachment(inst))), nil
}

// ksymArg returns the name of the one global among the arguments of inst, a call to bpf.KsymExists, beside the
// undefined context TinyGo passes with a func value, or "" if its arguments are not that.
func ksymArg(inst *ir.Instruction) string {
	name := ""
	for _, arg := range stripContextArg(inst.Call.Args) {
		switch g := ir.RefName(arg.Value); {
		case g != "" && ir.Ref(g) == arg.Value && name == "":
			name = g
		case arg.Value != "undef" && arg.Value != "null":
			return ""
		}
	}
	return name
}

// makeWeak gives the kfunc or extern variable of m named name extern_weak linkage, as C's __weak does, and reports
// whether name is one; a kconfig variable is none, since loaders must resolve it.
func makeWeak(m *ir.Module, name string) bool {
	for _, e := range m.Entries {
		switch {
		case e.Declare != nil && e.Declare.Name == name:
			if kind, _ := declOf(name); kind != kfuncDecl {
				return false
			}
			if !strings.HasPrefix(e.Declare.RetAttrs, "extern_weak") {
				e.Declare.RetAttrs = strings.TrimSpace("extern_weak " + e.Declare.RetAttrs)
			}
			return true
		case e.Global != nil && e.Global.Name == name:
			g := e.Global
			if g.Initializer != "" || isKconfigName(name) {
				return false
			}
			g.Linkage = strings.Replace(g.Linkage, "external", "extern_weak", 1)
			return strings.Contains(g.Linkage, "extern_weak")
		}
	}
	return false
}
