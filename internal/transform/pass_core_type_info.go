package transform

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// coreTypeInfoName is the bpf package function whose calls the core pass replaces with CO-RE type relocations.
const coreTypeInfoName = bpfPackage + ".coreTypeInfo"

// rewriteCoreTypeInfoModule replaces each call to bpf.coreTypeInfo, which an instance of a generic bpf package
// function such as CoreTypeExists[T] makes, with llvm.bpf.preserve.type.info for T's debug type, as clang does for
// bpf_core_type_exists(T).
func rewriteCoreTypeInfoModule(m *ir.Module) error {
	typeMeta := coreTypeMeta(m)
	var errs []error
	seq := 0
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.CalleeName() == typeInfoIntrinsic { // core-access's
					seq++
				}
			}
		}
	}
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Call == nil || inst.CalleeName() != coreTypeInfoName {
					continue
				}
				comp, err := coreTypeInfoTarget(fn, typeMeta)
				if err == nil {
					err = rewriteTypeInfoCall(inst, comp, seq)
				}
				if err != nil {
					errs = append(errs, err)
					continue
				}
				seq++
			}
		}
	}
	if seq > 0 {
		m.AddDeclaration(typeInfoIntrinsicDecl)
	}
	return fail.WrapErrors(diag.StageTransform, errs,
		"pass a bpfCore struct type, such as bpf.CoreTypeExists[bpfCoreTaskStruct]()")
}

// rewriteTypeInfoCall makes inst, a call to bpf.coreTypeInfo(flag), the typeInfoCall for flag against comp.
func rewriteTypeInfoCall(inst *ir.Instruction, comp *ir.MetadataNode, seq int) error {
	var typ, arg string
	if args := stripContextArg(inst.Call.Args); len(args) == 1 {
		typ, arg = args[0].Type, args[0].Value
	}
	if typ != "i64" {
		return errors.New("a call to bpf.coreTypeInfo does not pass one i64 flag")
	}
	flag, err := strconv.ParseInt(arg, 10, 64)
	if err != nil {
		return errors.New("a call to bpf.coreTypeInfo passes a flag that is not a constant")
	}
	call := typeInfoCall(seq, flag, comp)
	inst.Call.Callee, inst.Call.Args = call.Call.Callee, call.Call.Args
	inst.Metadata = append(inst.Metadata, call.Metadata...)
	return nil
}

// coreTypeInfoTarget returns the debug struct type of the type argument fn, an instance of a generic bpf package
// function such as CoreTypeExists[named:main.bpfCoreTaskStruct], was instantiated with, which must be a bpfCore
// struct. The type comes from fn's name: TinyGo describes the type parameter in debug information as an interface.
func coreTypeInfoTarget(fn *ir.Function, typeMeta map[string]*ir.MetadataNode) (*ir.MetadataNode, error) {
	typeName, arg, ok := coreTypeArg(fn.Name)
	switch {
	case arg == "":
		return nil, fmt.Errorf("%s calls bpf.coreTypeInfo but is not an instance of a generic function", fn.Name)
	case !ok:
		return nil, fmt.Errorf("%s: %s is not a bpfCore struct", fn.Name, arg)
	}
	comp := typeMeta["%"+typeName]
	if comp == nil {
		return nil, fmt.Errorf("%s: %s has no debug type; use the type elsewhere in the program, such as through a "+
			"typed pointer variable, so that TinyGo describes it", fn.Name, typeName)
	}
	return comp, nil
}
