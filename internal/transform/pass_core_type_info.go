package transform

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// coreTypeInfoName is the bpf package function whose calls the core pass replaces with CO-RE type relocations.
const coreTypeInfoName = bpfPackage + ".coreTypeInfo"

// typeInfoIntrinsic is the LLVM intrinsic llc turns into a CO-RE type relocation.
const typeInfoIntrinsic = "llvm.bpf.preserve.type.info"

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

// rewriteTypeInfoCall makes inst, a call to bpf.coreTypeInfo(flag), call typeInfoIntrinsic with flag against comp.
// seq makes each call distinct, so that opt does not merge relocations, as clang numbers them.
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
	inst.Call.Callee = typeInfoIntrinsic
	inst.Call.Args = []ir.Operand{{Type: "i32", Value: strconv.Itoa(seq)}, {Type: "i64", Value: strconv.FormatInt(flag, 10)}}
	inst.Metadata = append(inst.Metadata, ir.MetaAttach{Key: "llvm.preserve.access.index", Value: comp.Ref()})
	return nil
}

// coreTypeInfoTarget returns the debug struct type of the type argument fn, an instance of a generic bpf package
// function such as CoreTypeExists[named:main.bpfCoreTaskStruct], was instantiated with, which must be a bpfCore
// struct. The type comes from fn's name: TinyGo describes the type parameter in debug information as an interface.
func coreTypeInfoTarget(fn *ir.Function, typeMeta map[string]*ir.MetadataNode) (*ir.MetadataNode, error) {
	open := strings.Index(fn.Name, "[")
	if open < 0 || !strings.HasSuffix(fn.Name, "]") {
		return nil, fmt.Errorf("%s calls bpf.coreTypeInfo but is not an instance of a generic function", fn.Name)
	}
	arg := fn.Name[open+1 : len(fn.Name)-1]
	typeName, named := strings.CutPrefix(arg, "named:")
	if !named || !isCoreTypeName(typeName) {
		return nil, fmt.Errorf("%s: %s is not a bpfCore struct", fn.Name, arg)
	}
	comp := typeMeta["%"+typeName]
	if comp == nil {
		return nil, fmt.Errorf("%s: %s has no debug type; use the type elsewhere in the program, such as through a "+
			"typed pointer variable, so that TinyGo describes it", fn.Name, typeName)
	}
	return comp, nil
}
