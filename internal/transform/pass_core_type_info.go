package transform

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// coreTypeInfoName is the bpf package function whose calls the core pass replaces with CO-RE type relocations.
const coreTypeInfoName = bpfPackage + ".coreTypeInfo"

// typeInfoIntrinsic is the LLVM intrinsic llc turns into a CO-RE type relocation.
const typeInfoIntrinsic = "@llvm.bpf.preserve.type.info"

// rewriteCoreTypeInfoModule replaces each call to bpf.coreTypeInfo, which an instance of a generic bpf package
// function such as CoreTypeExists[T] makes, with llvm.bpf.preserve.type.info for T's debug type, as clang does for
// bpf_core_type_exists(T).
func rewriteCoreTypeInfoModule(m *ir.Module) error {
	byID := metadataByID(m)
	typeMeta := findCoreTypeMetaFromAST(m)
	var errs []error
	seq := 0
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Kind != ir.InstCall || inst.Call == nil || unquotedCallee(inst) != coreTypeInfoName {
					continue
				}
				comp, err := coreTypeInfoTarget(fn, typeMeta, byID)
				if err == nil {
					err = rewriteTypeInfoCall(inst, comp, seq)
				}
				if err != nil {
					errs = append(errs, err)
					continue
				}
				fn.Modified = true
				seq++
			}
		}
	}
	if seq > 0 {
		addIntrinsicDeclToModule(m, "llvm.bpf.preserve.type.info", typeInfoIntrinsicDecl)
	}
	return diag.WrapErrors(diag.StageTransform, "core-type-info", errs,
		"pass a bpfCore struct type, such as bpf.CoreTypeExists[bpfCoreTaskStruct]()")
}

// rewriteTypeInfoCall makes inst, a call to bpf.coreTypeInfo(flag), call typeInfoIntrinsic with flag against comp.
// seq makes each call distinct, so that opt does not merge relocations, as clang numbers them.
func rewriteTypeInfoCall(inst *ir.Instruction, comp *ir.MetadataNode, seq int) error {
	arg := stripTrailingUndef(inst.Call.Args)
	if !strings.HasPrefix(arg, "i64 ") || strings.Contains(arg, ",") {
		return fmt.Errorf("call to bpf.coreTypeInfo does not match the expected pattern: %s", strings.TrimSpace(inst.Raw))
	}
	flag, err := strconv.ParseInt(strings.TrimPrefix(arg, "i64 "), 10, 64)
	if err != nil {
		return fmt.Errorf("bpf.coreTypeInfo's flag is not a constant: %s", strings.TrimSpace(inst.Raw))
	}
	inst.Call.Callee = typeInfoIntrinsic
	inst.Call.Args = fmt.Sprintf("i32 %d, i64 %d", seq, flag)
	inst.Metadata = append(inst.Metadata, ir.MetaAttach{Key: "llvm.preserve.access.index", Value: fmt.Sprintf("!%d", comp.ID)})
	inst.Modified = true
	return nil
}

// coreTypeInfoTarget returns the debug struct type of the type argument fn, an instance of a generic bpf package
// function such as CoreTypeExists[named:main.bpfCoreTaskStruct], was instantiated with, which must be a bpfCore
// struct. The type comes from fn's name: TinyGo describes the type parameter in debug information as an interface.
func coreTypeInfoTarget(fn *ir.Function, typeMeta map[string]int, byID map[int]*ir.MetadataNode) (*ir.MetadataNode, error) {
	open := strings.Index(fn.Name, "[")
	if open < 0 || !strings.HasSuffix(fn.Name, "]") {
		return nil, fmt.Errorf("%s calls bpf.coreTypeInfo but is not an instance of a generic function", fn.Name)
	}
	arg := fn.Name[open+1 : len(fn.Name)-1]
	typeName, named := strings.CutPrefix(arg, "named:")
	if !named || !strings.Contains(typeName, "bpfCore") {
		return nil, fmt.Errorf("%s: %s is not a bpfCore struct", fn.Name, arg)
	}
	id, ok := typeMeta["%"+typeName]
	if !ok || byID[id] == nil {
		return nil, fmt.Errorf("%s: %s has no debug type; use the type elsewhere in the program, such as through a "+
			"typed pointer variable, so that TinyGo describes it", fn.Name, typeName)
	}
	return byID[id], nil
}
