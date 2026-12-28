package transform

import (
	"fmt"
	"go/types"
	"path/filepath"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// describeReads records the type of the struct in memory that each field access of d's module starts from, if one is a
// bpfCore struct, for core-access to tell those by. TinyGo records only a variable's type, and the struct's IR
// type cannot tell, since LLVM gives structs of one layout one type, of any one's name: nothing in the IR says that
// (*bpfCoreTaskStruct)(p).Tgid, or a field of a call's result, reads a kernel struct.
func (d *describer) describeReads() error {
	pointees := map[*ir.Instruction]types.Type{} // by the field access
	core := false
	for _, fn := range d.m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				// A promoted field's access follows those to the structs that embed it.
				access, steps := inst, d.pointees(inst)
				for i := len(steps) - 1; i >= 0 && access != nil; i-- {
					if steps[i] != nil {
						pointees[access] = steps[i]
						core = core || isCoreType(steps[i])
					}
					if i > 0 {
						access = outerAccess(fn, access)
					}
				}
			}
		}
	}
	if !core {
		return nil
	}
	layout := newIRLayout(d.m)
	for _, fn := range d.m.Functions {
		for _, block := range fn.Blocks {
			insts := make([]*ir.Instruction, 0, len(block.Instructions))
			for _, inst := range block.Instructions {
				if t := pointees[inst]; t != nil {
					record, err := d.pointeeRecord(inst, t, layout)
					if err != nil {
						return err
					}
					insts = append(insts, record)
				}
				insts = append(insts, inst)
			}
			block.Instructions = insts
		}
	}
	return nil
}

// checkConstantReads returns an error for each access to a field of a bpfCore struct at a constant address, such as a
// kernel symbol's, which d's module has no access of to relocate.
func (d *describer) checkConstantReads() error {
	var errs []error
	for _, r := range d.prog.ConstantReads {
		if isCoreType(r.Struct) {
			errs = append(errs, fmt.Errorf("a field access reads a %s at the address of %s, which TinyGo makes a constant, "+
				"so it cannot be relocated (%s:%d)", types.TypeString(r.Struct, func(*types.Package) string { return "" }),
				r.Var.Name(), filepath.Base(r.Pos.Filename), r.Pos.Line))
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, "hide the address of a kernel symbol or a map from TinyGo, as in "+
		"task := bpf.BarrierVar((*bpfCoreTaskStruct)(unsafe.Pointer(&initTask))); a struct the program lays out itself "+
		"takes no bpfCore prefix")
}

// pointees returns the gosrc.Program.Pointees of the field selector inst, an instruction of d's module, is the access
// of, or nil if it is none's.
func (d *describer) pointees(inst *ir.Instruction) []types.Type {
	if !isFieldGEP(inst) {
		return nil
	}
	loc := location(d.m, inst)
	line, column := lineColumn(loc)
	if column == 0 {
		return nil
	}
	for _, s := range scopes(d.m, loc) {
		if f := fileOf(d.m, s); f != nil {
			return d.prog.Pointees(filepath.Join(unescapeLLVMString(f.Fields["directory"]),
				unescapeLLVMString(f.Fields["filename"])), line, column)
		}
	}
	return nil
}

// outerAccess returns the field access of fn that access, another, starts from: from its field, or from what the pointer
// in its field points to. It returns nil if access starts from none.
func outerAccess(fn *ir.Function, access *ir.Instruction) *ir.Instruction {
	def := findSSADef(fn.Blocks, access.Operands[0].Value)
	if def != nil && def.Op == "load" {
		def = findSSADef(fn.Blocks, def.Operands[0].Value)
	}
	if def == nil || !isFieldGEP(def) {
		return nil
	}
	return def
}

// pointeeRecord returns a debug record that the pointer access, a field access, goes through points to t, a struct, as
// TinyGo records a variable that holds the pointer. Its variable has no name, and is at the access.
func (d *describer) pointeeRecord(access *ir.Instruction, t types.Type, layout irLayout) (*ir.Instruction, error) {
	irType, err := ir.ParseType(access.Type)
	if err != nil {
		return nil, err
	}
	pointee, err := d.structType(t, irType, layout)
	if err != nil {
		return nil, err
	}
	v := d.m.AddMetadata(fmt.Sprintf("!DILocalVariable(scope: %s, type: %s)", location(d.m, access).Fields["scope"],
		d.m.AddMetadata(fmt.Sprintf("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64)", pointee))))
	return ir.ParseInstruction(fmt.Sprintf("    #dbg_value(%s, %s, !DIExpression(), %s)", access.Operands[0], v,
		access.Metadata.Get("dbg"))), nil
}

// structType returns a debug type of d's module for t, a struct whose IR type is irType: TinyGo's, or, if TinyGo
// describes none, as when no variable's type leads to it, one like it.
func (d *describer) structType(t types.Type, irType *ir.Type, layout irLayout) (string, error) {
	var name string
	if named, ok := types.Unalias(t).(*types.Named); ok {
		name = goSymbolName(named.Obj())
		// A function's own type can have the name of another function's.
		if ref, ok := d.typedefs[name]; ok && named.Obj().Parent() == named.Obj().Pkg().Scope() {
			return ref, nil
		}
	}
	st := t.Underlying().(*types.Struct)
	resolved, ok := layout.resolve(irType)
	if !ok || resolved.Kind != ir.StructType || len(resolved.Fields) != st.NumFields() {
		return "", fmt.Errorf("the IR type of %s is %s, which has other fields", t, irType)
	}
	offsets, err := layout.fieldOffsets(resolved)
	if err != nil {
		return "", err
	}
	members := make([]string, st.NumFields())
	for i := range members {
		member, err := d.memberType(st.Field(i).Type(), resolved.Fields[i], layout)
		if err != nil {
			return "", err
		}
		size, err := layout.size(resolved.Fields[i])
		if err != nil {
			return "", err
		}
		members[i] = d.m.AddMetadata(fmt.Sprintf(
			"!DIDerivedType(tag: DW_TAG_member, name: %q, baseType: %s, size: %d, offset: %d)", st.Field(i).Name(), member,
			size*8, offsets[i]*8))
	}
	size, err := layout.size(resolved)
	if err != nil {
		return "", err
	}
	return d.m.AddMetadata(fmt.Sprintf("!DICompositeType(tag: DW_TAG_structure_type, name: %q, size: %d, elements: %s)",
		name, size*8, d.m.AddMetadata("!{"+strings.Join(members, ", ")+"}"))), nil
}

// memberType returns a debug type of d's module for t, the Go type of a struct's field, whose IR type is irType, as
// loaders match a kernel struct's member by: a struct, an array, an integer, one named for a kernel enum, or a bool, a
// pointer to anything, or, for a type C has none like, such as a string, a struct of its size with no members.
func (d *describer) memberType(t types.Type, irType *ir.Type, layout irLayout) (string, error) {
	size, err := layout.size(irType)
	if err != nil {
		return "", err
	}
	switch u := t.Underlying().(type) {
	case *types.Struct:
		return d.structType(t, irType, layout)
	case *types.Array:
		elem, err := d.memberType(u.Elem(), irType.Elem, layout)
		if err != nil {
			return "", err
		}
		return d.m.AddMetadata(fmt.Sprintf("!DICompositeType(tag: DW_TAG_array_type, baseType: %s, size: %d, elements: %s)",
			elem, size*8, d.m.AddMetadata("!{"+d.m.AddMetadata(fmt.Sprintf("!DISubrange(count: %d, lowerBound: 0)",
				u.Len()))+"}"))), nil
	case *types.Pointer:
		return d.debugType(types.Typ[types.UnsafePointer])
	case *types.Basic:
		ref, err := d.debugType(u)
		if err != nil {
			break
		}
		if isCoreType(t) { // a kernel enum
			ref = d.m.AddMetadata(fmt.Sprintf("!DIDerivedType(tag: DW_TAG_typedef, name: %q, baseType: %s)",
				goSymbolName(types.Unalias(t).(*types.Named).Obj()), ref))
		}
		return ref, nil
	}
	return d.m.AddMetadata(fmt.Sprintf("!DICompositeType(tag: DW_TAG_structure_type, size: %d, elements: !{})",
		size*8)), nil
}

// isCoreType reports whether t is a bpfCore type.
func isCoreType(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && isCoreTypeName(goSymbolName(named.Obj()))
}
