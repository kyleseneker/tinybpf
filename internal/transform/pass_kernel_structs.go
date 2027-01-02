package transform

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// kernelStructsModule gives each bpf package type that is a kernel struct, such as BpfSpinLock, its kernel name in
// BTF, by which the kernel knows a program's context, and tags the pointer in each bpf.Kptr as C's __kptr does. It points
// the struct members and array elements of these types at the kernel's type rather than at their typedef, and those of a
// struct that holds one at the struct: the verifier finds a bpf_spin_lock in a map value as a member whose type is a
// struct of that name, and does not look through the typedef TinyGo makes of every named Go type. It fails for a
// bpf.Kptr of anything but a kernel struct.
func kernelStructsModule(m *ir.Module) error {
	typeFor := make(map[string]string) // a typedef's reference to the type the kernel looks for
	var errs []error
	for _, mn := range m.MetadataNodes {
		if mn.Kind != "DIDerivedType" || mn.Fields["tag"] != "DW_TAG_typedef" {
			continue
		}
		name := mn.Fields["name"]
		if isGenericInstance(name, bpfPackageKptrPrefix) {
			ptr, err := tagKptr(m, mn)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			typeFor[mn.Ref()] = ptr
			continue
		}
		kernelName, ok := bpfKernelStructs[bpfIdent(name)]
		if !ok {
			continue
		}
		comp := typedefStruct(m, mn)
		if comp == nil {
			continue
		}
		mn.SetString("name", kernelName)
		comp.SetString("name", kernelName)
		typeFor[mn.Ref()] = comp.Ref()
	}
	if len(typeFor) > 0 {
		repointTypedefs(m, typeFor)
	}
	return fail.WrapErrors(diag.StageTransform, errs,
		"a bpf.Kptr holds an object of the kernel's: give it a bpfCore struct type, as in bpf.Kptr[bpfCoreTaskStruct]")
}

// repointTypedefs points each struct member and array element of m whose type is a typedef in typeFor, which gives the
// type the kernel looks for, at that type, and each whose type is a typedef of a struct that holds one at the struct.
func repointTypedefs(m *ir.Module, typeFor map[string]string) {
	points := make(map[*ir.MetadataNode]string) // found before any changes, which would hide what a struct holds
	for _, mn := range m.MetadataNodes {
		if tag := mn.Fields["tag"]; tag != "DW_TAG_member" && tag != "DW_TAG_array_type" {
			continue
		}
		typ := m.Meta(mn.Fields["baseType"])
		if typ == nil || typ.Fields["tag"] != "DW_TAG_typedef" {
			continue
		}
		if kernelType := typeFor[typ.Ref()]; kernelType != "" {
			points[mn] = kernelType
		} else if holdsType(m, typ, typeFor) {
			points[mn] = resolveTypedefs(m, typ).Ref()
		}
	}
	for mn, typ := range points {
		mn.SetValue("baseType", typ)
	}
}

// holdsType reports whether typ, a debug type of m, is a struct, or a typedef of one, that holds by value a typedef in
// typeFor: in a member, an array, or another struct.
func holdsType(m *ir.Module, typ *ir.MetadataNode, typeFor map[string]string) bool {
	comp := resolveTypedefs(m, typ)
	if comp == nil || comp.Fields["tag"] != "DW_TAG_structure_type" {
		return false
	}
	return slices.ContainsFunc(elements(m, comp), func(member *ir.MetadataNode) bool {
		held := m.Meta(member.Fields["baseType"])
		for isArrayType(held) {
			held = m.Meta(held.Fields["baseType"])
		}
		return held != nil && (typeFor[held.Ref()] != "" || holdsType(m, held, typeFor))
	})
}

// tagKptr gives the pointer in the struct that typedef, a bpf.Kptr of m, names the BTF type tag kptr, by which the
// kernel finds it in a map value, and returns a reference to its debug type. The pointer and the struct's member become
// copies, since LLVM makes one node of those that other types have in common.
func tagKptr(m *ir.Module, typedef *ir.MetadataNode) (string, error) {
	comp := typedefStruct(m, typedef)
	member := elements(m, comp)[0]
	ptr := m.Meta(member.Fields["baseType"])
	if object := m.Meta(ptr.Fields["baseType"]); object == nil || !isCoreTypeName(object.Fields["name"]) ||
		typedefStruct(m, object) == nil {
		return "", fmt.Errorf("bpf.%s is of a type that is not a kernel struct",
			strings.TrimPrefix(typedef.Fields["name"], bpfPackage+"."))
	}
	ptr, member = m.CopyMetadata(ptr), m.CopyMetadata(member)
	ptr.SetValue("annotations", m.AddMetadata(fmt.Sprintf("!{%s}", m.AddMetadata(`!{!"btf_type_tag", !"kptr"}`))))
	member.SetValue("baseType", ptr.Ref())
	comp.SetValue("elements", m.AddMetadata(fmt.Sprintf("!{%s}", member.Ref())))
	return ptr.Ref(), nil
}
