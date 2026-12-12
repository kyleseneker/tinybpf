package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

const (
	coreIntrinsicDecl      = "declare ptr @llvm.preserve.struct.access.index.p0.p0(ptr, i32 immarg, i32 immarg)"
	coreIntrinsicName      = "llvm.preserve.struct.access.index.p0.p0"
	fieldInfoIntrinsicDecl = "declare i32 @llvm.bpf.preserve.field.info.p0(ptr, i64 immarg)"
	typeInfoIntrinsicDecl  = "declare i32 @llvm.bpf.preserve.type.info(i32, i64 immarg)"
	bpfFieldExists         = 2
)

// preserveAccessIndexArgs returns the arguments of a preserve.struct.access.index call.
func preserveAccessIndexArgs(elementType, base, gepIndex, diIndex string) []ir.Operand {
	return []ir.Operand{
		{Type: "ptr", Attrs: "elementtype(" + elementType + ")", Value: base},
		{Type: "i32", Value: gepIndex},
		{Type: "i32", Value: diIndex},
	}
}

// coreTypeMeta maps bpfCore type names ("%main.bpfCoreX") to their struct DI nodes, naming anonymous
// structs from their typedef.
func coreTypeMeta(m *ir.Module) map[string]*ir.MetadataNode {
	meta := make(map[string]*ir.MetadataNode)
	for _, mn := range m.MetadataNodes {
		name := mn.Fields["name"]
		if !strings.Contains(name, "bpfCore") {
			continue
		}
		switch {
		case mn.Kind == "DICompositeType" && mn.Fields["tag"] == "DW_TAG_structure_type":
			meta["%"+name] = mn
		case mn.Kind == "DIDerivedType" && mn.Fields["tag"] == "DW_TAG_typedef":
			comp := typedefStruct(m, mn)
			if comp == nil {
				continue
			}
			if _, ok := meta["%"+name]; !ok {
				meta["%"+name] = comp
			}
		}
	}
	return meta
}

// typedefStruct returns the struct or union that typedef, a DIDerivedType typedef of m, names, through any typedefs it
// names, or nil if it names none. TinyGo describes a named Go struct as a typedef of an unnamed struct, so it gives an
// unnamed struct typedef's name, by which CO-RE, struct_ops, and the verifier find the kernel's struct.
func typedefStruct(m *ir.Module, typedef *ir.MetadataNode) *ir.MetadataNode {
	comp := resolveTypedefs(m, m.Meta(typedef.Fields["baseType"]))
	if comp == nil || comp.Kind != "DICompositeType" {
		return nil
	}
	if comp.Fields["name"] == "" {
		comp.SetString("name", typedef.Fields["name"])
	}
	return comp
}
