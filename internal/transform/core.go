package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

const (
	coreIntrinsicDecl      = "declare ptr @llvm.preserve.struct.access.index.p0.p0(ptr, i32 immarg, i32 immarg)"
	coreIntrinsicName      = "llvm.preserve.struct.access.index.p0.p0"
	fieldInfoIntrinsicDecl = "declare i32 @llvm.bpf.preserve.field.info.p0(ptr, i64 immarg)"
	fieldInfoIntrinsic     = "llvm.bpf.preserve.field.info.p0"
	typeInfoIntrinsicDecl  = "declare i32 @llvm.bpf.preserve.type.info(i32, i64 immarg)"
)

// preserveAccessIndexArgs returns the arguments of a preserve.struct.access.index call.
func preserveAccessIndexArgs(elementType, base, gepIndex, diIndex string) []ir.Operand {
	return []ir.Operand{
		{Type: "ptr", Attrs: "elementtype(" + elementType + ")", Value: base},
		{Type: "i32", Value: gepIndex},
		{Type: "i32", Value: diIndex},
	}
}

// coreTypeArg returns the type argument that fn, an instance of a generic bpf package function such as
// CoreTypeExists[named:main.bpfCoreTaskStruct], was instantiated with, as TinyGo names it, or "" if fn is no instance,
// and, if it is a bpfCore type, its name, such as main.bpfCoreTaskStruct; ok reports whether it is.
func coreTypeArg(fn string) (typeName, arg string, ok bool) {
	open := strings.Index(fn, "[")
	if open < 0 || !strings.HasSuffix(fn, "]") {
		return "", "", false
	}
	arg = fn[open+1 : len(fn)-1]
	typeName, named := strings.CutPrefix(arg, "named:")
	return typeName, arg, named && isCoreTypeName(typeName)
}

// coreTypeMeta maps bpfCore type names ("%main.bpfCoreX") to their struct DI nodes, which typedefStruct names.
func coreTypeMeta(m *ir.Module) map[string]*ir.MetadataNode {
	meta := make(map[string]*ir.MetadataNode)
	for _, mn := range m.MetadataNodes {
		name := mn.Fields["name"]
		if !isCoreTypeName(name) {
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

// addKernelEnum adds to m the debug type of the kernel enum that the bpfCore type named typeName is named for, whose
// integer type is base and whose enumerators are those enumerators refers to, and returns a reference to it.
func addKernelEnum(m *ir.Module, typeName string, base *ir.MetadataNode, enumerators []string) string {
	return m.AddMetadata(fmt.Sprintf(`!DICompositeType(tag: DW_TAG_enumeration_type, name: "%s", baseType: %s, `+
		`size: %s, elements: %s)`, kernelTypeName(typeName), base.Ref(), base.Fields["size"],
		m.AddMetadata("!{"+strings.Join(enumerators, ", ")+"}")))
}

// typedefStruct returns the struct or union that typedef, a DIDerivedType typedef of m, names, through any typedefs it
// names, or nil if it names none. TinyGo describes a named Go struct as a typedef of an unnamed struct, and LLVM makes
// one node of the unnamed structs with the same fields, so it points typedef at a copy of its own with typedef's name,
// by which CO-RE, struct_ops, and the verifier find the kernel's struct.
func typedefStruct(m *ir.Module, typedef *ir.MetadataNode) *ir.MetadataNode {
	comp := resolveTypedefs(m, m.Meta(typedef.Fields["baseType"]))
	if comp == nil || comp.Kind != "DICompositeType" {
		return nil
	}
	if comp.Fields["name"] == "" {
		comp = m.CopyMetadata(comp)
		comp.SetString("name", typedef.Fields["name"])
		typedef.SetValue("baseType", comp.Ref())
	}
	return comp
}
