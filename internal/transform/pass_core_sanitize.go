package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// camelToSnake converts a Go name to kernel snake_case, such as "TaskStruct" to "task_struct", treating a run of
// capitals as one word, so "RealParentPID" becomes "real_parent_pid".
func camelToSnake(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := range len(s) {
		c := s[i]
		if c < 'A' || c > 'Z' {
			b.WriteByte(c)
			continue
		}
		if i > 0 && s[i-1] != '_' {
			prevUpper := s[i-1] >= 'A' && s[i-1] <= 'Z'
			nextLower := i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z'
			if !prevUpper || nextLower {
				b.WriteByte('_')
			}
		}
		b.WriteByte(c + 'a' - 'A')
	}
	return b.String()
}

// kernelTypeName returns the kernel's name for the CO-RE struct whose Go type's name is name: task_struct for
// main.bpfCoreTaskStruct.
func kernelTypeName(name string) string {
	return camelToSnake(strings.TrimPrefix(goName(name), "bpfCore"))
}

// kernelStructName returns the kernel's name for the struct that the Go type named name, as debug info names it, is: a
// CO-RE struct, or one of the bpf package's. It returns "" for any other type.
func kernelStructName(name string) string {
	if isCoreTypeName(name) {
		return kernelTypeName(name)
	}
	return bpfKernelStructs[bpfIdent(name)]
}

// sanitizeCoreFieldNamesModule renames bpfCore struct types and their members to kernel-style snake_case, and the
// members of the structs nested in them by value, such as an anonymous struct field, which CO-RE relocations reach
// through the same accesses. It gives the members of a bpfCore integer type the kernel's enum, as enumMembers does.
func sanitizeCoreFieldNamesModule(m *ir.Module) {
	visited := make(map[*ir.MetadataNode]bool)
	for _, mn := range m.MetadataNodes {
		name := mn.Fields["name"]
		if mn.Kind != "DICompositeType" || mn.Fields["tag"] != "DW_TAG_structure_type" ||
			!isCoreTypeName(name) || kernelTypeName(name) == "" {
			continue
		}
		mn.SetString("name", kernelTypeName(name))
		sanitizeMemberNames(m, mn, visited)
	}
}

// sanitizeMemberNames renames comp's members to snake_case, and gives them their enums, then does so for each struct or
// union a member holds by value, directly or as an array's elements. A nested bpfCore struct is renamed when the loop
// reaches it.
func sanitizeMemberNames(m *ir.Module, comp *ir.MetadataNode, visited map[*ir.MetadataNode]bool) {
	if visited[comp] {
		return
	}
	visited[comp] = true
	enumMembers(m, comp)
	for _, member := range elements(m, comp) {
		if member.Fields["tag"] != "DW_TAG_member" {
			continue
		}
		member.SetString("name", camelToSnake(member.Fields["name"]))
		t := resolveTypedefs(m, m.Meta(member.Fields["baseType"]))
		for t != nil && t.Kind == "DICompositeType" && t.Fields["tag"] == "DW_TAG_array_type" {
			t = resolveTypedefs(m, m.Meta(t.Fields["baseType"]))
		}
		if t == nil || t.Kind != "DICompositeType" || isCoreTypeName(t.Fields["name"]) {
			continue
		}
		if tag := t.Fields["tag"]; tag == "DW_TAG_structure_type" || tag == "DW_TAG_union_type" {
			sanitizeMemberNames(m, t, visited)
		}
	}
}

// enumMembers gives each member of comp, a kernel struct of m, that has a bpfCore integer type the kernel enum the type
// is named for, since a loader takes no field of an integer type for one of an enum. TinyGo describes the integer. The
// member and the list of members become copies, since LLVM makes one node of those that structs have in common, and a
// struct of the program's holds the integer.
func enumMembers(m *ir.Module, comp *ir.MetadataNode) {
	members := elements(m, comp)
	refs := make([]string, len(members))
	found := false
	for i, member := range members {
		if enum := kernelEnum(m, member.Fields["baseType"]); enum != "" {
			member = m.CopyMetadata(member)
			member.SetValue("baseType", enum)
			found = true
		}
		refs[i] = member.Ref()
	}
	if found {
		comp.SetValue("elements", m.AddMetadata("!{"+strings.Join(refs, ", ")+"}"))
	}
}

// kernelEnum returns a reference to the kernel enum that the type of m that ref refers to is named for, if it is a
// bpfCore integer type, or to an array of them, if it is an array of one, or "".
func kernelEnum(m *ir.Module, ref string) string {
	typ := m.Meta(ref)
	if typ == nil {
		return ""
	}
	if typ.Fields["tag"] == "DW_TAG_array_type" {
		enum := kernelEnum(m, typ.Fields["baseType"])
		if enum == "" {
			return ""
		}
		array := m.CopyMetadata(typ)
		array.SetValue("baseType", enum)
		return array.Ref()
	}
	base := resolveTypedefs(m, typ)
	if !isCoreTypeName(typ.Fields["name"]) || base == nil || base.Kind != "DIBasicType" ||
		base.Fields["encoding"] != "DW_ATE_signed" && base.Fields["encoding"] != "DW_ATE_unsigned" {
		return ""
	}
	return addKernelEnum(m, typ.Fields["name"], base, nil)
}
