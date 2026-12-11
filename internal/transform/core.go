package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

const (
	coreIntrinsicDecl      = "declare ptr @llvm.preserve.struct.access.index.p0.p0(ptr, i32 immarg, i32 immarg)"
	coreIntrinsicName      = "@llvm.preserve.struct.access.index.p0.p0"
	fieldInfoIntrinsicDecl = "declare i32 @llvm.bpf.preserve.field.info.p0(ptr, i64 immarg)"
	typeInfoIntrinsicDecl  = "declare i32 @llvm.bpf.preserve.type.info(i32, i64 immarg)"
	bpfFieldExists         = 2
)

// formatPreserveAccessIndexArgs formats the Args string for a preserve.struct.access.index call.
func formatPreserveAccessIndexArgs(elementType, base, gepIndex, diIndex string) string {
	return fmt.Sprintf("ptr elementtype(%s) %s, i32 %s, i32 %s", elementType, base, gepIndex, diIndex)
}

// findCoreTypeMetaFromAST maps bpfCore type names ("%main.bpfCoreX") to their struct DI nodes, naming anonymous
// structs from their typedef.
func findCoreTypeMetaFromAST(m *ir.Module) map[string]int {
	byID := metadataByID(m)
	meta := make(map[string]int)
	for _, mn := range m.MetadataNodes {
		name := mn.Fields["name"]
		if !strings.Contains(name, "bpfCore") {
			continue
		}
		switch {
		case mn.Kind == "DICompositeType" && mn.Fields["tag"] == "DW_TAG_structure_type":
			meta["%"+name] = mn.ID
		case mn.Kind == "DIDerivedType" && mn.Fields["tag"] == "DW_TAG_typedef":
			comp := typedefStruct(mn, byID)
			if comp == nil {
				continue
			}
			if _, ok := meta["%"+name]; !ok {
				meta["%"+name] = comp.ID
			}
		}
	}
	return meta
}

// typedefStruct returns the struct or union that typedef, a DIDerivedType typedef, names, or nil if it names none.
// TinyGo describes a named Go struct as a typedef of an unnamed struct, so it gives an unnamed struct typedef's name,
// by which CO-RE and struct_ops find the kernel's struct.
func typedefStruct(typedef *ir.MetadataNode, byID map[int]*ir.MetadataNode) *ir.MetadataNode {
	comp := byID[parseMetaID(typedef.Fields["baseType"])]
	if comp == nil || comp.Kind != "DICompositeType" {
		return nil
	}
	if comp.Fields["name"] == "" {
		comp.SetString("name", typedef.Fields["name"])
	}
	return comp
}

// addIntrinsicDeclToModule adds a declare for an LLVM intrinsic if one does not already exist.
func addIntrinsicDeclToModule(m *ir.Module, name, decl string) {
	for _, e := range m.Entries {
		if !e.Removed && strings.Contains(e.Raw, name) {
			return
		}
	}

	newDecl := &ir.Declare{Name: name, Raw: decl}

	insertIdx := findFirstFuncEntry(m)
	entry := ir.TopLevelEntry{Kind: ir.TopDeclare, Raw: decl, Declare: newDecl}
	if insertIdx >= 0 {
		m.Entries = append(m.Entries[:insertIdx+1], m.Entries[insertIdx:]...)
		m.Entries[insertIdx] = entry
	} else {
		m.Entries = append(m.Entries, entry)
	}
}
