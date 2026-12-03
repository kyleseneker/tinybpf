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

// corePassModule runs all CO-RE transforms: struct access rewriting, exists intrinsics, and field name sanitization.
func corePassModule(m *ir.Module) error {
	if err := rewriteCoreAccessModule(m); err != nil {
		return err
	}
	if err := rewriteCoreExistsModule(m); err != nil {
		return err
	}
	if err := rewriteCoreTypeInfoModule(m); err != nil {
		return err
	}
	sanitizeCoreFieldNamesModule(m)
	return nil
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
			comp := byID[parseMetaID(mn.Fields["baseType"])]
			if comp == nil || comp.Kind != "DICompositeType" {
				continue
			}
			if comp.Fields["name"] == "" {
				comp.SetString("name", name)
			}
			if _, ok := meta["%"+name]; !ok {
				meta["%"+name] = comp.ID
			}
		}
	}
	return meta
}

// addIntrinsicDeclToModule adds a declare for an LLVM intrinsic if one does not already exist.
func addIntrinsicDeclToModule(m *ir.Module, name, decl string) {
	for _, d := range m.Declares {
		if !d.Removed && strings.Contains(d.Name, name) {
			return
		}
	}
	for _, e := range m.Entries {
		if !e.Removed && strings.Contains(e.Raw, name) {
			return
		}
	}

	newDecl := &ir.Declare{Name: name, Raw: decl}
	m.Declares = append(m.Declares, newDecl)

	insertIdx := findFirstFuncEntry(m)
	entry := ir.TopLevelEntry{Kind: ir.TopDeclare, Raw: decl, Declare: newDecl}
	if insertIdx >= 0 {
		m.Entries = append(m.Entries[:insertIdx+1], m.Entries[insertIdx:]...)
		m.Entries[insertIdx] = entry
	} else {
		m.Entries = append(m.Entries, entry)
	}
}
