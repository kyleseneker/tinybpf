package transform

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// extractDBG pulls a !dbg !N reference from trailing GEP text.
func extractDBG(s string) string {
	idx := strings.Index(s, "!dbg ")
	if idx < 0 {
		return ""
	}
	end := idx + 5
	for end < len(s) && (s[end] == '!' || (s[end] >= '0' && s[end] <= '9')) {
		end++
	}
	return s[idx:end]
}

// coreAccessContext holds what is needed to recognize bpfCore field accesses in a module.
type coreAccessContext struct {
	coreTypes map[string]bool          // IR struct types named bpfCore*
	layout    irLayout                 // lays out IR types, named ones included
	typeMeta  map[string]int           // bpfCore type name -> struct DI node ID
	byID      map[int]*ir.MetadataNode // metadata nodes by ID
}

// reDbgValuePtr matches a debug record describing a pointer SSA value: #dbg_value(ptr %x, !N, ...).
var reDbgValuePtr = regexp.MustCompile(`^#dbg_value\(ptr (%[^,\s]+), !(\d+),`)

// rewriteCoreAccessModule converts GEPs that access a field of a bpfCore struct, or of a struct nested in one, to
// llvm.preserve.struct.access.index calls, which llc chains into one CO-RE relocation per access.
func rewriteCoreAccessModule(m *ir.Module) error {
	ctx := &coreAccessContext{
		coreTypes: make(map[string]bool),
		layout:    newIRLayout(m),
		typeMeta:  findCoreTypeMetaFromAST(m),
		byID:      metadataByID(m),
	}
	for _, td := range m.TypeDefs {
		if strings.Contains(td.Name, "bpfCore") && len(td.Fields) > 0 {
			ctx.coreTypes[td.Name] = true
		}
	}
	if len(ctx.coreTypes) == 0 && len(ctx.typeMeta) == 0 {
		return nil
	}

	var errs []error
	modified := false
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		bases, pointee := coreBaseTypes(fn, ctx)
		accesses, accessErrs := coreAccesses(fn, bases, pointee, ctx)
		errs = append(errs, accessErrs...)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				ok, err := rewriteCoreGEPInst(inst, fn, accesses)
				if err != nil {
					errs = append(errs, err)
				}
				if ok {
					modified = true
				}
			}
		}
	}

	if err := diag.WrapErrors(diag.StageTransform, "core-access", errs,
		"read a kernel struct's fields one at a time through a typed pointer to its bpfCore struct, as in task.Tgid"); err != nil {
		return err
	}

	if !modified {
		return nil
	}

	addIntrinsicDeclToModule(m, "llvm.preserve.struct.access.index", coreIntrinsicDecl)
	return nil
}

// reLoadPtr matches a load of a pointer: %x = load ptr, ptr %p.
var reLoadPtr = regexp.MustCompile(`^(%[^\s]+) = load ptr, ptr (%[^,\s]+)`)

// coreBaseTypes maps SSA values that point to bpfCore structs to that bpfCore type name, and returns the debug type
// each SSA pointer it can type points to. A pointer's type comes from the debug record of the variable holding it,
// from the debug type of the field a GEP addresses, or, for a pointer loaded from a struct field such as args.Name,
// from the debug type of that field.
func coreBaseTypes(fn *ir.Function, ctx *coreAccessContext) (map[string]string, map[string]*ir.MetadataNode) {
	pointee := debugPointees(fn, ctx.byID)
	fields := make(map[string]*ir.MetadataNode)
	for grew := true; grew; {
		grew = false
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Kind == ir.InstGEP && fields[inst.SSAName] == nil {
					if f := gepFieldType(inst.GEP, pointee, ctx); f != nil {
						fields[inst.SSAName] = f
						if pointee[inst.SSAName] == nil {
							pointee[inst.SSAName] = f
						}
						grew = true
					}
					continue
				}
				mat := reLoadPtr.FindStringSubmatch(strings.TrimSpace(inst.Raw))
				if mat == nil || pointee[mat[1]] != nil {
					continue
				}
				if ptr := resolveTypedefs(fields[mat[2]], ctx.byID); ptr != nil && ptr.Fields["tag"] == "DW_TAG_pointer_type" {
					if t := ctx.byID[parseMetaID(ptr.Fields["baseType"])]; t != nil {
						pointee[mat[1]] = t
						grew = true
					}
				}
			}
		}
	}

	bases := make(map[string]string)
	for v, t := range pointee {
		if strings.Contains(t.Fields["name"], "bpfCore") {
			bases[v] = "%" + t.Fields["name"]
		}
	}
	return bases, pointee
}

// coreAccesses returns the debug struct type each of fn's CO-RE field accesses must be relocated against, by the
// GEP's SSA name: a bpfCore struct's, or, for a field of a struct nested in a relocated access, such as an anonymous
// struct field, the nested struct's. llc chains the accesses into one relocation from the outermost bpfCore struct.
// A field access through a relocated access that has no matching debug type is an error: left alone, it would read
// the Go struct's offset rather than the kernel's.
func coreAccesses(fn *ir.Function, bases map[string]string, pointee map[string]*ir.MetadataNode,
	ctx *coreAccessContext) (map[string]int, []error) {
	accesses := make(map[string]int)
	var errs []error
	for grew := true; grew; {
		grew = false
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Kind != ir.InstGEP || inst.GEP == nil || inst.SSAName == "" {
					continue
				}
				if _, done := accesses[inst.SSAName]; done {
					continue
				}
				id, ok, err := coreAccessMeta(inst, accesses, bases, pointee, ctx)
				if !ok {
					continue
				}
				accesses[inst.SSAName] = id
				grew = true
				if err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	return accesses, errs
}

// coreAccessMeta returns the debug struct type a GEP must be relocated against and whether it is a CO-RE access at
// all, or -1 and an error if it must be relocated but cannot be.
func coreAccessMeta(inst *ir.Instruction, accesses map[string]int, bases map[string]string,
	pointee map[string]*ir.MetadataNode, ctx *coreAccessContext) (int, bool, error) {
	gep := inst.GEP
	raw := strings.TrimSpace(inst.Raw)
	if typeName := coreAccessType(inst, bases, ctx); typeName != "" {
		if !isFieldGEP(gep) {
			return -1, true, fmt.Errorf("getelementptr on bpfCore type is not a single field access: %s", raw)
		}
		id, ok := ctx.typeMeta[typeName]
		if !ok {
			name := strings.TrimPrefix(typeName, "%main.")
			return -1, true, fmt.Errorf("access to %s has no debug type information; read kernel structs through a "+
				"typed pointer variable, e.g. t := (*%s)(ptr); bpfProbeReadKernel(unsafe.Pointer(&dst), size, "+
				"unsafe.Pointer(&t.Field)): %s", name, name, raw)
		}
		return id, true, nil
	}
	if base, ok := accesses[gep.Base]; !ok || base < 0 || !isFieldGEP(gep) {
		return 0, false, nil
	}
	fields, isStruct := ctx.layout.structFields(gep.BaseType)
	if !isStruct {
		return 0, false, nil
	}
	comp := resolveTypedefs(pointee[gep.Base], ctx.byID)
	if comp == nil || comp.Kind != "DICompositeType" || !sameCoreLayout(ctx.layout, fields, comp.ID, ctx.byID) {
		return -1, true, fmt.Errorf("access to a field of a struct nested in a kernel struct has no debug type of "+
			"the same layout, so it cannot be relocated: %s", raw)
	}
	return comp.ID, true, nil
}

// isFieldGEP reports whether gep addresses one field of the struct its base points to.
func isFieldGEP(gep *ir.GEPInst) bool {
	return len(gep.Indices) == 2 && gep.Indices[0] == "i32 0" && strings.HasPrefix(gep.Indices[1], "i32 ")
}

// debugPointees maps SSA pointers that debug records describe to the debug type they point to.
func debugPointees(fn *ir.Function, byID map[int]*ir.MetadataNode) map[string]*ir.MetadataNode {
	pointee := make(map[string]*ir.MetadataNode)
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			mat := reDbgValuePtr.FindStringSubmatch(strings.TrimSpace(inst.Raw))
			if mat == nil {
				continue
			}
			v := byID[parseMetaID("!"+mat[2])]
			if v == nil || v.Kind != "DILocalVariable" {
				continue
			}
			ptr := byID[parseMetaID(v.Fields["type"])]
			if ptr == nil || ptr.Fields["tag"] != "DW_TAG_pointer_type" {
				continue
			}
			if t := byID[parseMetaID(ptr.Fields["baseType"])]; t != nil {
				pointee[mat[1]] = t
			}
		}
	}
	return pointee
}

// gepFieldType returns the debug type of the struct field a GEP addresses, when the debug type its base points to
// is known and has the GEP's IR layout.
func gepFieldType(gep *ir.GEPInst, pointee map[string]*ir.MetadataNode, ctx *coreAccessContext) *ir.MetadataNode {
	if !isFieldGEP(gep) {
		return nil
	}
	fields, _ := ctx.layout.structFields(gep.BaseType)
	comp := resolveTypedefs(pointee[gep.Base], ctx.byID)
	if comp == nil || comp.Kind != "DICompositeType" || !sameCoreLayout(ctx.layout, fields, comp.ID, ctx.byID) {
		return nil
	}
	idx, err := strconv.Atoi(strings.TrimPrefix(gep.Indices[1], "i32 "))
	members := resolveMetaRefsFromAST(comp.Fields["elements"], ctx.byID)
	if err != nil || idx < 0 || idx >= len(members) || ctx.byID[members[idx]] == nil {
		return nil
	}
	return ctx.byID[parseMetaID(ctx.byID[members[idx]].Fields["baseType"])]
}

// resolveTypedefs follows typedefs from n to the type they name.
func resolveTypedefs(n *ir.MetadataNode, byID map[int]*ir.MetadataNode) *ir.MetadataNode {
	for n != nil && n.Kind == "DIDerivedType" && n.Fields["tag"] == "DW_TAG_typedef" {
		n = byID[parseMetaID(n.Fields["baseType"])]
	}
	return n
}

// sameCoreLayout reports whether an IR struct's field sizes match the members of a struct's DI node.
func sameCoreLayout(layout irLayout, fields []string, compID int, byID map[int]*ir.MetadataNode) bool {
	comp := byID[compID]
	if comp == nil {
		return false
	}
	members := resolveMetaRefsFromAST(comp.Fields["elements"], byID)
	if len(members) == 0 || len(members) != len(fields) {
		return false
	}
	for i, id := range members {
		size, err := layout.size(fields[i])
		if err != nil || byID[id] == nil || byID[id].Fields["size"] != strconv.Itoa(size*8) {
			return false
		}
	}
	return true
}

// coreAccessType returns the bpfCore type a GEP accesses: by its IR type name, or, when TinyGo merged the
// type with another of the same layout, by the debug type of its base pointer.
func coreAccessType(inst *ir.Instruction, bases map[string]string, ctx *coreAccessContext) string {
	gep := inst.GEP
	if ctx.coreTypes[gep.BaseType] {
		return gep.BaseType
	}
	typeName, ok := bases[gep.Base]
	if !ok || !isFieldGEP(gep) {
		return ""
	}
	fields, _ := ctx.layout.structFields(gep.BaseType)
	if metaID, ok := ctx.typeMeta[typeName]; ok && sameCoreLayout(ctx.layout, fields, metaID, ctx.byID) {
		return typeName
	}
	return ""
}

// rewriteCoreGEPInst rewrites a GEP that coreAccesses found to be a CO-RE field access to a
// preserve_struct_access_index call against the struct's debug type.
func rewriteCoreGEPInst(inst *ir.Instruction, fn *ir.Function, accesses map[string]int) (bool, error) {
	if inst.Kind != ir.InstGEP || inst.GEP == nil {
		if inst.Kind == ir.InstOther &&
			strings.Contains(inst.Raw, "getelementptr") &&
			strings.Contains(inst.Raw, "bpfCore") {
			return false, fmt.Errorf("getelementptr on bpfCore type does not match expected GEP pattern: %s",
				strings.TrimSpace(inst.Raw))
		}
		return false, nil
	}
	metaID, ok := accesses[inst.SSAName]
	if !ok || metaID < 0 {
		return false, nil
	}
	idxParts := strings.Fields(inst.GEP.Indices[1])
	gepIndex := idxParts[len(idxParts)-1]
	elementType, base := inst.GEP.BaseType, inst.GEP.Base

	inst.Kind = ir.InstCall
	inst.Call = &ir.CallInst{
		RetType: "ptr",
		Callee:  coreIntrinsicName,
		Args:    formatPreserveAccessIndexArgs(elementType, base, gepIndex, gepIndex),
	}
	inst.GEP = nil
	inst.Metadata = append(inst.Metadata, ir.MetaAttach{
		Key: "llvm.preserve.access.index", Value: fmt.Sprintf("!%d", metaID),
	})
	inst.Modified = true
	fn.Modified = true
	return true, nil
}
