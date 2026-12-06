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

// reDbgValuePtr matches a debug record describing a pointer SSA value, with its variable and location:
// #dbg_value(ptr %x, !N, !DIExpression(), !L).
var reDbgValuePtr = regexp.MustCompile(`^#dbg_value\(ptr (%[^,\s]+), !(\d+), .*, !(\d+)\)$`)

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
		accesses, accessErrs := coreAccesses(fn, newCorePointers(fn, ctx), ctx)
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

// selectorUse identifies a field selector on a variable, as in n.Field: the SSA value the variable holds, and the
// line and column of the field name.
type selectorUse struct {
	value        string
	line, column int
}

// corePointers holds the debug type each SSA pointer in a function points to, as the source reads it: through a
// variable, or through a field or array element of a struct whose type is known.
type corePointers struct {
	selected map[selectorUse]*ir.MetadataNode // the pointee of the variable a field selector reads through
	derived  map[string]*ir.MetadataNode      // the pointee of a field or element address, or of a pointer loaded from one
	core     map[string]bool                  // SSA pointers a variable of a bpfCore pointer type holds
}

// newCorePointers types fn's SSA pointers. TinyGo records the variable a field selector reads through just before the
// field's address, at the variable's position, so the record whose variable name ends just before a field name gives
// the type that access reads. A value is not typed by its records alone: several variables of different types can
// hold it, as a task pointer read through both task_struct___new and task_struct___old is.
func newCorePointers(fn *ir.Function, ctx *coreAccessContext) *corePointers {
	p := &corePointers{
		selected: make(map[selectorUse]*ir.MetadataNode),
		derived:  make(map[string]*ir.MetadataNode),
		core:     make(map[string]bool),
	}
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			value, name, t, loc := pointerRecord(inst, ctx.byID)
			if t == nil {
				continue
			}
			if line, col := lineColumn(loc); col > 0 {
				p.selected[selectorUse{value, line, col + len(name) + 1}] = t
			}
			if c := resolveTypedefs(t, ctx.byID); c != nil && strings.Contains(c.Fields["name"], "bpfCore") {
				p.core[value] = true
			}
		}
	}
	for grew := true; grew; {
		grew = false
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if value, t := p.derive(inst, ctx); t != nil {
					p.derived[value] = t
					grew = true
				}
			}
		}
	}
	return p
}

// pointerRecord returns the SSA value a debug record describes, the name of its variable, the debug type the
// variable points to, and the record's location, or a nil type if inst is not a record of a typed pointer variable.
func pointerRecord(inst *ir.Instruction, byID map[int]*ir.MetadataNode) (string, string, *ir.MetadataNode,
	*ir.MetadataNode) {
	mat := reDbgValuePtr.FindStringSubmatch(strings.TrimSpace(inst.Raw))
	if mat == nil {
		return "", "", nil, nil
	}
	v := byID[atoiOrZero(mat[2])]
	if v == nil || v.Kind != "DILocalVariable" {
		return "", "", nil, nil
	}
	return mat[1], v.Fields["name"], pointerBase(byID[parseMetaID(v.Fields["type"])], byID), byID[atoiOrZero(mat[3])]
}

// derive returns the SSA pointer inst defines and the debug type it points to, if inst is the address of a field or
// array element whose struct or array type is known, or a load of a pointer from such an address, and is not yet
// typed.
func (p *corePointers) derive(inst *ir.Instruction, ctx *coreAccessContext) (string, *ir.MetadataNode) {
	if inst.Kind == ir.InstGEP && inst.GEP != nil {
		if inst.SSAName == "" || p.derived[inst.SSAName] != nil {
			return "", nil
		}
		base := p.baseOf(inst, ctx.byID)
		if t := gepElementType(inst.GEP, base, ctx.byID); t != nil {
			return inst.SSAName, t
		}
		return inst.SSAName, gepFieldType(inst.GEP, base, ctx)
	}
	mat := reLoadPtr.FindStringSubmatch(strings.TrimSpace(inst.Raw))
	if mat == nil || p.derived[mat[1]] != nil {
		return "", nil
	}
	return mat[1], pointerBase(p.derived[mat[2]], ctx.byID)
}

// baseOf returns the debug type a GEP's base points to as the source reads it, or nil if the source reads it through
// neither a variable nor a typed field or element.
func (p *corePointers) baseOf(inst *ir.Instruction, byID map[int]*ir.MetadataNode) *ir.MetadataNode {
	if line, col := lineColumn(instLocation(inst, byID)); col > 0 {
		if t, ok := p.selected[selectorUse{inst.GEP.Base, line, col}]; ok {
			return t
		}
	}
	return p.derived[inst.GEP.Base]
}

// gepElementType returns the debug type of the array element a GEP addresses, when base, the debug type the GEP's
// base points to, is an array type.
func gepElementType(gep *ir.GEPInst, base *ir.MetadataNode, byID map[int]*ir.MetadataNode) *ir.MetadataNode {
	if len(gep.Indices) != 2 || !strings.HasPrefix(gep.BaseType, "[") || !strings.HasSuffix(gep.Indices[0], " 0") {
		return nil
	}
	arr := resolveTypedefs(base, byID)
	if arr == nil || arr.Kind != "DICompositeType" || arr.Fields["tag"] != "DW_TAG_array_type" {
		return nil
	}
	return byID[parseMetaID(arr.Fields["baseType"])]
}

// instLocation returns the debug location attached to inst, or nil.
func instLocation(inst *ir.Instruction, byID map[int]*ir.MetadataNode) *ir.MetadataNode {
	for _, ma := range inst.Metadata {
		if ma.Key == "dbg" {
			return byID[parseMetaID(ma.Value)]
		}
	}
	return nil
}

// lineColumn returns a debug location's line and column, or zeros if loc is not a location.
func lineColumn(loc *ir.MetadataNode) (int, int) {
	if loc == nil || loc.Kind != "DILocation" {
		return 0, 0
	}
	return atoiOrZero(loc.Fields["line"]), atoiOrZero(loc.Fields["column"])
}

// pointerBase returns the debug type a pointer type, or a typedef of one, points to.
func pointerBase(n *ir.MetadataNode, byID map[int]*ir.MetadataNode) *ir.MetadataNode {
	ptr := resolveTypedefs(n, byID)
	if ptr == nil || ptr.Fields["tag"] != "DW_TAG_pointer_type" {
		return nil
	}
	return byID[parseMetaID(ptr.Fields["baseType"])]
}

// coreAccesses returns the debug struct type each of fn's CO-RE field accesses must be relocated against, by the
// GEP's SSA name: a bpfCore struct's, or, for a field of a struct nested in a relocated access, such as an anonymous
// struct field, the nested struct's. llc chains the accesses into one relocation from the outermost bpfCore struct.
// A field access through a relocated access that has no matching debug type is an error: left alone, it would read
// the Go struct's offset rather than the kernel's.
func coreAccesses(fn *ir.Function, ptrs *corePointers, ctx *coreAccessContext) (map[string]int, []error) {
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
				id, ok, err := coreAccessMeta(inst, accesses, ptrs, ctx)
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
func coreAccessMeta(inst *ir.Instruction, accesses map[string]int, ptrs *corePointers,
	ctx *coreAccessContext) (int, bool, error) {
	gep := inst.GEP
	raw := strings.TrimSpace(inst.Raw)
	if !isFieldGEP(gep) {
		if ctx.coreTypes[gep.BaseType] {
			return -1, true, fmt.Errorf("getelementptr on bpfCore type is not a single field access: %s", raw)
		}
		return 0, false, nil
	}
	fields, isStruct := ctx.layout.structFields(gep.BaseType)
	if !isStruct {
		return 0, false, nil
	}
	pointee := ptrs.baseOf(inst, ctx.byID)
	if id, ok, err := coreStructAccess(inst, fields, pointee, ptrs, ctx); ok {
		return id, true, err
	}
	if base, ok := accesses[gep.Base]; !ok || base < 0 {
		return 0, false, nil
	}
	comp := resolveTypedefs(pointee, ctx.byID)
	if comp == nil || comp.Kind != "DICompositeType" || !sameCoreLayout(ctx.layout, fields, comp.ID, ctx.byID) {
		return -1, true, fmt.Errorf("access to a field of a struct nested in a kernel struct has no debug type of "+
			"the same layout, so it cannot be relocated: %s", raw)
	}
	return comp.ID, true, nil
}

// coreStructAccess returns the bpfCore struct a field GEP reads and whether it reads one, as the type of the
// variable, field, or element the source reads through gives it. A GEP the source reads through none of these is an
// error if it may read a bpfCore struct: on a bpfCore IR type, or of a bpfCore struct's layout through a pointer a
// variable types as a bpfCore struct's. Its IR type cannot tell, since TinyGo gives structs of one layout one IR type,
// and a struct the program holds in no variable has no debug type to compare against.
func coreStructAccess(inst *ir.Instruction, fields []string, pointee *ir.MetadataNode, ptrs *corePointers,
	ctx *coreAccessContext) (int, bool, error) {
	irType := inst.GEP.BaseType
	comp := resolveTypedefs(pointee, ctx.byID)
	if comp != nil && comp.Kind == "DICompositeType" {
		own, ok := ctx.typeMeta[irType]
		if (ok && ctx.coreTypes[irType] && own == comp.ID) || sameCoreLayout(ctx.layout, fields, comp.ID, ctx.byID) {
			return comp.ID, strings.Contains(comp.Fields["name"], "bpfCore"), nil
		}
	}
	if !ctx.coreTypes[irType] && (!ptrs.core[inst.GEP.Base] || !hasCoreLayout(fields, ctx)) {
		return 0, false, nil
	}
	example := "bpfCoreTaskStruct"
	if ctx.coreTypes[irType] {
		example = goTypeName(irType)
	}
	where := atSource(ctx.byID, inst.Raw)
	err := fmt.Errorf("field access%s reads a kernel struct through neither a variable nor a struct field of its "+
		"type, so its type is unknown; hold the pointer in a typed variable, as in t := (*%s)(ptr) then t.Field",
		where, example)
	if where == "" {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(inst.Raw))
	}
	return -1, true, err
}

// hasCoreLayout reports whether some bpfCore struct's debug type has an IR struct's layout.
func hasCoreLayout(fields []string, ctx *coreAccessContext) bool {
	for _, id := range ctx.typeMeta {
		if sameCoreLayout(ctx.layout, fields, id, ctx.byID) {
			return true
		}
	}
	return false
}

// goTypeName returns an IR type name without its package path, as in bpfCoreTask for %main.bpfCoreTask.
func goTypeName(irType string) string {
	return irType[strings.LastIndex(irType, ".")+1:]
}

// isFieldGEP reports whether gep addresses one field of the struct its base points to.
func isFieldGEP(gep *ir.GEPInst) bool {
	return len(gep.Indices) == 2 && gep.Indices[0] == "i32 0" && strings.HasPrefix(gep.Indices[1], "i32 ")
}

// gepFieldType returns the debug type of the struct field a GEP addresses, when base, the debug type the GEP's base
// points to, is known and has the GEP's IR layout.
func gepFieldType(gep *ir.GEPInst, base *ir.MetadataNode, ctx *coreAccessContext) *ir.MetadataNode {
	if !isFieldGEP(gep) {
		return nil
	}
	fields, _ := ctx.layout.structFields(gep.BaseType)
	comp := resolveTypedefs(base, ctx.byID)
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
