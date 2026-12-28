package transform

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// coreAccessContext holds what is needed to recognize bpfCore field accesses in a module.
type coreAccessContext struct {
	m           *ir.Module
	coreTypes   map[string]bool             // IR struct types named bpfCore*
	layout      irLayout                    // lays out IR types, named ones included
	typeMeta    map[string]*ir.MetadataNode // bpfCore type name -> struct DI node
	accessTypes map[string]bool             // the IR types accessType has added
	strided     int                         // the elements rewriteStrided has found the address of
}

// rewriteCoreAccessModule converts GEPs that access a field of a bpfCore struct, or of a struct nested in one, or an
// element of an array of structs there, to llvm.preserve.struct.access.index and llvm.preserve.array.access.index
// calls, which llc chains into one CO-RE relocation per access.
func rewriteCoreAccessModule(m *ir.Module) error {
	ctx := &coreAccessContext{
		m:           m,
		coreTypes:   make(map[string]bool),
		layout:      newIRLayout(m),
		typeMeta:    coreTypeMeta(m),
		accessTypes: make(map[string]bool),
	}
	for _, td := range m.TypeDefs {
		if isCoreTypeName(ir.LocalName(td.Name)) && td.Type != nil && len(td.Type.Fields) > 0 {
			ctx.coreTypes[td.Name] = true
		}
	}
	if len(ctx.coreTypes) == 0 && len(ctx.typeMeta) == 0 {
		return nil
	}

	var errs []error
	for _, fn := range m.Functions {
		ptrs := newCorePointers(fn, ctx)
		accesses, accessErrs := coreAccesses(fn, ptrs, ctx)
		errs = append(errs, accessErrs...)
		for _, block := range fn.Blocks {
			insts := make([]*ir.Instruction, 0, len(block.Instructions))
			for _, inst := range block.Instructions {
				if err := checkCoreRead(inst, ctx); err != nil {
					errs = append(errs, err)
				}
				if comp := accesses[inst.SSAName]; comp != nil {
					insts = append(insts, ctx.rewriteAccess(inst, comp, ptrs.strided[inst.SSAName])...)
				}
				insts = append(insts, inst)
			}
			block.Instructions = insts
		}
	}

	if err := fail.WrapErrors(diag.StageTransform, errs,
		"read a kernel struct's fields one at a time through a typed pointer to its bpfCore struct, as in task.Tgid"); err != nil {
		return err
	}

	if len(ctx.accessTypes) > 0 {
		m.AddDeclaration(coreIntrinsicDecl)
	}
	return nil
}

// checkCoreRead returns an error if inst calls bpf.CoreRead for a whole kernel struct, a bpfCore one or an anonymous
// one that a bpfCore struct embeds, or for an array of them: the copy would have the Go struct's layout, not the
// kernel's. TinyGo spells the type it reads in the name of the instance it calls.
func checkCoreRead(inst *ir.Instruction, ctx *coreAccessContext) error {
	arg, ok := strings.CutPrefix(inst.CalleeName(), bpfPackage+".CoreRead[")
	if !ok {
		return nil
	}
	if t, err := ir.ParseType(inst.Call.RetType); err == nil && !ctx.layout.holdsStruct(t) {
		return nil // such as a kernel enum
	}
	for {
		array, isArray := strings.CutPrefix(arg, "array:")
		if !isArray {
			break
		}
		_, arg, _ = strings.Cut(array, ":")
	}
	what := "an anonymous struct"
	if !strings.HasPrefix(arg, "struct:") {
		typeName, named := strings.CutPrefix(strings.TrimSuffix(arg, "]"), "named:")
		if !named || !isCoreTypeName(typeName) {
			return nil
		}
		what = "a " + goName(typeName)
	}
	return fmt.Errorf("bpf.CoreRead reads the whole of %s, whose layout is Go's, not the kernel's%s", what,
		goLine(sourceLoc(ctx.m, inst)))
}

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
	held     map[string]bool                  // SSA pointers to memory of Go's layout: allocations, and what holds reports
	strided  map[string]bool                  // SSA pointers to kernel array elements that no relocation finds
}

// newCorePointers types fn's SSA pointers. TinyGo records the variable a field selector reads through just before the
// field's address, at the variable's position, so the record whose variable name ends just before a field name gives
// the type that access reads. Describe records what every other access reads through, as a variable with no name at the
// field's. A value is not typed by its records alone: several variables of different types can hold it, as a task
// pointer read through both task_struct___new and task_struct___old is.
func newCorePointers(fn *ir.Function, ctx *coreAccessContext) *corePointers {
	p := &corePointers{
		selected: make(map[selectorUse]*ir.MetadataNode),
		derived:  make(map[string]*ir.MetadataNode),
		core:     make(map[string]bool),
		held:     make(map[string]bool),
		strided:  make(map[string]bool),
	}
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if isAllocation(inst) {
				p.held[inst.SSAName] = true
			}
			p.addRecord(ctx.m, inst)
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
				if !p.held[inst.SSAName] && p.holds(fn, inst, ctx.layout) {
					p.held[inst.SSAName] = true
					grew = true
				}
			}
		}
	}
	return p
}

// addRecord adds the type that inst, if it is a debug record in m of a pointer variable, gives the pointer.
func (p *corePointers) addRecord(m *ir.Module, inst *ir.Instruction) {
	value, name, t, loc := pointerRecord(m, inst)
	if t == nil {
		return
	}
	line, col := lineColumn(loc)
	if name == "" {
		p.selected[selectorUse{value, line, col}] = t
		return
	}
	if col > 0 {
		p.selected[selectorUse{value, line, col + len(name) + 1}] = t
	}
	if c := resolveTypedefs(m, t); c != nil && isCoreTypeName(c.Fields["name"]) {
		p.core[value] = true
	}
}

// pointerRecord returns the SSA value that inst, a debug record in m, describes, the name of its variable, the debug
// type the variable points to, and the record's location, or a nil type if inst is not a record of a typed pointer
// variable.
func pointerRecord(m *ir.Module, inst *ir.Instruction) (string, string, *ir.MetadataNode, *ir.MetadataNode) {
	if inst.Op != "#dbg_value" || len(inst.Operands) != 4 {
		return "", "", nil, nil
	}
	ptr, v := inst.Operands[0], m.Meta(inst.Operands[1].Value)
	if ptr.Type != "ptr" || !ir.IsLocal(ptr.Value) || v == nil || v.Kind != "DILocalVariable" {
		return "", "", nil, nil
	}
	return ptr.Value, v.Fields["name"], pointerBase(m, m.Meta(v.Fields["type"])), m.Meta(inst.Operands[3].Value)
}

// derive returns the SSA pointer inst defines and the debug type it points to, if inst is the address of a field or
// array element whose struct or array type is known, or a load of a pointer from such an address, and is not yet
// typed.
func (p *corePointers) derive(inst *ir.Instruction, ctx *coreAccessContext) (string, *ir.MetadataNode) {
	if inst.Op == "getelementptr" {
		if inst.SSAName == "" || p.derived[inst.SSAName] != nil {
			return "", nil
		}
		base := p.baseOf(ctx.m, inst)
		if t := gepElementType(ctx.m, inst, base); t != nil {
			return inst.SSAName, t
		}
		return inst.SSAName, gepFieldType(inst, base, ctx)
	}
	if inst.Op != "load" || inst.SSAName == "" || p.derived[inst.SSAName] != nil {
		return "", nil
	}
	if ptr := inst.Operands[0]; inst.Type == "ptr" && ir.IsLocal(ptr.Value) {
		return inst.SSAName, pointerBase(ctx.m, p.derived[ptr.Value])
	}
	return "", nil
}

// holds reports whether inst, an instruction of fn, is the address of a struct, or an array of them, that Go lays out:
// one in memory p holds, or an element of a slice, or of an array in no struct's field, whose elements are the Go
// struct's size apart. A buffer in memory p holds, such as an array of bytes, can hold a copy of a kernel struct.
func (p *corePointers) holds(fn *ir.Function, inst *ir.Instruction, layout irLayout) bool {
	if inst.Op != "getelementptr" {
		return false
	}
	base := inst.Operands[0].Value
	if isFieldGEP(inst) {
		fields, _ := layout.structFields(inst.Type)
		i, err := strconv.Atoi(inst.Operands[2].Value)
		return err == nil && i < len(fields) && p.held[base] && layout.holdsStruct(fields[i])
	}
	t, err := ir.ParseType(inst.Type)
	return err == nil && layout.holdsStruct(t) && (p.held[base] || !inField(fn, base))
}

// inField reports whether value, an SSA pointer of fn, is the address of a struct's field, or of an element of the
// array a field is.
func inField(fn *ir.Function, value string) bool {
	def := findSSADef(fn.Blocks, value)
	for def != nil && def.Op == "getelementptr" && strings.HasPrefix(def.Type, "[") {
		def = findSSADef(fn.Blocks, def.Operands[0].Value)
	}
	return def != nil && isFieldGEP(def)
}

// baseOf returns the debug type in m that the base of inst, a GEP, points to as the source reads it, or nil if the
// source reads it through neither a variable nor a typed field or element.
func (p *corePointers) baseOf(m *ir.Module, inst *ir.Instruction) *ir.MetadataNode {
	if line, col := lineColumn(location(m, inst)); col > 0 {
		if t, ok := p.selected[selectorUse{inst.Operands[0].Value, line, col}]; ok {
			return t
		}
	}
	return p.derived[inst.Operands[0].Value]
}

// gepElementType returns the debug type of the array element a GEP addresses, when base, the debug type in m that the
// GEP's base points to, is an array type.
func gepElementType(m *ir.Module, gep *ir.Instruction, base *ir.MetadataNode) *ir.MetadataNode {
	if len(gep.Operands) != 3 || !strings.HasPrefix(gep.Type, "[") || gep.Operands[1].Value != "0" {
		return nil
	}
	arr := resolveTypedefs(m, base)
	if !isArrayType(arr) {
		return nil
	}
	return m.Meta(arr.Fields["baseType"])
}

// lineColumn returns a debug location's line and column, or zeros if loc is not a location.
func lineColumn(loc *ir.MetadataNode) (int, int) {
	if loc == nil || loc.Kind != "DILocation" {
		return 0, 0
	}
	return atoiOrZero(loc.Fields["line"]), atoiOrZero(loc.Fields["column"])
}

// pointerBase returns the debug type that n, a pointer type of m or a typedef of one, points to.
func pointerBase(m *ir.Module, n *ir.MetadataNode) *ir.MetadataNode {
	ptr := resolveTypedefs(m, n)
	if ptr == nil || ptr.Fields["tag"] != "DW_TAG_pointer_type" {
		return nil
	}
	return m.Meta(ptr.Fields["baseType"])
}

// coreAccesses returns the debug type each of fn's CO-RE accesses must be relocated against, by the GEP's SSA name: a
// bpfCore struct's, or, for a field of a struct nested in a relocated access, such as an anonymous struct field, the
// nested struct's, or, for an element of an array of structs there, the array's. llc chains the accesses into one
// relocation from the outermost bpfCore struct. A field access through a relocated access that has no matching debug
// type is an error: left alone, it would read the Go struct's offset rather than the kernel's.
func coreAccesses(fn *ir.Function, ptrs *corePointers, ctx *coreAccessContext) (map[string]*ir.MetadataNode, []error) {
	accesses := make(map[string]*ir.MetadataNode)
	var errs []error
	for grew := true; grew; {
		grew = false
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Op != "getelementptr" || inst.SSAName == "" {
					continue
				}
				if _, done := accesses[inst.SSAName]; done {
					continue
				}
				comp, ok, err := coreAccessMeta(inst, accesses, ptrs, ctx)
				if !ok {
					continue
				}
				accesses[inst.SSAName] = comp
				grew = true
				if err != nil {
					errs = append(errs, err)
				}
			}
		}
	}
	return accesses, errs
}

// coreAccessMeta returns the debug type a GEP must be relocated against and whether it is a CO-RE access at all, or nil
// and an error if it must be relocated but cannot be.
func coreAccessMeta(inst *ir.Instruction, accesses map[string]*ir.MetadataNode, ptrs *corePointers,
	ctx *coreAccessContext) (*ir.MetadataNode, bool, error) {
	if !isFieldGEP(inst) {
		if ctx.coreTypes[inst.Type] {
			return nil, true, fmt.Errorf("an access to a bpfCore struct is not to one field%s",
				goLine(sourceLoc(ctx.m, inst)))
		}
		return coreElementAccess(inst, accesses, ptrs, ctx)
	}
	fields, isStruct := ctx.layout.structFields(inst.Type)
	if !isStruct {
		return nil, false, nil
	}
	pointee := ptrs.baseOf(ctx.m, inst)
	if comp, ok, err := coreStructAccess(inst, fields, pointee, ptrs, ctx); ok {
		return comp, true, err
	}
	if base := accesses[inst.Operands[0].Value]; base == nil {
		return nil, false, nil
	}
	comp := resolveTypedefs(ctx.m, pointee)
	if comp == nil || comp.Kind != "DICompositeType" || !sameCoreLayout(ctx.m, ctx.layout, fields, comp) {
		return nil, true, fmt.Errorf("an access to a field of a struct nested in a kernel struct has no debug type of "+
			"the same layout, so it cannot be relocated%s", goLine(sourceLoc(ctx.m, inst)))
	}
	return comp, true, nil
}

// coreElementAccess returns the array of structs that inst, a GEP, addresses an element of and whether it is in a
// kernel struct, whose elements are the kernel's size of the struct apart, not Go's. llc relocates an element at a
// constant index as it does a field. One at another index, or in an array of arrays, is strided: the program multiplies
// the index by the size, which it can ask only of a struct that the kernel has by name. No relocation finds an element
// of an array of arrays on every kernel, as the BTF of many, made by pahole, has one array of all their elements.
func coreElementAccess(inst *ir.Instruction, accesses map[string]*ir.MetadataNode, ptrs *corePointers,
	ctx *coreAccessContext) (*ir.MetadataNode, bool, error) {
	base := inst.Operands[0].Value
	t, err := ir.ParseType(inst.Type)
	if accesses[base] == nil || err != nil || t.Kind != ir.ArrayType || !ctx.layout.holdsStruct(t) {
		return nil, false, nil
	}
	array := resolveTypedefs(ctx.m, ptrs.baseOf(ctx.m, inst))
	if !isArrayType(array) {
		return nil, true, fmt.Errorf("an access to an element of an array in a kernel struct has no debug type, so it "+
			"cannot be relocated%s", goLine(sourceLoc(ctx.m, inst)))
	}
	if ptrs.strided[base] || t.Elem.Kind == ir.ArrayType || !isInteger(inst.Operands[2]) {
		if elem := arrayStruct(ctx.m, array); elem == nil || !isCoreTypeName(elem.Fields["name"]) {
			return nil, true, fmt.Errorf("an index that is not a constant, or is one of an array of arrays, needs "+
				"the kernel's size of the struct that an array in a kernel struct holds%s; declare that struct as a type of "+
				"its own, with the prefix bpfCore and the kernel's name", goLine(sourceLoc(ctx.m, inst)))
		}
		ptrs.strided[inst.SSAName] = true
	}
	return array, true, nil
}

// coreStructAccess returns the bpfCore struct a field GEP reads and whether it reads one, as the type of the
// variable, field, or element the source reads through gives it. A GEP the source reads through none of these is an
// error if it may read a bpfCore struct: on a bpfCore IR type, or of a bpfCore struct's layout through a pointer a
// variable types as a bpfCore struct's. Its IR type cannot tell, since TinyGo gives structs of one layout one IR type,
// and a struct the program holds in no variable has no debug type to compare against. A bpfCore struct the program
// holds, a variable or a composite literal, is an error too: it has the Go struct's layout, which a relocation to the
// kernel's offset would read past.
func coreStructAccess(inst *ir.Instruction, fields []*ir.Type, pointee *ir.MetadataNode, ptrs *corePointers,
	ctx *coreAccessContext) (*ir.MetadataNode, bool, error) {
	irType, base := inst.Type, inst.Operands[0].Value
	comp := resolveTypedefs(ctx.m, pointee)
	isCore := comp != nil && isCoreTypeName(comp.Fields["name"])
	example := "bpfCoreTaskStruct"
	switch {
	case isCore:
		example = goName(comp.Fields["name"])
	case ctx.coreTypes[irType]:
		example = goName(ir.LocalName(irType))
	}
	heldErr := fmt.Errorf("a field access reads a %s the program holds, whose layout is Go's, not the kernel's, so it "+
		"cannot be relocated%s; a bpfCore struct is kernel memory, read through a pointer to it, not as an element of a "+
		"Go slice or array, and a struct the program lays out itself takes no bpfCore prefix", example,
		goLine(sourceLoc(ctx.m, inst)))
	if comp != nil && comp.Kind == "DICompositeType" {
		if (ctx.coreTypes[irType] && ctx.typeMeta[irType] == comp) || sameCoreLayout(ctx.m, ctx.layout, fields, comp) {
			if isCore && ptrs.held[base] {
				return nil, true, heldErr
			}
			return comp, isCore, nil
		}
	}
	if !ctx.coreTypes[irType] && (!ptrs.core[base] || !hasCoreLayout(fields, ctx)) {
		return nil, false, nil
	}
	if ptrs.held[base] {
		return nil, true, heldErr
	}
	return nil, true, fmt.Errorf("a field access reads a kernel struct through neither a variable nor a struct field "+
		"of its type, so its type is unknown%s; hold the pointer in a typed variable, as in t := (*%s)(ptr) then "+
		"t.Field", goLine(sourceLoc(ctx.m, inst)), example)
}

// hasCoreLayout reports whether some bpfCore struct's debug type has an IR struct's layout.
func hasCoreLayout(fields []*ir.Type, ctx *coreAccessContext) bool {
	for _, comp := range ctx.typeMeta {
		if sameCoreLayout(ctx.m, ctx.layout, fields, comp) {
			return true
		}
	}
	return false
}

// isFieldGEP reports whether gep, a getelementptr, addresses one field of the struct its base points to.
func isFieldGEP(gep *ir.Instruction) bool {
	ops := gep.Operands
	return len(ops) == 3 && ops[1] == ir.Operand{Type: "i32", Value: "0"} && ops[2].Type == "i32"
}

// gepFieldType returns the debug type of the struct field a GEP addresses, when base, the debug type the GEP's base
// points to, is known and has the GEP's IR layout.
func gepFieldType(gep *ir.Instruction, base *ir.MetadataNode, ctx *coreAccessContext) *ir.MetadataNode {
	if !isFieldGEP(gep) {
		return nil
	}
	fields, _ := ctx.layout.structFields(gep.Type)
	comp := resolveTypedefs(ctx.m, base)
	if comp == nil || comp.Kind != "DICompositeType" || !sameCoreLayout(ctx.m, ctx.layout, fields, comp) {
		return nil
	}
	idx, err := strconv.Atoi(gep.Operands[2].Value)
	members := elements(ctx.m, comp)
	if err != nil || idx < 0 || idx >= len(members) {
		return nil
	}
	return ctx.m.Meta(members[idx].Fields["baseType"])
}

// sameCoreLayout reports whether an IR struct's field sizes match the members of comp, a struct type of m.
func sameCoreLayout(m *ir.Module, layout irLayout, fields []*ir.Type, comp *ir.MetadataNode) bool {
	members := elements(m, comp)
	if len(members) == 0 || len(members) != len(fields) {
		return false
	}
	for i, member := range members {
		size, err := layout.size(fields[i])
		if err != nil || atoiOrZero(member.Fields["size"]) != size*8 { // LLVM leaves out a size of 0
			return false
		}
	}
	return true
}

// rewriteAccess makes inst, a GEP that coreAccesses found to be a CO-RE access to a field or an element of comp, a debug
// struct or array type, one that llc relocates against comp, or, if it is strided, one that adds up kernel sizes, and
// returns the instructions to put before it.
func (ctx *coreAccessContext) rewriteAccess(inst *ir.Instruction, comp *ir.MetadataNode, strided bool) []*ir.Instruction {
	if strided {
		return ctx.rewriteStrided(inst, comp)
	}
	base, index := inst.Operands[0].Value, inst.Operands[2].Value
	var access *ir.Instruction
	if isFieldGEP(inst) {
		access = coreAccess(coreIntrinsicName, ctx.accessType(inst.Type, comp), comp, base, index, index)
	} else {
		ctx.m.AddDeclaration(elementIntrinsicDecl)
		access = coreAccess(elementIntrinsicName, inst.Type, comp, base, "1", index)
	}
	access.SSAName, access.Metadata = inst.SSAName, append(inst.Metadata, access.Metadata...)
	*inst = *access
	return nil
}

// elementPrefix starts the name of each value that rewriteStrided computes.
const elementPrefix = "%element."

// rewriteStrided makes inst, a GEP to an element of array, a debug type, add as many of the kernel's sizes of the struct
// that array holds to the array's address as there are structs before the element, and returns the instructions to put
// before it, which compute that.
func (ctx *coreAccessContext) rewriteStrided(inst *ir.Instruction, array *ir.MetadataNode) []*ir.Instruction {
	t, _ := ir.ParseType(inst.Type)
	structs := 1 // in an element
	for t = t.Elem; t.Kind == ir.ArrayType; t = t.Elem {
		structs *= t.Len
	}
	ctx.m.AddDeclaration(typeInfoIntrinsicDecl)
	name := elementPrefix + strconv.Itoa(ctx.strided)
	size := typeInfoCall(ctx.strided, coreTypeSize, arrayStruct(ctx.m, array))
	size.SSAName = name + ".size"
	ctx.strided++
	before := []*ir.Instruction{
		size,
		ir.ParseInstruction(fmt.Sprintf("  %s.wide = zext i32 %s.size to i64", name, name)),
		ir.ParseInstruction(fmt.Sprintf("  %s.stride = mul i64 %s.wide, %d", name, name, structs)),
		// Kernels such as 6.1 know the bounds of a product only if what it multiplies by is the constant.
		ir.ParseInstruction(fmt.Sprintf(`  %s.offset = call i64 asm "$0 *= $2", "=r,0,r"(%s, i64 %s.stride)`, name,
			inst.Operands[2], name)),
	}
	metadata := inst.Metadata
	*inst = *ir.ParseInstruction(fmt.Sprintf("  %s = getelementptr i8, ptr %s, i64 %s.offset", inst.SSAName,
		inst.Operands[0].Value, name))
	inst.Metadata = metadata
	return before
}

// accessType returns the IR type that a CO-RE access to a field of comp, a debug struct type, gives its struct: one of
// comp's own, like irType, which LLVM gives every struct of its layout. opt takes accesses of one pointer that differ
// only in their debug type for one access.
func (ctx *coreAccessContext) accessType(irType string, comp *ir.MetadataNode) string {
	name := "%core." + strconv.Itoa(comp.ID)
	if !ctx.accessTypes[name] {
		ctx.accessTypes[name] = true
		fields, _ := ctx.layout.structFields(irType)
		ctx.m.AddTypeDef(name + " = type " + (&ir.Type{Kind: ir.StructType, Fields: fields}).String())
	}
	return name
}
