package transform

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// maxScalars is how many scalars, such as an array's elements, a copy may hold at once: BPF has ten registers, and llc
// spills what they cannot hold to the stack, of 512 bytes, in 8 bytes each.
const maxScalars = 8

// largeResult is the parameter of a function that returns a large value: the address to write it to.
const largeResult = "%large.result"

// boolBytes are the bytes that hold the constants of type i1 in memory.
var boolBytes = map[string]string{"true": "1", "false": "0", "undef": "undef", "poison": "poison"}

// largeValuesModule keeps each value of more than maxScalars scalars, such as the [64]byte that s := *b copies, in
// memory, as clang keeps C's structs. TinyGo makes it one LLVM value, which opt splits into its scalars, all of them
// loaded before the first is stored. The stage makes it the address of a copy instead, which nothing writes again, or
// of the memory it is loaded from, if nothing may write that before the value's last use. opt removes the copies it can,
// and the stage copies expands the others. It also loads and stores each bool as a byte, as clang does, without which
// opt could not hold one of a struct that is copied in a register. It runs before replace-alloc, whose opt passes would
// split the values too.
func largeValuesModule(m *ir.Module) {
	k := &valueKeeper{m: m, layout: newIRLayout(m), writes: newMemoryWrites(m), noInline: noInlineAttrRefs(m),
		sizes: make(map[string]int)}
	for _, fn := range m.Functions {
		k.keep(fn)
	}
	if k.used {
		m.AddDeclaration(memcpyDecl)
		m.AddDeclaration(memmoveDecl)
		m.AddDeclaration(memsetDecl)
	}
}

// valueKeeper keeps the large values of a module's functions in memory.
type valueKeeper struct {
	m        *ir.Module
	layout   irLayout
	writes   *memoryWrites
	noInline map[string]bool // noInlineAttrRefs'
	sizes    map[string]int  // what size returned, by type
	used     bool            // whether it kept a value

	fn      *ir.Function
	slots   []*ir.Instruction // the allocas to add to fn
	parts   int               // the addresses of parts of values that emitted instructions define
	inPlace map[string]bool   // the values of fn that are the address of the memory they were loaded from
	insts   []*ir.Instruction // those of the block being written
	dbg     string            // the debug location of the instruction being replaced, as dbgAttachment returns it
}

// size returns the size in bytes of t, an LLVM type, if its values are large, or else 0.
func (k *valueKeeper) size(t string) int {
	size, ok := k.sizes[t]
	if !ok {
		if typ, err := ir.ParseType(t); err == nil && typ.Aggregate() {
			if n, _ := k.layout.scalars(typ); n > maxScalars {
				size, _ = k.layout.size(typ)
			}
		}
		k.sizes[t] = size
	}
	return size
}

// keep keeps the large values of fn in memory.
func (k *valueKeeper) keep(fn *ir.Function) {
	k.fn, k.slots, k.parts, k.inPlace = fn, nil, 0, make(map[string]bool)
	k.indexInPlace()
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.Op == "load" && k.size(inst.Type) > 0 {
				k.readInPlace(use{block, inst})
			}
		}
	}
	edges := make(map[string][]*ir.Instruction) // what to add to the end of each block, by its reference
	for _, block := range fn.Blocks {
		k.insts = make([]*ir.Instruction, 0, len(block.Instructions))
		phis := block.Instructions[:slices.IndexFunc(block.Instructions, func(i *ir.Instruction) bool { return i.Op != "phi" })]
		k.keepPhis(phis, edges)
		for _, inst := range block.Instructions[len(phis):] {
			k.dbg = dbgAttachment(inst)
			k.lower(inst)
		}
		block.Instructions = k.insts
	}
	for _, block := range fn.Blocks {
		end := len(block.Instructions) - 1
		block.Instructions = slices.Insert(block.Instructions, end, edges[blockRef(block)]...)
	}
	k.keepSignature()
	if len(k.slots) > 0 {
		k.used = true
		fn.Blocks[0].Instructions = append(k.slots, fn.Blocks[0].Instructions...)
	}
}

// indexInPlace makes each access to an element of a large value, which TinyGo stores to a variable of its own to index,
// index the value itself.
func (k *valueKeeper) indexInPlace() {
	defs := ssaDefs(k.fn)
	for _, block := range k.fn.Blocks {
		for _, store := range slices.Clone(block.Instructions) {
			if store.Op != "store" || k.size(store.Operands[0].Type) == 0 || !ir.IsLocal(store.Operands[0].Value) {
				continue
			}
			variable := store.Operands[1].Value
			if def := defs[variable]; def == nil || def.Op != "alloca" {
				continue
			}
			geps, lifetimes, ok := k.onlyIndexed(variable, use{block, store})
			if !ok {
				continue
			}
			for _, gep := range geps {
				gep.ReplaceValue(variable, store.Operands[0].Value)
			}
			block.Instructions = slices.DeleteFunc(block.Instructions, func(inst *ir.Instruction) bool {
				return inst == store || slices.Contains(lifetimes, inst)
			})
		}
	}
}

// onlyIndexed reports whether the variable named name has no use but store, which sets it, and, in the same block after
// it, loads from getelementptrs. It returns those and the calls that mark the variable's lifetime.
func (k *valueKeeper) onlyIndexed(name string, store use) (geps, lifetimes []*ir.Instruction, ok bool) {
	at := func(inst *ir.Instruction) int { return slices.Index(store.block.Instructions, inst) }
	for _, u := range usesOf(k.fn, name) {
		switch {
		case u.inst == store.inst:
		case u.block == store.block && strings.HasPrefix(u.inst.CalleeName(), "llvm.lifetime."):
			lifetimes = append(lifetimes, u.inst)
		case u.block == store.block && u.inst.Op == "getelementptr" && at(u.inst) > at(store.inst):
			geps = append(geps, u.inst)
		default:
			return nil, nil, false
		}
	}
	for _, gep := range geps {
		if slices.ContainsFunc(usesOf(k.fn, gep.SSAName), func(u use) bool {
			return u.block != store.block || u.inst.Op != "load"
		}) {
			return nil, nil, false
		}
	}
	return geps, lifetimes, true
}

// readInPlace adds the value that load, a load of a large one, defines to k.inPlace, with those that are a part of it, if
// nothing may write memory between load and their uses.
func (k *valueKeeper) readInPlace(load use) {
	if typ, err := ir.ParseType(load.inst.Type); err != nil || load.inst.Align < k.layout.align(typ) {
		return
	}
	names := []string{load.inst.SSAName}
	for i := 0; i < len(names); i++ {
		for _, u := range usesOf(k.fn, names[i]) {
			switch op := u.inst.Op; {
			case op == "getelementptr" || op == "extractvalue" && k.size(k.partType(u.inst).String()) > 0:
				names = append(names, u.inst.SSAName)
			case op == "phi" || op == "select" || op == "call" && !k.writes.onlyReads(u.inst.CalleeName()) ||
				k.writes.between(k.fn, load, u):
				return
			}
		}
	}
	for _, name := range names {
		k.inPlace[name] = true
	}
}

// emit adds the instruction that format and args make to the block being written.
func (k *valueKeeper) emit(format string, args ...any) {
	k.insts = append(k.insts, ir.ParseInstruction("  "+fmt.Sprintf(format, args...)+k.dbg))
}

// slot returns the name of a new variable of type t.
func (k *valueKeeper) slot(t string) string {
	name := fmt.Sprintf("%%large.%d", len(k.slots))
	k.slots = append(k.slots, ir.ParseInstruction(fmt.Sprintf("  %s = alloca %s, align 8", name, t)))
	return name
}

// define makes name, a large value of type t, the address of a new variable, which it returns.
func (k *valueKeeper) define(name, t string) string {
	slot := k.slot(t)
	k.emit("%s = getelementptr i8, ptr %s, i64 0", name, slot)
	return slot
}

// copy writes value, a large one or a constant, to the memory at addr, whose alignment is align.
func (k *valueKeeper) copy(addr string, value ir.Operand, align int) {
	size := k.size(value.Type)
	switch {
	case ir.IsLocal(value.Value):
		intrinsic := memcpyIntrinsicName
		if k.inPlace[value.Value] {
			intrinsic = memmoveIntrinsicName // the memory it was loaded from may overlap that at addr
		}
		typ, _ := ir.ParseType(value.Type)
		k.emit("call void @%s(ptr align %d %s, ptr align %d %s, i64 %d, i1 false)", intrinsic, align, addr,
			k.layout.align(typ), value.Value, size)
	case value.Value == "zeroinitializer":
		k.emit("call void @%s(ptr align %d %s, i8 0, i64 %d, i1 false)", memsetIntrinsicName, align, addr, size)
	case !isUndefined(value.Value):
		k.emit("store %s, ptr %s, align %d", value, addr, align)
	}
	k.used = true
}

// address returns the address of value, a large one: a constant's is that of a new variable.
func (k *valueKeeper) address(value ir.Operand) string {
	if ir.IsLocal(value.Value) {
		return value.Value
	}
	slot := k.slot(value.Type)
	k.copy(slot, value, 8)
	return slot
}

// keepPhis writes phis, those of a block. A large one is a variable that the block copies from another, which each block
// before it, in edges, sets: a phi's value may still be used where the next is chosen, as by another phi.
func (k *valueKeeper) keepPhis(phis []*ir.Instruction, edges map[string][]*ir.Instruction) {
	var copies []*ir.Instruction
	for _, phi := range phis {
		k.insts = append(k.insts, phi)
		t := phi.Operands[0].Type
		if k.size(t) == 0 {
			continue
		}
		k.dbg = dbgAttachment(phi)
		insts, next, slot := k.insts, k.slot(t), k.slot(t)
		k.insts = nil
		k.copy(slot, ir.Operand{Type: t, Value: next}, 8)
		copies = append(copies, k.insts...)
		for i, value := range phi.Operands {
			if from := phi.Blocks[i]; !slices.Contains(phi.Blocks[:i], from) {
				k.insts = edges[from]
				k.copy(next, value, 8)
				edges[from] = k.insts
			}
			phi.Operands[i] = ir.Operand{Type: "ptr", Value: slot}
		}
		k.insts = insts
	}
	k.insts = append(k.insts, copies...)
}

// lower writes inst, or what replaces it if it uses or defines a large value, or loads or stores a bool.
func (k *valueKeeper) lower(inst *ir.Instruction) {
	switch {
	case inst.Op == "load" && inst.Type == "i1":
		k.loadBool(inst)
	case inst.Op == "store" && inst.Operands[0].Type == "i1":
		k.storeBool(inst)
	case inst.Op == "call":
		k.lowerCall(inst)
	case k.size(valueType(inst)) > 0:
		k.lowerLarge(inst)
	default:
		k.insts = append(k.insts, inst)
	}
}

// valueType returns the type of the value that inst, not a call or phi, uses or defines as a whole, or "" if it is of
// another kind.
func valueType(inst *ir.Instruction) string {
	switch inst.Op {
	case "load":
		return inst.Type
	case "select":
		return inst.Operands[1].Type
	case "#dbg_value", "store", "freeze", "extractvalue", "insertvalue", "ret":
		if len(inst.Operands) > 0 {
			return inst.Operands[0].Type
		}
	}
	return ""
}

// lowerLarge writes what replaces inst, whose valueType is large.
func (k *valueKeeper) lowerLarge(inst *ir.Instruction) {
	ops := inst.Operands
	switch inst.Op {
	case "#dbg_value":
		if ir.IsLocal(ops[0].Value) {
			expr := strings.Replace(ops[2].Value, "!DIExpression(", "!DIExpression(DW_OP_deref, ", 1)
			ops[0].Type, ops[2].Value = "ptr", strings.Replace(expr, ", )", ")", 1)
		}
		k.insts = append(k.insts, inst)
	case "load":
		if k.inPlace[inst.SSAName] {
			k.emit("%s = getelementptr i8, %s, i64 0", inst.SSAName, ops[0])
			return
		}
		slot := k.define(inst.SSAName, inst.Type)
		k.emit("call void @%s(ptr align 8 %s, ptr align %d %s, i64 %d, i1 false)", memcpyIntrinsicName, slot, inst.Align,
			ops[0].Value, k.size(inst.Type))
	case "store":
		k.copy(ops[1].Value, ops[0], inst.Align)
	case "select":
		k.emit("%s = select %s, ptr %s, ptr %s", inst.SSAName, ops[0], k.address(ops[1]), k.address(ops[2]))
	case "freeze":
		k.emit("%s = getelementptr i8, ptr %s, i64 0", inst.SSAName, k.address(ops[0]))
	case "extractvalue":
		k.extract(inst)
	case "insertvalue":
		k.insert(inst)
	case "ret":
		typ, _ := ir.ParseType(ops[0].Type)
		k.copy(largeResult, ops[0], k.layout.align(typ))
		k.emit("ret void")
	}
}

// loadBool writes inst, a load of a bool, as one of its byte.
func (k *valueKeeper) loadBool(inst *ir.Instruction) {
	name := inst.SSAName
	inst.SSAName, inst.Type = k.partName(), "i8"
	inst.Metadata = append(inst.Metadata, ir.MetaAttach{Key: "range", Value: k.m.AddMetadata("!{i8 0, i8 2}")})
	k.insts = append(k.insts, inst)
	k.emit("%s = trunc nuw i8 %s to i1", name, inst.SSAName)
}

// storeBool writes inst, a store of a bool, as one of its byte.
func (k *valueKeeper) storeBool(inst *ir.Instruction) {
	value := inst.Operands[0].Value
	stored, ok := boolBytes[value]
	if !ok {
		stored = k.partName()
		k.emit("%s = zext i1 %s to i8", stored, value)
	}
	inst.Operands[0] = ir.Operand{Type: "i8", Value: stored}
	k.insts = append(k.insts, inst)
}

// partType returns the type of the part of its first operand that inst, an extractvalue or insertvalue, names.
func (k *valueKeeper) partType(inst *ir.Instruction) *ir.Type {
	typ, _ := ir.ParseType(inst.Operands[0].Type)
	for _, index := range inst.Indices {
		typ, _ = k.layout.resolve(typ)
		if typ.Kind == ir.ArrayType {
			typ = typ.Elem
			continue
		}
		i, _ := strconv.Atoi(index)
		typ = typ.Fields[i]
	}
	return typ
}

// addressPart defines name as the address of the part, of the large value at base, that inst, an extractvalue or
// insertvalue, names.
func (k *valueKeeper) addressPart(name, base string, inst *ir.Instruction) {
	k.emit("%s = getelementptr inbounds %s, ptr %s, i32 0, i32 %s", name, inst.Operands[0].Type, base,
		strings.Join(inst.Indices, ", i32 "))
}

// partName returns a new name for the address of a part of a large value.
func (k *valueKeeper) partName() string {
	k.parts++
	return fmt.Sprintf("%%large.part.%d", k.parts-1)
}

// extract writes inst, an extractvalue of a large value, as a load of the part, or, if that is large, as its address.
func (k *valueKeeper) extract(inst *ir.Instruction) {
	base, part := k.address(inst.Operands[0]), k.partType(inst)
	if k.size(part.String()) > 0 {
		k.addressPart(inst.SSAName, base, inst)
		return
	}
	name := k.partName()
	k.addressPart(name, base, inst)
	k.lower(ir.ParseInstruction(fmt.Sprintf("  %s = load %s, ptr %s, align %d%s", inst.SSAName, part, name,
		k.layout.align(part), k.dbg)))
}

// insert writes inst, an insertvalue into a large value, as a copy of that which has the part.
func (k *valueKeeper) insert(inst *ir.Instruction) {
	whole, part := inst.Operands[0], inst.Operands[1]
	slot := k.define(inst.SSAName, whole.Type)
	typ, _ := ir.ParseType(whole.Type)
	if _, scalars := k.layout.scalars(typ); isUndefined(whole.Value) && scalars < k.size(whole.Type) {
		whole.Value = "zeroinitializer" // which sets its padding too: older verifiers reject a copy of unset bytes
	}
	k.copy(slot, whole, 8)
	name, align := k.partName(), k.layout.align(k.partType(inst))
	k.addressPart(name, slot, inst)
	switch {
	case k.size(part.Type) > 0:
		k.copy(name, part, align)
	case !isUndefined(part.Value):
		k.lower(ir.ParseInstruction(fmt.Sprintf("  store %s, ptr %s, align %d%s", part, name, align, k.dbg)))
	}
}

// lowerCall writes inst, a call, which it makes pass the address of each large value it is given, and of a variable for a large result.
func (k *valueKeeper) lowerCall(inst *ir.Instruction) {
	call, kept := inst.Call, false
	for i, arg := range call.Args {
		if k.size(arg.Type) > 0 {
			call.Args[i], kept = ir.Operand{Type: "ptr", Value: k.address(arg)}, true
		}
	}
	if t := call.RetType; k.size(t) > 0 {
		slot := k.slot(t)
		if inst.SSAName != "" {
			k.emit("%s = getelementptr i8, ptr %s, i64 0", inst.SSAName, slot)
		}
		call.Args = slices.Insert(call.Args, 0, ir.Operand{Type: "ptr", Value: slot})
		inst.SSAName, call.RetAttrs, call.RetType, kept = "", "", "void", true
	}
	if kept {
		call.Attrs, call.Tail = "", "" // which may say that it touches no memory, or not its caller's
	}
	k.insts = append(k.insts, inst)
}

// keepSignature makes the function take the address of each large value that it takes, and return a large one by writing
// it to the address largeResult is.
func (k *valueKeeper) keepSignature() {
	fn, params, kept := k.fn, k.fn.ParamList(), false
	for i, param := range params {
		if op := ir.ParseOperand(param); k.size(op.Type) > 0 {
			params[i], kept = "ptr "+op.Value, true
		}
	}
	if k.size(fn.RetType) > 0 {
		params, fn.RetType, kept = slices.Insert(params, 0, "ptr "+largeResult), "void", true
	}
	if !kept {
		return
	}
	inline := hasAttr(fn.Attrs, "alwaysinline")
	fn.Params = strings.Join(params, ", ")
	forgetInferred(fn, k.noInline)
	if inline {
		markAlwaysInline(fn)
	}
}
