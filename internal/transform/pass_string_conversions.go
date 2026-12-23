package transform

import (
	"fmt"
	"slices"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// The runtime functions that Go's string(b), of a byte slice b, and []byte(s), of a string s, call.
const (
	stringFromBytesCallee = "runtime.stringFromBytes"
	stringToBytesCallee   = "runtime.stringToBytes"
)

// isStringConversion reports whether name names a runtime function that converts a byte slice to a string or back.
func isStringConversion(name string) bool {
	return name == stringFromBytesCallee || name == stringToBytesCallee
}

// stringConversionsModule replaces the conversions of byte slices to strings and back, which the runtime makes by
// copying the bytes to its heap. A string that is only read, before anything may write memory, is the slice's own bytes
// instead, as TinyGo makes it within a block. Any other conversion copies them to an allocation, which replace-alloc puts
// on the stack, if their number is a constant, as in string(p[:4]). unsupported rejects those left.
func stringConversionsModule(m *ir.Module) {
	c := &stringConverter{funcs: m.FunctionsByName(), layout: newIRLayout(m), reads: make(map[string]bool)}
	for _, fn := range m.Functions {
		defs := ssaDefs(fn)
		for _, block := range fn.Blocks {
			for _, inst := range slices.Clone(block.Instructions) {
				if !isStringConversion(inst.CalleeName()) {
					continue
				}
				if converted := c.convert(fn, use{block, inst}, defs); converted != nil {
					i := slices.Index(block.Instructions, inst)
					block.Instructions = slices.Replace(block.Instructions, i, i+1, converted...)
				}
			}
		}
	}
	if c.n > 0 {
		m.AddDeclaration("declare ptr @" + allocCallee + "(i64, ptr, ptr)")
		m.AddDeclaration("declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)")
	}
}

// stringConverter replaces the conversions of a module.
type stringConverter struct {
	funcs  map[string]*ir.Function
	layout irLayout
	reads  map[string]bool // what onlyReads found of the functions it has looked into, by name
	n      int             // the conversions replaced so far
}

// convert returns the instructions that replace conv, a conversion in fn, whose local values defs defines, or nil if
// nothing can. They define what conv does: a string, which is a pointer and a length, or a slice, which has a capacity
// too.
func (c *stringConverter) convert(fn *ir.Function, conv use, defs map[string]*ir.Instruction) []*ir.Instruction {
	inst, name := conv.inst, fmt.Sprintf("%%converted.%d", c.n)
	typ, toString := inst.Call.RetType, inst.CalleeName() == stringFromBytesCallee
	data, size := inst.Call.Arg(0).Value, elementValue(inst.Call.Arg(1).Value, defs)
	var lines []string
	if !toString || !c.readInPlace(fn, conv) {
		if !isDecimal(size) {
			return nil
		}
		lines = []string{
			fmt.Sprintf("%s.copy = call ptr @%s(i64 %s, ptr null, ptr undef)", name, allocCallee, size),
			fmt.Sprintf("call void @llvm.memcpy.p0.p0.i64(ptr %s.copy, ptr %s, i64 %s, i1 false)", name, data, size),
		}
		data = name + ".copy"
	}
	lines = append(lines, fmt.Sprintf("%s.data = insertvalue %s undef, ptr %s, 0", name, typ, data))
	if toString {
		lines = append(lines, fmt.Sprintf("%s = insertvalue %s %s.data, i64 %s, 1", inst.SSAName, typ, name, size))
	} else {
		lines = append(lines, fmt.Sprintf("%s.len = insertvalue %s %s.data, i64 %s, 1", name, typ, name, size),
			fmt.Sprintf("%s = insertvalue %s %s.len, i64 %s, 2", inst.SSAName, typ, name, size))
	}
	insts := make([]*ir.Instruction, len(lines))
	for i, line := range lines {
		insts[i] = ir.ParseInstruction("  " + line + dbgAttachment(inst))
	}
	c.n++
	return insts
}

// readInPlace reports whether every use in fn of the string that conv converts a byte slice to, or of a part of it, only
// reads its bytes, or takes its length, and nothing may write them between conv and the use.
func (c *stringConverter) readInPlace(fn *ir.Function, conv use) bool {
	for todo := []string{conv.inst.SSAName}; len(todo) > 0; todo = todo[1:] {
		for _, u := range usesOf(fn, todo[0]) {
			switch op := u.inst.Op; {
			case op == "extractvalue" && u.inst.Operands[0].Type == conv.inst.Call.RetType && u.inst.Indices[0] == "1":
				// its length
			case op == "extractvalue" || op == "insertvalue" || op == "getelementptr":
				todo = append(todo, u.inst.SSAName)
			case op != "load" && op != "icmp" && !c.onlyReads(u.inst.CalleeName()) || c.writtenBetween(fn, conv, u):
				return false
			}
		}
	}
	return true
}

// onlyReads reports whether the function named name only reads the memory that the pointers it is given lead to: it
// writes none, and returns no pointer.
func (c *stringConverter) onlyReads(name string) bool {
	if isStringComparison(name) {
		return true
	}
	if only, ok := c.reads[name]; ok {
		return only
	}
	fn := c.funcs[name]
	if fn == nil || c.layout.carriesPointer(fn.RetType) {
		return false
	}
	c.reads[name] = false // if it calls itself
	c.reads[name] = !slices.ContainsFunc(fn.Blocks, func(block *ir.BasicBlock) bool {
		panics := terminator(block).Op == "unreachable"
		return !panics && slices.ContainsFunc(block.Instructions, c.mayWrite)
	})
	return c.reads[name]
}

// writtenBetween reports whether fn may write memory on a way from from, whose value to uses, to to.
func (c *stringConverter) writtenBetween(fn *ir.Function, from, to use) bool {
	written := func(block *ir.BasicBlock, end int) bool {
		insts := block.Instructions[:end]
		if block == from.block {
			insts = insts[slices.Index(insts, from.inst)+1:]
		}
		return slices.ContainsFunc(insts, c.mayWrite)
	}
	if written(to.block, slices.Index(to.block.Instructions, to.inst)) {
		return true
	}
	preds, seen := predecessors(fn), map[*ir.BasicBlock]bool{from.block: true}
	todo := []*ir.BasicBlock{to.block}
	for ; len(todo) > 0; todo = todo[1:] {
		if todo[0] == from.block {
			continue
		}
		for _, block := range preds[todo[0]] {
			if written(block, len(block.Instructions)) {
				return true
			}
			if !seen[block] {
				seen[block] = true
				todo = append(todo, block)
			}
		}
	}
	return false
}

// mayWrite reports whether inst may write memory that was there before it.
func (c *stringConverter) mayWrite(inst *ir.Instruction) bool {
	switch inst.Op {
	case "store", "atomicrmw", "cmpxchg", "fence":
		return true
	case "call":
		return !c.onlyReads(inst.CalleeName()) && !isStringConversion(inst.CalleeName())
	}
	return false
}
