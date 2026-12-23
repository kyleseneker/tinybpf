package transform

import (
	"iter"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// earlierSuffix makes the name of an allocation, an object that is the memory it made last, that of the memory it made
// before then.
const earlierSuffix = " earlier"

// loopFlow follows the pointers of a function from one instruction to the next, to tell for each allocation in a loop
// whether the function still uses the memory an earlier pass of the loop allocated once a later one has allocated its
// own. If it does not, the passes can share memory.
type loopFlow struct {
	flows  *pointerFlows
	looped objectSet      // the allocations, calls of allocCallee, in loops of the function
	sizes  map[string]int // the size of the memory of each allocation of the function whose size is known
	defs   map[string]*ir.Instruction
	only   objectSet    // looped's, and the earlier memory of each
	rest   *pointerFlow // where the function's pointers may lead but to only's
	kept   objectSet    // the allocations of looped whose earlier memory the function uses
}

// keptAllocations returns the allocations of fn, calls of allocCallee, whose memory fn uses after the same call, in a
// later pass of a loop, allocated again, such as &point{} in ps[i] = &point{}. It follows none of the branches back to
// the headers of the loops once, as if each made one pass.
func (p *pointerFlows) keptAllocations(fn *ir.Function, once []loop) objectSet {
	preds := predecessors(fn)
	for _, l := range once {
		preds[l.header] = slices.DeleteFunc(preds[l.header], func(from *ir.BasicBlock) bool { return slices.Contains(l.latches, from) })
	}
	l := loopFlow{flows: p, looped: make(objectSet), sizes: make(map[string]int), defs: ssaDefs(fn), only: make(objectSet),
		kept: make(objectSet)}
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if !isAllocation(inst) {
				continue
			}
			if size, ok := p.allocationSize(inst); ok {
				l.sizes[inst.SSAName] = size
			}
			if inst.CalleeName() == allocCallee && reachable(block, preds, nil)[block] {
				l.looped[inst.SSAName] = true
				l.only[inst.SSAName], l.only[inst.SSAName+earlierSuffix] = true, true
			}
		}
	}
	if len(l.looped) == 0 {
		return nil
	}
	l.rest = l.others(p.of(fn.Name))

	ends := make(map[*ir.BasicBlock]*pointerFlow) // the flow at the end of each block, which only grows
	for grew := true; grew; {
		grew = false
		for _, block := range fn.Blocks {
			at := l.enter(block, preds[block], ends)
			for _, inst := range block.Instructions {
				l.step(at, inst)
			}
			if ends[block] == nil {
				ends[block] = l.newFlow()
			}
			grew = ends[block].merge(at) || grew
		}
	}
	return l.kept
}

// keepingLoops returns those of loops, the loops of fn that its allocation obj is in, from one pass to a later of which
// fn keeps the address of obj's memory, or all of them if it takes several to.
func (p *pointerFlows) keepingLoops(fn *ir.Function, obj string, loops []loop) []loop {
	var keeping []loop
	for i, l := range loops {
		if p.keptAllocations(fn, slices.Delete(slices.Clone(loops), i, i+1))[obj] {
			keeping = append(keeping, l)
		}
	}
	if keeping == nil {
		return loops
	}
	return keeping
}

// allocationSize returns the size in bytes of the memory that inst, which isAllocation reports, allocates, and whether
// it is known.
func (p *pointerFlows) allocationSize(inst *ir.Instruction) (int, bool) {
	if inst.Op != "alloca" {
		arg, _ := constantAllocSize(inst)
		size, err := strconv.Atoi(arg)
		return size, err == nil
	}
	return p.typeSize(inst.Type)
}

// typeSize returns the size in bytes of t, an LLVM type, and whether it is known.
func (p *pointerFlows) typeSize(t string) (int, bool) {
	typ, err := ir.ParseType(t)
	if err != nil {
		return 0, false
	}
	size, err := p.layout.size(typ)
	return size, err == nil
}

// others returns whole, the flow of l's function, without the objects l tells apart: only those in points and holds.
// The earlier memory of an allocation holds what the allocation's does.
func (l *loopFlow) others(whole *pointerFlow) *pointerFlow {
	without := func(sets map[string]objectSet) map[string]objectSet {
		others := make(map[string]objectSet, len(sets))
		for key, objs := range sets {
			others[key] = maps.Clone(objs)
			maps.DeleteFunc(others[key], func(obj string, _ bool) bool { return l.looped[obj] })
		}
		return others
	}
	rest := &pointerFlow{points: without(whole.points), holds: without(whole.holds)}
	for obj := range l.looped {
		rest.holds[obj+earlierSuffix] = rest.holds[obj]
	}
	return rest
}

// newFlow returns a flow at a point of l's function that no pointer to an object of only has reached.
func (l *loopFlow) newFlow() *pointerFlow {
	return &pointerFlow{points: make(map[string]objectSet), holds: make(map[string]objectSet), only: l.only, rest: l.rest,
		parts: make(map[objectPart]objectSet)}
}

// enter returns the flow at the start of block, after its phis, from ends, the flow at the end of each block, for
// those of from, the blocks that branch to it.
func (l *loopFlow) enter(block *ir.BasicBlock, from []*ir.BasicBlock, ends map[*ir.BasicBlock]*pointerFlow) *pointerFlow {
	at := l.newFlow()
	for _, pred := range from {
		if ends[pred] != nil {
			at.merge(ends[pred])
		}
	}
	for _, inst := range block.Instructions {
		if inst.Op != "phi" {
			continue
		}
		delete(at.points, inst.SSAName)
		for _, pred := range from {
			for i, ref := range inst.Blocks {
				if ref == blockRef(pred) && ends[pred] != nil {
					at.point(inst.SSAName, ends[pred].pointees(inst.Operands[i]))
				}
			}
		}
	}
	return at
}

// step makes at, the flow before inst, the flow after it, and adds to l.kept what inst shows the function keeps.
func (l *loopFlow) step(at *pointerFlow, inst *ir.Instruction) {
	for used := range at.accessed(inst) {
		if obj, ok := strings.CutSuffix(used, earlierSuffix); ok {
			l.kept[obj] = true
		}
	}
	if inst.Op == "phi" {
		return // enter followed it
	}
	if l.looped[inst.SSAName] {
		at.age(inst.SSAName)
	}
	delete(at.points, inst.SSAName) // what the value was in an earlier pass
	switch {
	case inst.Op == "load":
		if size, ok := l.flows.typeSize(inst.Type); ok && l.flows.layout.carriesPointer(inst.Type) {
			if part, ok := l.partAt(inst.Operands[0], size); ok {
				at.point(inst.SSAName, at.load(part))
				return
			}
		}
	case inst.Op == "store":
		if size, ok := l.flows.typeSize(inst.Operands[0].Type); ok {
			if part, ok := l.partAt(inst.Operands[1], size); ok {
				l.store(at, part, inst.Operands[0])
				return
			}
		}
	case strings.HasPrefix(inst.CalleeName(), "llvm.memset."):
		if size, err := strconv.Atoi(inst.Call.Arg(2).Value); err == nil {
			if part, ok := l.partAt(inst.Call.Arg(0), size); ok {
				l.store(at, part, ir.Operand{})
			}
		}
		return
	}
	l.flows.follow(at, inst)
}

// accessed returns the objects whose memory inst, with the flow at before it, may read or write, or give to a function,
// which may follow the pointers it holds, or whose address inst compares to one that sharing memory would make equal.
func (f *pointerFlow) accessed(inst *ir.Instruction) objectSet {
	switch inst.Op {
	case "load", "atomicrmw", "cmpxchg":
		return f.pointees(inst.Operands[0])
	case "store":
		return f.pointees(inst.Operands[1])
	case "icmp":
		return comparedEarlier(f.pointees(inst.Operands[0]), f.pointees(inst.Operands[1]))
	case "ret":
		return f.given(inst.Operands)
	case "call":
		switch name := inst.CalleeName(); {
		case strings.HasPrefix(name, "llvm.mem"): // memset, memcpy, or memmove
			return union(f.pointees(inst.Call.Arg(0)), f.pointees(inst.Call.Arg(1)))
		case strings.HasPrefix(name, "llvm."): // it computes from an address, not from what is there
			return nil
		}
		return f.given(inst.Call.Args)
	}
	return nil
}

// given returns the objects a function given ops can reach.
func (f *pointerFlow) given(ops []ir.Operand) objectSet {
	given := make(objectSet)
	for _, op := range ops {
		given.add(f.reach(f.pointees(op)))
	}
	return given
}

// comparedEarlier returns the earlier memory of each allocation that an address in x or y may be of, if the other may
// be of any memory of the same allocation.
func comparedEarlier(x, y objectSet) objectSet {
	compared := make(objectSet)
	for _, sides := range [][2]objectSet{{x, y}, {y, x}} {
		for obj := range sides[0] {
			if last, ok := strings.CutSuffix(obj, earlierSuffix); ok && (sides[1][obj] || sides[1][last]) {
				compared[obj] = true
			}
		}
	}
	return compared
}

// store follows inst, a store or memset, of size bytes of value, or of zeros, to part, which then holds nothing else.
func (l *loopFlow) store(at *pointerFlow, part objectPart, value ir.Operand) {
	for old := range at.parts {
		if old.obj == part.obj && part.from <= old.from && old.to <= part.to {
			delete(at.parts, old)
		}
	}
	if part.from == 0 && part.to >= l.sizes[part.obj] {
		delete(at.holds, part.obj)
	}
	if objs := at.known(at.pointees(value)); len(objs) > 0 && l.flows.layout.carriesPointer(value.Type) {
		include(at.parts, part, objs)
	}
}

// load returns the objects that the pointers in part may point into.
func (f *pointerFlow) load(part objectPart) objectSet {
	objs := union(f.holds[part.obj], f.rest.holds[part.obj])
	for stored, held := range f.parts {
		if stored.obj == part.obj && stored.from < part.to && part.from < stored.to {
			objs.add(held)
		}
	}
	return objs
}

// partAt returns the size bytes at addr, if addr is a constant offset from an allocation of l's function.
func (l *loopFlow) partAt(addr ir.Operand, size int) (objectPart, bool) {
	from, base := 0, addr.Value
	for def := l.defs[base]; def != nil && def.Op == "getelementptr"; def = l.defs[base] {
		offset, ok := l.flows.layout.constantOffset(def)
		if !ok {
			return objectPart{}, false
		}
		from, base = from+offset, def.Operands[0].Value
	}
	_, ok := l.sizes[base]
	return objectPart{base, from, from + size}, ok
}

// age makes the memory obj, an allocation about to run again, last made its earlier memory.
func (f *pointerFlow) age(obj string) {
	earlier := obj + earlierSuffix
	for sets := range f.sets() {
		if sets[obj] {
			delete(sets, obj)
			sets[earlier] = true
		}
	}
	if held := f.holds[obj]; held != nil {
		include(f.holds, earlier, held)
		delete(f.holds, obj)
	}
	for part, held := range f.parts {
		if part.obj == obj {
			delete(f.parts, part)
			include(f.parts, objectPart{earlier, part.from, part.to}, held)
		}
	}
}

// sets returns the sets of objects f has.
func (f *pointerFlow) sets() iter.Seq[objectSet] {
	return func(yield func(objectSet) bool) {
		for _, sets := range []iter.Seq[objectSet]{maps.Values(f.points), maps.Values(f.holds), maps.Values(f.parts)} {
			for objs := range sets {
				if !yield(objs) {
					return
				}
			}
		}
	}
}

// merge adds what other, a flow at another point of the same function, has to f, and reports whether f grew.
func (f *pointerFlow) merge(other *pointerFlow) bool {
	grew := false
	for value, objs := range other.points {
		grew = include(f.points, value, objs) || grew
	}
	for obj, objs := range other.holds {
		grew = include(f.holds, obj, objs) || grew
	}
	for part, objs := range other.parts {
		grew = include(f.parts, part, objs) || grew
	}
	return grew
}
