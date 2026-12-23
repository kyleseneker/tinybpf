package transform

import (
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// The objects a pointerFlow tells apart beside a function's allocations and what its parameters point to, both of which
// it names as the function does, such as %x.
const (
	outsideObject = "outside"        // memory that is no allocation of the function's, such as a variable's
	resultObject  = "result"         // stands for the function's result, as if it returned an object that holds it
	unknownObject = "unknown callee" // stands for a function called through a value, which may keep what it is given
)

// objectSet is a set of objects.
type objectSet map[string]bool

// add adds the objects of others to s, and reports whether s grew.
func (s objectSet) add(others objectSet) bool {
	n := len(s)
	maps.Copy(s, others)
	return len(s) > n
}

// union returns the objects of a and of b.
func union(a, b objectSet) objectSet {
	all := make(objectSet, len(a)+len(b))
	maps.Copy(all, a)
	maps.Copy(all, b)
	return all
}

// pointerFlow holds where the pointers of a function may lead, whatever the order of its instructions. An object is
// known as a whole, not by its fields, and memory carries pointers only as pointers: Go keeps nothing alive for a
// uintptr.
type pointerFlow struct {
	points map[string]objectSet // the objects each local value may point into
	holds  map[string]objectSet // the objects each object may hold pointers into
	grew   bool                 // the last pass over the function added to points or holds

	// A loopFlow's flow, which is where the pointers of a function may lead at one point of it, has only the objects of
	// only in points, holds, and parts, and in rest where pointers may lead to the function's other objects at any point.
	// parts has the pointers stored in a known part of an object, and holds those stored in any.
	only  objectSet
	rest  *pointerFlow
	parts map[objectPart]objectSet
}

// objectPart is the bytes from and up to to, but not to, of an object.
type objectPart struct {
	obj      string
	from, to int
}

// pointerFlows computes the pointerFlow of each function of a module once, by its name.
type pointerFlows struct {
	funcs  map[string]*ir.Function
	layout irLayout
	flows  map[string]*pointerFlow // nil for a function whose flow is being computed, which calls itself
}

// newPointerFlows returns the pointerFlows of m, none of them computed yet.
func newPointerFlows(m *ir.Module) *pointerFlows {
	return &pointerFlows{funcs: m.FunctionsByName(), layout: newIRLayout(m), flows: make(map[string]*pointerFlow)}
}

// of returns the pointerFlow of the function named name, or nil if the module does not define it, or is computing it.
func (p *pointerFlows) of(name string) *pointerFlow {
	fn := p.funcs[name]
	if flow, ok := p.flows[name]; ok || fn == nil {
		return flow
	}
	p.flows[name] = nil
	f := &pointerFlow{points: make(map[string]objectSet), holds: make(map[string]objectSet)}
	for _, param := range fn.ParamList() {
		// What a parameter points to may hold pointers to more, which are the parameter's too.
		v := ir.ParseOperand(param).Value
		f.points[v], f.holds[v] = objectSet{v: true}, objectSet{v: true}
	}
	f.holds[outsideObject] = objectSet{outsideObject: true}
	for f.grew = true; f.grew; {
		f.grew = false
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				p.follow(f, inst)
			}
		}
	}
	p.flows[name] = f
	return f
}

// follow adds to f, the flow of the function that inst is of, where inst takes pointers.
func (p *pointerFlows) follow(f *pointerFlow, inst *ir.Instruction) {
	switch {
	case isAllocation(inst):
		f.point(inst.SSAName, objectSet{inst.SSAName: true})
	case inst.Op == "load":
		if p.layout.carriesPointer(inst.Type) {
			for obj := range f.pointees(inst.Operands[0]) {
				f.point(inst.SSAName, f.held(obj))
			}
		}
	case inst.Op == "store":
		if p.layout.carriesPointer(inst.Operands[0].Type) {
			f.hold(f.pointees(inst.Operands[1]), f.pointees(inst.Operands[0]))
		}
	case inst.Op == "ret":
		for _, op := range inst.Operands {
			if p.layout.carriesPointer(op.Type) {
				f.hold(objectSet{resultObject: true}, f.pointees(op))
			}
		}
	case inst.Call != nil:
		p.followCall(f, inst)
	case inst.SSAName != "" && inst.Op != "icmp":
		for _, op := range inst.Operands {
			if op.Type != "i1" { // a select's condition
				f.point(inst.SSAName, f.pointees(op))
			}
		}
	}
}

// followCall adds to f where inst, a call, takes pointers. A helper or kfunc keeps none that it is given; a function of
// the module keeps those its own flow says; and one called through a value, or that calls itself, may keep them all.
func (p *pointerFlows) followCall(f *pointerFlow, inst *ir.Instruction) {
	args, name := inst.Call.Args, inst.CalleeName()
	if strings.HasPrefix(name, "llvm.") {
		f.followIntrinsic(inst)
		return
	}
	callee := p.funcs[name]
	if callee == nil && !ir.IsLocal(inst.Call.Callee) { // a helper or kfunc
		f.point(inst.SSAName, objectSet{outsideObject: true})
		return
	}
	if flow := p.of(name); flow != nil {
		given := make(map[string]objectSet) // what each parameter of the callee leads to here
		for i, param := range callee.ParamList() {
			if i < len(args) {
				given[ir.ParseOperand(param).Value] = f.reach(f.pointees(args[i]))
			}
		}
		f.followCallee(inst.SSAName, flow, given)
		return
	}
	given := make(objectSet)
	for _, arg := range args {
		given.add(f.reach(f.pointees(arg)))
	}
	f.hold(given, given)
	f.hold(objectSet{unknownObject: true}, given)
	f.point(inst.SSAName, given)
	f.point(inst.SSAName, objectSet{outsideObject: true})
}

// followIntrinsic adds to f where inst, a call of an LLVM intrinsic, takes pointers: into the memory it copies to, or
// its result.
func (f *pointerFlow) followIntrinsic(inst *ir.Instruction) {
	args, name := inst.Call.Args, inst.CalleeName()
	if strings.HasPrefix(name, "llvm.memcpy.") || strings.HasPrefix(name, "llvm.memmove.") {
		for obj := range f.pointees(args[1]) {
			f.hold(f.pointees(args[0]), f.held(obj))
		}
		return
	}
	for _, arg := range args {
		f.point(inst.SSAName, f.pointees(arg))
	}
}

// followCallee adds to f where a function whose flow is callee takes the pointers it is given, which holds what each of
// its parameters leads to: into its result, the local value result or "", a variable, or what another leads to.
func (f *pointerFlow) followCallee(result string, callee *pointerFlow, given map[string]objectSet) {
	for obj := range callee.reach(callee.holds[resultObject]) {
		if given[obj] == nil { // a variable's memory, or the callee's own, which is not this function's either
			f.point(result, objectSet{outsideObject: true})
		}
	}
	for param, objs := range given {
		for keeper := range callee.holds {
			if !callee.reach(callee.holds[keeper])[param] {
				continue
			}
			switch keeper {
			case param:
			case resultObject:
				f.point(result, objs)
			case outsideObject, unknownObject:
				f.hold(objectSet{keeper: true}, objs)
			default: // another parameter's, or an allocation of the callee's own, which given has nothing for
				f.hold(given[keeper], objs)
			}
		}
	}
}

// pointees returns the objects op, an operand, may point into.
func (f *pointerFlow) pointees(op ir.Operand) objectSet {
	switch {
	case ir.IsLocal(op.Value) && f.rest != nil:
		return union(f.points[op.Value], f.rest.points[op.Value])
	case ir.IsLocal(op.Value):
		return f.points[op.Value]
	case len(ir.GlobalRefs(op.Value)) > 0:
		return objectSet{outsideObject: true}
	}
	return nil
}

// held returns the objects obj may hold pointers into.
func (f *pointerFlow) held(obj string) objectSet {
	if f.rest == nil {
		return f.holds[obj]
	}
	held := union(f.holds[obj], f.rest.holds[obj])
	for part, objs := range f.parts {
		if part.obj == obj {
			held.add(objs)
		}
	}
	return held
}

// known returns those of objs that f's points and holds may have.
func (f *pointerFlow) known(objs objectSet) objectSet {
	if f.rest == nil {
		return objs
	}
	known := make(objectSet)
	for obj := range objs {
		if f.only[obj] {
			known[obj] = true
		}
	}
	return known
}

// point adds objs to what value, a local value or "", may point into.
func (f *pointerFlow) point(value string, objs objectSet) {
	if objs = f.known(objs); value != "" && len(objs) > 0 {
		f.grew = include(f.points, value, objs) || f.grew
	}
}

// hold adds objs to what each of keepers may hold pointers into.
func (f *pointerFlow) hold(keepers, objs objectSet) {
	if objs = f.known(objs); len(objs) == 0 {
		return
	}
	for _, keeper := range slices.Collect(maps.Keys(keepers)) {
		f.grew = include(f.holds, keeper, objs) || f.grew
	}
}

// include adds objs to sets[key], and reports whether it grew.
func include[K comparable](sets map[K]objectSet, key K, objs objectSet) bool {
	if sets[key] == nil {
		sets[key] = make(objectSet)
	}
	return sets[key].add(objs)
}

// reach returns objs and the objects that pointers lead to from them.
func (f *pointerFlow) reach(objs objectSet) objectSet {
	reached := make(objectSet)
	for todo := slices.Collect(maps.Keys(objs)); len(todo) > 0; todo = todo[1:] {
		if !reached[todo[0]] {
			reached[todo[0]] = true
			todo = slices.AppendSeq(todo, maps.Keys(f.held(todo[0])))
		}
	}
	return reached
}

// isAllocation reports whether inst allocates memory of its function's: an alloca, or a call of TinyGo's allocator.
func isAllocation(inst *ir.Instruction) bool {
	return inst.SSAName != "" && (inst.Op == "alloca" || isAllocCall(inst))
}
