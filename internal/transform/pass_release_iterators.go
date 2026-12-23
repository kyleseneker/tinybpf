package transform

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// releaseIteratorsModule destroys the kernel iterators that are live where a panic path starts, such as that of a loop
// over bpf.For whose body indexes an array out of range: the verifier rejects a program that ends with one live. C's
// bpf_for destroys its own wherever the program leaves the loop, by a cleanup attribute.
func releaseIteratorsModule(m *ir.Module) {
	declared := make(map[string]bool)
	for _, e := range m.Entries {
		if e.Declare != nil {
			declared[e.Declare.Name] = true
		}
	}
	for _, fn := range m.Functions {
		releaseIterators(fn, declared)
	}
}

// iterator is a kernel iterator of a function: one that the kfunc bpf_iter_<type>_new made.
type iterator struct {
	destroy string // the kfunc that destroys it, bpf_iter_<type>_destroy
	state   string // the address of its state, as the kfunc that made it is given it
	address string // that address, as stateAddress returns it
}

// releaseIterators destroys the iterators that are live at each panic call of fn, by the kfuncs declared holds: before
// the call, or, for one that is live on only some of the ways to it, as when several checks share one panic, on those.
func releaseIterators(fn *ir.Function, declared map[string]bool) {
	defs, preds := ssaDefs(fn), predecessors(fn)
	after := func(live []iterator, insts []*ir.Instruction) []iterator {
		for _, inst := range insts {
			live = followIterator(live, inst, defs, declared)
		}
		return live
	}

	ends := make(map[*ir.BasicBlock][]iterator) // those that may be live at the end of each block, which only grow
	for grew := true; grew; {
		grew = false
		for _, block := range fn.Blocks {
			var live []iterator
			for _, pred := range preds[block] {
				live = append(live, withoutIterators(ends[pred], live)...)
			}
			live = after(live, block.Instructions)
			grew = grew || len(live) > len(ends[block])
			ends[block] = live
		}
	}

	for _, block := range slices.Clone(fn.Blocks) {
		i := slices.IndexFunc(block.Instructions, func(inst *ir.Instruction) bool { return inst.CalleeName() == panicCallee })
		if i < 0 {
			continue
		}
		var shared []iterator // those live on every way to the block
		for j, pred := range preds[block] {
			if j == 0 {
				shared = ends[pred]
			}
			shared = withoutIterators(shared, withoutIterators(shared, ends[pred]))
		}
		dbg := dbgAttachment(block.Instructions[i])
		for _, pred := range preds[block] {
			if live := withoutIterators(ends[pred], shared); len(live) > 0 {
				insertBetween(fn, pred, block, destroyCalls(live, dbg), dbg)
			}
		}
		live := after(shared, block.Instructions[:i])
		block.Instructions = slices.Insert(block.Instructions, i, destroyCalls(live, dbg)...)
	}
}

// followIterator returns the iterators that are live after inst, given those that are before it.
func followIterator(live []iterator, inst *ir.Instruction, defs map[string]*ir.Instruction, declared map[string]bool) []iterator {
	name := inst.CalleeName()
	if !strings.HasPrefix(name, "bpf_iter_") || len(inst.Call.Args) == 0 {
		return live
	}
	state := inst.Call.Args[0].Value
	it := iterator{state: state, address: stateAddress(state, defs)}
	if typ, ok := strings.CutSuffix(name, "_new"); ok && declared[typ+"_destroy"] {
		it.destroy = typ + "_destroy"
		return append(withoutIterators(live, []iterator{it}), it)
	}
	if strings.HasSuffix(name, "_destroy") {
		return withoutIterators(live, []iterator{it})
	}
	return live
}

// stateAddress returns v, the address of an iterator's state, in a form that is the same for each value that holds the
// address: the variable it is in, and the getelementptrs that lead to it there.
func stateAddress(v string, defs map[string]*ir.Instruction) string {
	def := defs[v]
	if def == nil || def.Op != "getelementptr" {
		return v
	}
	address := stateAddress(def.Operands[0].Value, defs) + " " + def.Type
	for _, index := range def.Operands[1:] {
		address += " " + index.Value
	}
	return address
}

// withoutIterators returns a new slice of the iterators of its whose state is not that of one of others.
func withoutIterators(its, others []iterator) []iterator {
	return slices.DeleteFunc(slices.Clone(its), func(it iterator) bool {
		return slices.ContainsFunc(others, func(other iterator) bool { return other.address == it.address })
	})
}

// destroyCalls returns the calls that destroy its, the last made first, at the debug location dbg attaches.
func destroyCalls(its []iterator, dbg string) []*ir.Instruction {
	var calls []*ir.Instruction
	for _, it := range slices.Backward(its) {
		calls = append(calls, ir.ParseInstruction(fmt.Sprintf("  call void %s(ptr %s)%s", ir.Ref(it.destroy), it.state, dbg)))
	}
	return calls
}
