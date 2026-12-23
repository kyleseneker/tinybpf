package transform

import (
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// stackArraysModule compiles what the verifier rejects of accesses of a local variable at an index that a program
// computes.
//
// The verifier takes a word on the stack that a register was stored to for a spilled register. Before Linux 7.1, a store
// at a variable index that may write only a part of such a word leaves the rest of it one of no register, which no load
// may read. So this computes the offset of such a store in two parts, that of the word and that in the word, which the
// verifier takes to be independent: the store may then write all of each word that it may write any of.
//
// llc adds an index to an address on the stack with an or if the two have no bits in common, as n&7 and a multiple of 8
// don't, and the verifier of no kernel allows an or of a pointer. So this adds such an index itself.
func stackArraysModule(m *ir.Module) {
	p := newPlaces(m)
	callbacks := callbackCalls(m)
	for _, fn := range m.Functions {
		w := &arrayWriter{
			blockWriter: newBlockWriter(p, fn, "array"),
			sums:        make(map[*ir.Instruction]element),
			stores:      make(map[*ir.Instruction]stackStore),
			calls:       callbacks[fn.Name],
		}
		if params := fn.ParamList(); len(params) > 0 {
			w.context = ir.ParseOperand(params[len(params)-1]).Value
		}
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if e, ok := w.elementOf(inst.SSAName); ok && w.mayBeOr(inst, e) {
					w.sums[inst] = e
				}
				if s, ok := w.storeOf(inst); ok {
					w.stores[inst] = s
				}
			}
		}
		w.rewrite(fn, w.compile)
	}
}

// arrayWriter writes a function anew with its accesses of local variables at variable indices compiled.
type arrayWriter struct {
	*blockWriter
	sums   map[*ir.Instruction]element    // the addresses that llc may compute with an or
	stores map[*ir.Instruction]stackStore // those that may write a part of a word

	calls   []callbackCall // those of helpers that call the function, if it is a callback
	context string         // the function's last parameter, which is what they give it as its context
}

// stackElement is an address in a local variable: that of an element of so many arrays, each in one of the next, and after
// bytes more.
type stackElement struct {
	variable string
	arrays   []element
	after    int
}

// stackStore is a store, or an llvm.memset, of a value to a stackElement.
type stackStore struct {
	stackElement
	pieces []piece // what each instruction that it is compiled to writes
	value  ir.Operand
	fill   int // the byte that an llvm.memset stores
}

// mayBeOr reports whether gep is the address of e, a variable element of an array on the stack, that llc may compute with
// an or, as the element's offset may have only bits that a multiple of the variable's alignment doesn't.
func (w *arrayWriter) mayBeOr(gep *ir.Instruction, e element) bool {
	if gep.Op != "getelementptr" || gep.Operands[0].Value != e.array {
		return false
	}
	return slices.ContainsFunc(w.placesOf(e.array), func(p place) bool {
		return p.kind == stackPlace && e.size < p.align &&
			w.mayBeBelow(e.index, (p.align+e.size-1)/e.size, make(map[string]bool))
	})
}

// storeOf returns the store that inst is, and whether it is one that may write a part of a word of a local variable at an
// index the verifier may not know.
func (w *arrayWriter) storeOf(inst *ir.Instruction) (stackStore, bool) {
	var s stackStore
	var to ir.Operand
	size := 0
	switch {
	case inst.Op == "store" && len(inst.Flags) == 0:
		s.value, to, size = inst.Operands[0], inst.Operands[1], intBits(inst.Operands[0].Type)/8
	case strings.HasPrefix(inst.CalleeName(), "llvm.memset.") && inst.Call.Arg(3).Value == "false":
		var err error
		if s.fill, err = strconv.Atoi(inst.Call.Arg(1).Value); err == nil {
			to = inst.Call.Arg(0)
			size, _ = strconv.Atoi(inst.Call.Arg(2).Value)
		}
	}
	isVariable := false
	if s.stackElement, isVariable = w.stackElementOf(to.Value); size == 0 || !isVariable {
		return s, false
	}
	at := w.address(to)
	at.align = max(at.align, inst.Align)
	s.pieces = pieces(size, at)
	return s, s.pieces[0].width < 8 || size%8 != 0
}

// stackElementOf returns the stackElement that ptr is, and whether it is one, at an index the verifier may not know.
func (w *arrayWriter) stackElementOf(ptr string) (stackElement, bool) {
	s, isKnown := stackElement{variable: ptr}, true
	for e, ok := w.elementOf(ptr); ok; e, ok = w.elementOf(s.variable) {
		s = stackElement{e.array, append(s.arrays, e), s.after + e.after}
		isKnown = isKnown && w.isKnown(e.index, make(map[string]bool))
	}
	if isKnown {
		return s, false
	}
	variable, offset := w.baseOf(s.variable)
	s.variable, s.after = variable, s.after+offset
	return s, w.isOnStack(variable) || w.isCaptured(variable)
}

// callbackCall is a call of a helper that takes a callback: the function that makes it, and the context it gives.
type callbackCall struct {
	from    *ir.Function
	places  *placeFinder // of from
	context string
}

// callbackCalls returns the calls in m of helpers that take a callback with a context, by the callback's name.
func callbackCalls(m *ir.Module) map[string][]callbackCall {
	p, calls := newPlaces(m), make(map[string][]callbackCall)
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Call == nil {
					continue
				}
				id, ok := calleeHelperID(inst.Call.Callee)
				if cb := bpfHelperCallbacks[id]; ok && cb.context {
					name := ir.RefName(inst.Call.Arg(cb.arg).Value)
					calls[name] = append(calls[name], callbackCall{fn, p.of(fn), inst.Call.Arg(cb.arg + 1).Value})
				}
			}
		}
	}
	return calls
}

// isCaptured reports whether v, a value of a callback, always points to the start of a word on its program's stack, to
// which it aligns the variables there.
func (w *arrayWriter) isCaptured(v string) bool {
	isElsewhere := func(call callbackCall, ptr string) bool {
		variable, offset := call.places.baseOf(ptr)
		if !call.places.isOnStack(variable) || offset%8 != 0 {
			return true
		}
		call.places.address(ir.Operand{Type: "ptr", Value: variable})
		return false
	}
	return len(w.calls) > 0 && !slices.ContainsFunc(w.calls, func(call callbackCall) bool {
		ptrs := w.given(call, v)
		return len(ptrs) == 0 || slices.ContainsFunc(ptrs, func(ptr string) bool { return isElsewhere(call, ptr) })
	})
}

// given returns the pointers that v, a value of a callback, may be in the program that makes call: the callback's context,
// or what the program stored in it where v is loaded from, as it does a pointer to each variable a function literal uses.
func (w *arrayWriter) given(call callbackCall, v string) []string {
	if v == w.context {
		return []string{call.context}
	}
	def := w.defs[v]
	if def == nil || def.Op != "load" {
		return nil
	}
	from, field := w.baseOf(def.Operands[0].Value)
	if from != w.context {
		return nil
	}
	context, offset := call.places.baseOf(call.context)
	var ptrs []string
	for _, block := range call.from.Blocks {
		for _, inst := range block.Instructions {
			if inst.Op != "store" {
				continue
			}
			if to, at := call.places.baseOf(inst.Operands[1].Value); to == context && at == offset+field {
				ptrs = append(ptrs, inst.Operands[0].Value)
			}
		}
	}
	return ptrs
}

// compile writes what inst is compiled to, and reports whether w compiles it.
func (w *arrayWriter) compile(inst *ir.Instruction) bool {
	if e, ok := w.sums[inst]; ok {
		w.sum(inst.SSAName, "ptr", e.array, w.offsetOf(e))
		return true
	}
	s, ok := w.stores[inst]
	if !ok {
		return false
	}
	index := w.offsetOf(s.arrays[0])
	for _, e := range s.arrays[1:] {
		by, both := w.offsetOf(e), w.name()
		w.sum(both, "i64", index, by)
		index = both
	}
	for _, p := range s.pieces {
		value := s.value.Value
		if inst.Op != "store" {
			value = splat(s.fill, p.width)
		} else if len(s.pieces) > 1 {
			shifted, part := w.name(), w.name()
			w.emit("%s = lshr %s %s, %d", shifted, s.value.Type, value, 8*p.at)
			w.emit("%s = trunc %s %s to i%d", part, s.value.Type, shifted, 8*p.width)
			value = part
		}
		w.store(s.variable, offset{by: w.inWords(offset{index, s.after + p.at})}, p.width, value)
	}
	return true
}

// inWords writes at, an offset in a variable, as the sum of that of a word and one in the word, for the verifier to know as
// little of the latter as if at were any in the word, and returns it. llc knows nothing of the parts, of which it would
// make at again.
func (w *arrayWriter) inWords(at offset) string {
	from := at.by
	if at.bytes != 0 {
		from = w.name()
		w.emit("%s = add i64 %s, %d", from, at.by, at.bytes)
	}
	word, in, both := w.name(), w.name(), w.name()
	w.emit(`%s = call i64 asm "$0 >>= 3\0A$0 <<= 3", "=r,0"(i64 %s)`, word, from)
	w.emit("%s = and i64 %s, 7", in, from)
	w.sum(both, "i64", word, in)
	return both
}
