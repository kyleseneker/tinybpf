package transform

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// memequalCallee is the runtime function that TinyGo compiles == and != of arrays of more than four elements to, unless
// it takes more than their bytes to compare their elements.
const memequalCallee = "runtime.memequal"

// maxWords is how many words of an array are compared one by one: more are compared in a loop.
const maxWords = 16

// arrayComparisonsModule compiles each comparison of arrays, a call of memequalCallee, to comparisons of words of 8 bytes,
// and of 4, 2, and 1 at the end, which stop at the first that differs, as clang compiles C's memcmp. It says nothing of
// how the arrays are aligned, which word-comparisons finds out once opt has inlined the functions that compare them.
func arrayComparisonsModule(m *ir.Module) {
	p, writes := newPlaces(m), newMemoryWrites(m)
	copies := false
	for _, fn := range m.Functions {
		w := &arrayComparer{newBlockWriter(p, fn, "equal"), make(map[*ir.Instruction]int), make(map[*ir.Instruction][]string)}
		var operands []arrayOperand
		for _, block := range fn.Blocks {
			for _, inst := range slices.Clone(block.Instructions) {
				if inst.CalleeName() != memequalCallee {
					continue
				}
				if size, err := strconv.Atoi(inst.Call.Arg(2).Value); err == nil {
					w.sizes[inst] = size
					operands = append(operands, w.loadedOperands(fn, use{block, inst})...)
				}
			}
		}
		for _, o := range operands {
			written := writes.between(fn, o.load, o.comparison)
			copies = copies || written
			w.compareInMemory(o, written)
		}
		w.rewrite(fn, w.replace)
	}
	if copies {
		m.AddDeclaration(memcpyDecl)
	}
}

// arrayComparer writes a function anew with its comparisons of arrays compiled.
type arrayComparer struct {
	*blockWriter
	sizes map[*ir.Instruction]int      // of what each comparison compares
	added map[*ir.Instruction][]string // the instructions to add after each load
}

// arrayOperand is an array that a comparison is given, which load loads: whole, or as the part of what it loads that
// indices, those of a getelementptr, name.
type arrayOperand struct {
	comparison use
	arg        int // which it is of the comparison's
	typ        string
	load       use
	indices    string
}

// loadedOperands returns the arrays that comparison, a call of memequalCallee in fn, is given and the function loads.
// TinyGo stores each to a variable of its own, which loadedOperands removes, to pass the variable's address.
func (w *arrayComparer) loadedOperands(fn *ir.Function, comparison use) []arrayOperand {
	var operands []arrayOperand
	for i, arg := range comparison.inst.Call.Args[:2] {
		value, uses := storedOnce(fn, arg.Value, comparison)
		load, indices := w.defs[value.Value], ""
		for ; load != nil && load.Op == "extractvalue"; load = w.defs[load.Operands[0].Value] {
			indices = ", i32 " + strings.Join(load.Indices, ", i32 ") + indices
		}
		if load == nil || load.Op != "load" || len(load.Flags) > 0 {
			continue
		}
		o := arrayOperand{comparison: comparison, arg: i, typ: value.Type, indices: indices}
		variable := w.defs[arg.Value]
		for _, block := range fn.Blocks {
			if slices.Contains(block.Instructions, load) {
				o.load = use{block, load}
			}
			block.Instructions = slices.DeleteFunc(block.Instructions, func(inst *ir.Instruction) bool {
				return inst == variable || slices.Contains(uses, inst)
			})
		}
		operands = append(operands, o)
	}
	return operands
}

// storedOnce returns the value of the variable of fn named name, and the uses of the variable but reader, if they are a
// store before it in its block, which sets all of the variable, and the calls that mark the variable's lifetime.
func storedOnce(fn *ir.Function, name string, reader use) (value ir.Operand, uses []*ir.Instruction) {
	for _, u := range usesOf(fn, name) {
		switch {
		case u.inst == reader.inst:
			continue
		case strings.HasPrefix(u.inst.CalleeName(), "llvm.lifetime."):
		case ir.IsLocal(name) && u.inst.Op == "store" && u.inst.Operands[1].Value == name && value.Value == "" &&
			u.block == reader.block && slices.Index(u.block.Instructions, u.inst) < slices.Index(u.block.Instructions, reader.inst):
			value = u.inst.Operands[0]
		default:
			return ir.Operand{}, nil
		}
		uses = append(uses, u.inst)
	}
	return value, uses
}

// compareInMemory makes o's comparison compare the memory that o was loaded from, or, if that may have been written
// since, a copy of it. opt would split the value that the function loads into its elements, and put the words to compare
// together from them.
func (w *arrayComparer) compareInMemory(o arrayOperand, written bool) {
	load, from := o.load.inst, w.name()
	w.added[load] = append(w.added[load],
		fmt.Sprintf("%s = getelementptr %s, %s, i32 0%s", from, load.Type, load.Operands[0], o.indices))
	if written {
		slot := w.name()
		w.slots = append(w.slots, ir.ParseInstruction(fmt.Sprintf("  %s = alloca %s", slot, o.typ)))
		w.added[load] = append(w.added[load], fmt.Sprintf("call void @%s(ptr %s, ptr %s, i64 %d, i1 false)",
			memcpyIntrinsicName, slot, from, w.sizes[o.comparison.inst]))
		from = slot
	}
	o.comparison.inst.Call.Args[o.arg].Value = from
}

// replace writes what inst, a comparison or a load of what one compares, is compiled to, and reports whether it is one.
func (w *arrayComparer) replace(inst *ir.Instruction) bool {
	if size, ok := w.sizes[inst]; ok {
		w.compare(inst, size)
		return true
	}
	if len(w.added[inst]) == 0 {
		return false
	}
	w.current().Instructions = append(w.current().Instructions, inst)
	for _, line := range w.added[inst] {
		w.emit("%s", line)
	}
	return true
}

// compare writes the comparison of size bytes that inst, a call of memequalCallee, makes.
func (w *arrayComparer) compare(inst *ir.Instruction, size int) {
	end, results, at := w.name(), []string{}, 0
	word := func(at string, width int) {
		x, y := w.load(inst.Call.Args[0].Value, at, width, 1), w.load(inst.Call.Args[1].Value, at, width, 1)
		equal, next := w.name(), w.name()
		w.emit("%s = icmp eq i%d %s, %s", equal, 8*width, x, y)
		w.emit("br i1 %s, label %s, label %s", equal, next, end)
		results = append(results, "[ false, "+blockRef(w.current())+" ]")
		w.start(next)
	}
	if size/8 > maxWords {
		before, loop, offset, next, done, rest := blockRef(w.current()), w.name(), w.name(), w.name(), w.name(), w.name()
		at = size &^ 7
		w.emit("br label %s", loop)
		w.start(loop)
		w.emit("%s = phi i64 [ 0, %s ]", offset, before)
		phi := w.current().Instructions[0]
		word(offset, 8)
		w.emit("%s = add nuw nsw i64 %s, 8", next, offset)
		w.emit("%s = icmp eq i64 %s, %d", done, next, at)
		w.emit("br i1 %s, label %s, label %s", done, rest, loop)
		phi.Operands = append(phi.Operands, ir.Operand{Type: "i64", Value: next})
		phi.Blocks = append(phi.Blocks, blockRef(w.current()))
		w.start(rest)
	}
	for _, width := range []int{8, 4, 2, 1} {
		for ; size-at >= width; at += width {
			word(strconv.Itoa(at), width)
		}
	}
	w.emit("br label %s", end)
	results = append(results, "[ true, "+blockRef(w.current())+" ]")
	w.start(end)
	if inst.SSAName != "" {
		w.emit("%s = phi i1 %s", inst.SSAName, strings.Join(results, ", "))
	}
}
