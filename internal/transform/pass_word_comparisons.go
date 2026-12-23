package transform

import (
	"slices"
	"strconv"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// wordComparisonsModule gives each load that is not known to be aligned, as those of array-comparisons are not, the
// alignment that its address has, and splits each branch on a comparison of words that are not aligned into comparisons
// of parts that are, which stop at the first that differs. llc would load each byte of such a word, and put them together
// with shifts, in more than twice the instructions.
func wordComparisonsModule(m *ir.Module) {
	p, writes := newPlaces(m), newMemoryWrites(m)
	for _, fn := range m.Functions {
		w := &wordSplitter{newBlockWriter(p, fn, "word"), make(map[string]use)}
		w.alignLoads(fn)
		splits := make(map[*ir.Instruction]*wordComparison) // by the branch
		for _, block := range fn.Blocks {
			branch := use{block, terminator(block)}
			c := w.comparisonOf(branch)
			if c != nil && !slices.ContainsFunc(c.loads, func(load use) bool { return writes.between(fn, load, branch) }) {
				splits[branch.inst] = c
			}
		}
		w.rewrite(fn, func(inst *ir.Instruction) bool {
			if c := splits[inst]; c != nil {
				w.split(c)
			}
			return false
		})
	}
}

// wordSplitter writes a function anew with its comparisons of words split.
type wordSplitter struct {
	*blockWriter
	loads map[string]use // those of the function, by the value they define
}

// alignLoads finds the loads of fn, and gives those that are not known to be aligned the alignment their address has.
func (w *wordSplitter) alignLoads(fn *ir.Function) {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.Op != "load" {
				continue
			}
			w.loads[inst.SSAName] = use{block, inst}
			if !isAligned(inst) {
				inst.Align = max(inst.Align, w.address(inst.Operands[0]).alignAt(0))
			}
		}
	}
}

// isAligned reports whether load is as aligned as what it loads is wide, if that is an integer.
func isAligned(load *ir.Instruction) bool {
	return load.Align >= intBits(load.Type)/8
}

// wordComparison is a comparison of two words, one or both of them loaded, that a branch branches on.
type wordComparison struct {
	branch use
	pred   string // eq or ne
	loads  []use
	words  [2]word
	parts  []piece // those of the words that are aligned
}

// word is a constant, or what is loaded from an address.
type word struct {
	from  string // the address, or "" for a constant
	value uint64
}

// comparisonOf returns the comparison that branch, the end of a block, branches on, or nil if it is none of words that
// are not aligned.
func (w *wordSplitter) comparisonOf(branch use) *wordComparison {
	if branch.inst.Op != "br" || len(branch.inst.Operands) == 0 {
		return nil
	}
	cmp := w.defs[branch.inst.Operands[0].Value]
	if cmp == nil || cmp.Op != "icmp" || cmp.Pred != "eq" && cmp.Pred != "ne" {
		return nil
	}
	c := &wordComparison{branch: branch, pred: cmp.Pred}
	for i, operand := range cmp.Operands {
		load, ok := w.loads[operand.Value]
		value, err := strconv.ParseInt(operand.Value, 10, 64)
		switch {
		case ok && len(load.inst.Flags) == 0:
			c.words[i].from = load.inst.Operands[0].Value
			c.loads = append(c.loads, load)
		case err == nil:
			c.words[i].value = uint64(value) //nolint:gosec // the same bits
		default:
			return nil
		}
	}
	if !slices.ContainsFunc(c.loads, func(load use) bool { return !isAligned(load.inst) }) {
		return nil
	}
	from := make([]address, len(c.loads))
	for i, load := range c.loads {
		from[i] = w.address(load.inst.Operands[0])
		from[i].align = load.inst.Align
	}
	c.parts = pieces(intBits(cmp.Operands[0].Type)/8, from...)
	return c
}

// split writes the comparisons of c's parts, the last of which its branch, which follows, then branches on.
func (w *wordSplitter) split(c *wordComparison) {
	branch := c.branch.inst
	differs := branch.Blocks[1]
	if c.pred == "ne" {
		differs = branch.Blocks[0]
	}
	way := [2]string{blockRef(c.branch.block), differs}
	for i, p := range c.parts {
		var values [2]string
		for j, word := range c.words {
			values[j] = strconv.FormatUint(word.value>>(8*p.at)&(1<<(8*p.width)-1), 10)
			if word.from != "" {
				values[j] = w.load(word.from, offset{bytes: p.at}, p.width, p.width)
			}
		}
		result := w.name()
		if i == len(c.parts)-1 {
			w.emit("%s = icmp %s i%d %s, %s", result, c.pred, 8*p.width, values[0], values[1])
			branch.Operands[0].Value = result
			return
		}
		next := w.name()
		w.emit("%s = icmp eq i%d %s, %s", result, 8*p.width, values[0], values[1])
		w.emit("br i1 %s, label %s, label %s", result, next, differs)
		w.exits[way] = append(w.exits[way], blockRef(w.current()))
		w.start(next)
	}
}
