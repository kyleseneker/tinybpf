package transform

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// computeAfterChecks computes anew each address, argument of a call, and limit of another value that fn computes from a
// value it checks, if that is done ahead of the check. opt moves what words[n] adds to an address out of a loop, or ahead
// of a branch, and llc would too, as that has no effects, but the check of n stays, and the verifier learns nothing from it
// about an address that is computed already. The new ones are computed where the branch on the check leads, from a copy of n
// that llc can't see through, which keeps them there. The check is of the copy too: the verifier of Linux 6.6 and older
// learns the bounds of one register, and not those of the others that n is loaded to from the stack.
func computeAfterChecks(fn *ir.Function) {
	c := newCheckedValues(fn)
	type earlyUse struct {
		valueUse
		op *ir.Operand
	}
	var uses []earlyUse
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			for i, op := range boundedOperands(inst) {
				if op == nil {
					continue
				}
				use := earlyUse{valueUse{op.Value, c.usedIn(block, inst, i)}, op}
				if of := c.sourcesOf(op.Value, use.block); of.isEarly {
					uses = append(uses, use)
					for _, source := range of.checked {
						c.copyAtChecks(source, use.block)
					}
				}
			}
		}
	}
	if len(uses) == 0 {
		return
	}
	c.replaceWithCopies(fn)
	for _, use := range uses {
		use.op.Value = c.compute(use.value, use.block)
	}
	c.insertComputed(fn)
}

// boundedOperands returns the operands of inst, with nil in the place of each whose bounds the verifier doesn't need: one
// that is neither an address that inst uses, rather than computes another from, nor an argument of a call, nor compared
// with another value, which may get its bounds from that.
func boundedOperands(inst *ir.Instruction) []*ir.Operand {
	ops := operandsOf(inst)
	areBounded := inst.Call != nil && !isAsm(inst) ||
		inst.Op == "icmp" && inst.Pred != "eq" && inst.Pred != "ne" && inst.Operands[0].Type != "ptr"
	bounded := make([]*ir.Operand, len(ops))
	for i := range ops {
		if areBounded || ops[i].Type == "ptr" && inst.Op != "getelementptr" && inst.Op != "icmp" && !inst.DebugRecord() {
			bounded[i] = &ops[i]
		}
	}
	return bounded
}

// operandsOf returns the operands of inst, or the arguments of the call that it is.
func operandsOf(inst *ir.Instruction) []ir.Operand {
	if inst.Call != nil {
		return inst.Call.Args
	}
	return inst.Operands
}

// checkedValues finds the values that a function checks: those that it compares in the condition of a branch.
type checkedValues struct {
	defs      map[string]*ir.Instruction // as they were before any operand was replaced
	blocks    map[string]*ir.BasicBlock  // those that define the values
	named     map[string]*ir.BasicBlock  // by reference
	entry     *ir.BasicBlock
	succs     map[*ir.BasicBlock][]*ir.BasicBlock
	branches  map[*ir.BasicBlock]*ir.BasicBlock // the blocks whose branches lead to those that checks has
	checks    map[string]*valueCheck
	addresses map[string]bool // those that the function compares or gets from numbers, and what it computes them from
	origins   map[string]map[*ir.BasicBlock]bool
	others    map[*ir.BasicBlock]map[*ir.BasicBlock]bool // those that the entry leads to without each block
	sources   map[valueUse]sources

	n        int                                  // how many new values there are
	copies   []*checkedCopy                       // in the order in which the function has them, for each value
	replaced map[string]*ir.Instruction           // those that defs has, with the operands they now have
	computed map[valueUse]string                  // the new values, by those they replace and where they are computed
	added    map[*ir.BasicBlock][]*ir.Instruction // what computes them, by where a branch leads
}

// valueCheck is a value's type, and the blocks that a branch leads to where a comparison of the value bounds it, and that
// no other block leads to but those of a loop around it.
type valueCheck struct {
	typ  string
	arms []*ir.BasicBlock
}

// valueUse is a value and a block that uses it.
type valueUse struct {
	value string
	block *ir.BasicBlock
}

// checkedCopy is a copy of a value, made at the end of a block that branches on a comparison of it.
type checkedCopy struct {
	valueUse
	name string
}

// sources are the values that a block's use of another is computed from and that are checked on every way to the block.
type sources struct {
	checked []string
	isEarly bool // some of the arithmetic is ahead of a check, or llc may move it there
}

// newCheckedValues returns the checkedValues of fn.
func newCheckedValues(fn *ir.Function) *checkedValues {
	c := &checkedValues{defs: ssaDefs(fn), entry: fn.Blocks[0], blocks: make(map[string]*ir.BasicBlock),
		named: make(map[string]*ir.BasicBlock), succs: make(map[*ir.BasicBlock][]*ir.BasicBlock),
		branches: make(map[*ir.BasicBlock]*ir.BasicBlock), checks: make(map[string]*valueCheck),
		addresses: make(map[string]bool), origins: make(map[string]map[*ir.BasicBlock]bool),
		others: make(map[*ir.BasicBlock]map[*ir.BasicBlock]bool), sources: make(map[valueUse]sources),
		replaced: make(map[string]*ir.Instruction), computed: make(map[valueUse]string),
		added: make(map[*ir.BasicBlock][]*ir.Instruction)}
	preds := predecessors(fn)
	for _, block := range fn.Blocks {
		c.named[blockRef(block)] = block
		for _, from := range preds[block] {
			c.succs[from] = append(c.succs[from], block)
		}
		for _, inst := range block.Instructions {
			if inst.SSAName != "" {
				c.blocks[inst.SSAName] = block
			}
		}
	}
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			switch inst.Op {
			case "icmp":
				c.addAddress(inst.Operands[0].Value, false)
				c.addAddress(inst.Operands[1].Value, false)
			case "inttoptr":
				c.addAddress(inst.Operands[0].Value, true)
			}
		}
		if len(c.succs[block]) < 2 || terminator(block).Op != "br" {
			continue
		}
		for i, ref := range terminator(block).Blocks {
			arm := c.named[ref]
			if !slices.ContainsFunc(preds[arm], func(from *ir.BasicBlock) bool { return from != block && !c.isAfter(from, arm) }) {
				c.branches[arm] = block
				c.addChecks(terminator(block).Operands[0].Value, i == 0, arm)
			}
		}
	}
	return c
}

// addAddress notes v, a value that the function compares or, if isAddress, gets an address from, if it is an address, or
// a number that is one, and what v is computed from. It reports whether v is one. The verifier learns how much of a packet
// a program may read from such a comparison, for the addresses that are computed from the same one.
func (c *checkedValues) addAddress(v string, isAddress bool) bool {
	def := c.defs[v]
	if def == nil || c.addresses[v] {
		return isAddress || c.addresses[v]
	}
	switch def.Op {
	case "getelementptr", "ptrtoint", "inttoptr":
		c.addAddress(def.Operands[0].Value, true)
		isAddress = true
	case "add", "sub", "zext", "freeze":
		for _, op := range def.Operands {
			isAddress = c.addAddress(op.Value, isAddress && c.defs[op.Value] != nil && c.defs[op.Value].Op == "add") || isAddress
		}
	}
	c.addresses[v] = isAddress
	return isAddress
}

// addChecks notes the values that arm, where a branch leads if cond is holds, has bounds of from comparisons.
func (c *checkedValues) addChecks(cond string, holds bool, arm *ir.BasicBlock) {
	def := c.defs[cond]
	if !isCondition(def) {
		return
	}
	areBoth := false // the operands are holds too
	switch def.Op {
	case "freeze":
		areBoth = true
	case "and", "or":
		areBoth = holds == (def.Op == "and")
	case "select": // LLVM writes a && b as select i1 a, i1 b, i1 false, and a || b as select i1 a, i1 true, i1 b
		areBoth = holds && def.Operands[2].Value == "false" || !holds && def.Operands[1].Value == "true"
	case "icmp":
		if unequal := map[bool]string{true: "ne", false: "eq"}[holds]; def.Pred != unequal {
			c.addCheck(def.Operands[0], def.Operands[0].Type, arm)
			c.addCheck(def.Operands[1], def.Operands[0].Type, arm)
		}
	}
	if areBoth {
		for _, op := range def.Operands {
			c.addChecks(op.Value, holds, arm)
		}
	}
}

// addCheck notes that arm has bounds of v, if it is a number of type typ, and no constant.
func (c *checkedValues) addCheck(v ir.Operand, typ string, arm *ir.BasicBlock) {
	if !ir.IsLocal(v.Value) || intBits(typ) == 0 {
		return
	}
	if c.checks[v.Value] == nil {
		c.checks[v.Value] = &valueCheck{typ: typ}
	}
	c.checks[v.Value].arms = append(c.checks[v.Value].arms, arm)
}

// isCondition reports whether def, which may be nil, is a comparison or joins others.
func isCondition(def *ir.Instruction) bool {
	return def != nil && slices.Contains([]string{"icmp", "and", "or", "select", "freeze"}, def.Op)
}

// armsBefore returns the blocks that a branch on v leads to, one of which is block or on every way to it, in that order.
func (c *checkedValues) armsBefore(v string, block *ir.BasicBlock) []*ir.BasicBlock {
	if c.checks[v] == nil {
		return nil
	}
	arms := slices.DeleteFunc(slices.Clone(c.checks[v].arms), func(arm *ir.BasicBlock) bool { return !c.isAfter(block, arm) })
	slices.SortFunc(arms, c.inOrder)
	return arms
}

// inOrder compares two blocks, one of which is on every way to the other, by which comes first.
func (c *checkedValues) inOrder(a, b *ir.BasicBlock) int {
	switch {
	case a == b:
		return 0
	case c.isAfter(b, a):
		return -1
	}
	return 1
}

// isAfter reports whether block is arm, or arm is on every way to it.
func (c *checkedValues) isAfter(block, arm *ir.BasicBlock) bool {
	if block == arm || arm == c.entry {
		return true
	}
	if c.others[arm] == nil {
		c.others[arm] = reachable(c.entry, c.succs, map[*ir.BasicBlock]bool{arm: true})
	}
	return block != c.entry && !c.others[arm][block]
}

// repeatsWith reports whether block is in a loop with arm that computes nothing v depends on, other than by arithmetic,
// which llc moves out of it.
func (c *checkedValues) repeatsWith(block, arm *ir.BasicBlock, v string) bool {
	return reachable(block, c.succs, c.originsOf(v))[arm]
}

// originsOf returns the blocks that define the values v is computed from by arithmetic, or v itself.
func (c *checkedValues) originsOf(v string) map[*ir.BasicBlock]bool {
	if origins, ok := c.origins[v]; ok || c.defs[v] == nil {
		return origins
	}
	def, origins := c.defs[v], make(map[*ir.BasicBlock]bool)
	switch {
	case isArithmetic(def), slices.Contains([]string{"xor", "udiv", "sdiv", "urem", "srem"}, def.Op):
		for _, operand := range def.Values() {
			maps.Copy(origins, c.originsOf(operand))
		}
	default:
		origins[c.blocks[v]] = true
	}
	c.origins[v] = origins
	return origins
}

// sourcesOf returns the sources of v, which block uses.
func (c *checkedValues) sourcesOf(v string, block *ir.BasicBlock) sources {
	use := valueUse{v, block}
	if s, ok := c.sources[use]; ok {
		return s
	}
	var s sources
	if len(c.armsBefore(v, block)) > 0 {
		s.checked = []string{v}
	} else if def := c.defs[v]; def != nil && isArithmetic(def) && !c.addresses[v] {
		for _, operand := range def.Values() {
			of := c.sourcesOf(operand, block)
			s.isEarly = s.isEarly || of.isEarly
			for _, source := range of.checked {
				if !slices.Contains(s.checked, source) {
					s.checked = append(s.checked, source)
				}
			}
		}
		s.isEarly = s.isEarly || slices.ContainsFunc(s.checked, func(source string) bool {
			return slices.ContainsFunc(c.armsBefore(source, block), func(arm *ir.BasicBlock) bool {
				return !c.isAfter(c.blocks[v], arm) || c.repeatsWith(c.blocks[v], arm, source)
			})
		})
	}
	c.sources[use] = s
	return s
}

// isArithmetic reports whether def computes a value whose bounds the verifier learns from those of its operands.
func isArithmetic(def *ir.Instruction) bool {
	switch def.Op {
	case "getelementptr", "zext", "sext", "trunc", "freeze", "add", "sub", "mul", "shl", "lshr", "ashr", "and", "or":
		return true
	}
	return isAsm(def) && !strings.HasPrefix(def.Call.Callee, "asm sideeffect ")
}

// isAsm reports whether inst is inline assembly.
func isAsm(inst *ir.Instruction) bool {
	return inst.Call != nil && strings.HasPrefix(inst.Call.Callee, "asm ")
}

// usedIn returns the block at whose end or in which inst, in block, uses its operand i: a phi uses one where it comes from.
func (c *checkedValues) usedIn(block *ir.BasicBlock, inst *ir.Instruction, i int) *ir.BasicBlock {
	if inst.Op == "phi" {
		return c.named[inst.Blocks[i]]
	}
	return block
}

// copyAtChecks notes that v is to be copied at each check of it before block.
func (c *checkedValues) copyAtChecks(v string, block *ir.BasicBlock) {
	for _, arm := range c.armsBefore(v, block) {
		at := valueUse{v, c.branches[arm]}
		if !slices.ContainsFunc(c.copies, func(made *checkedCopy) bool { return made.valueUse == at }) {
			c.copies = append(c.copies, &checkedCopy{at, c.name()})
		}
	}
}

// name returns a new name for a local value.
func (c *checkedValues) name() string {
	c.n++
	return fmt.Sprintf("%%checked.%d", c.n-1)
}

// current returns the last copy of v before block, or, if atEnd, before its end, or v if there is none.
func (c *checkedValues) current(v string, block *ir.BasicBlock, atEnd bool) string {
	var last *checkedCopy
	for _, made := range c.copies {
		if made.value == v && c.isAfter(block, made.block) && (atEnd || block != made.block) &&
			(last == nil || c.inOrder(last.block, made.block) < 0) {
			last = made
		}
	}
	if last == nil {
		return v
	}
	return last.name
}

// replaceWithCopies makes the copies that copyAtChecks notes, and makes each check, and what follows it, use them.
func (c *checkedValues) replaceWithCopies(fn *ir.Function) {
	isCopied := make(map[string]bool)
	for _, made := range c.copies {
		isCopied[made.value] = true
	}
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.DebugRecord() || !slices.ContainsFunc(inst.Values(), func(v string) bool { return isCopied[v] }) {
				continue
			}
			c.keep(inst)
			ops := operandsOf(inst)
			for i := range ops {
				if isCopied[ops[i].Value] {
					ops[i].Value = c.current(ops[i].Value, c.usedIn(block, inst, i), inst.Op == "phi")
				}
			}
		}
	}
	checks := make(map[*ir.BasicBlock]bool)
	for _, made := range c.copies {
		typ, end := c.checks[made.value].typ, terminator(made.block)
		made.block.Instructions = slices.Insert(made.block.Instructions, len(made.block.Instructions)-1,
			ir.ParseInstruction(fmt.Sprintf(`  %s = call %s asm sideeffect "", "=r,0"(%s %s) nounwind%s`, made.name, typ, typ,
				c.current(made.value, made.block, false), dbgAttachment(end))))
		checks[made.block] = true
	}
	for _, block := range fn.Blocks {
		if checks[block] {
			end := terminator(block)
			end.Operands[0].Value = c.condition(end.Operands[0].Value, block)
		}
	}
}

// keep keeps inst as it is in defs, for its operands to be replaced.
func (c *checkedValues) keep(inst *ir.Instruction) {
	if inst.SSAName != "" && c.replaced[inst.SSAName] == nil {
		c.defs[inst.SSAName] = ir.ParseInstruction("  " + inst.String())
		c.replaced[inst.SSAName] = inst
	}
}

// condition writes cond, the condition of block's branch, anew at its end, with the copies that are made there, and
// returns it.
func (c *checkedValues) condition(cond string, block *ir.BasicBlock) string {
	if !isCondition(c.defs[cond]) {
		return c.current(cond, block, true)
	}
	inst := ir.ParseInstruction("  " + c.defs[cond].String())
	for i, op := range inst.Operands {
		if inst.Op == "icmp" {
			inst.Operands[i].Value = c.current(op.Value, block, true)
		} else {
			inst.Operands[i].Value = c.condition(op.Value, block)
		}
	}
	inst.SSAName = c.name()
	block.Instructions = slices.Insert(block.Instructions, len(block.Instructions)-1, inst)
	return inst.SSAName
}

// compute returns the value that block is to use for v, computed after the checks of v's sources.
func (c *checkedValues) compute(v string, block *ir.BasicBlock) string {
	of := c.sourcesOf(v, block)
	if len(of.checked) == 0 || of.checked[0] == v {
		return c.current(v, block, false)
	}
	var arms []*ir.BasicBlock // where the last check of each source leads
	for _, source := range of.checked {
		before := c.armsBefore(source, block)
		arms = append(arms, before[len(before)-1])
	}
	at := slices.MaxFunc(arms, c.inOrder)
	isAfter := c.isAfter(c.blocks[v], at) // and so are all of its uses
	if isAfter {
		at = c.blocks[v]
	}
	use := valueUse{v, at}
	if c.computed[use] != "" {
		return c.computed[use]
	}
	if isAfter {
		c.computed[use] = v
		c.keep(c.defs[v])
		for _, operand := range c.defs[v].Values() {
			c.replaced[v].ReplaceValue(operand, c.compute(operand, at))
		}
		return v
	}
	inst := ir.ParseInstruction("  " + c.defs[v].String())
	for _, operand := range c.defs[v].Values() {
		inst.ReplaceValue(operand, c.compute(operand, at))
	}
	inst.SSAName = c.name()
	c.computed[use] = inst.SSAName
	c.added[at] = append(c.added[at], inst)
	return inst.SSAName
}

// insertComputed inserts what compute has written, where the branches lead.
func (c *checkedValues) insertComputed(fn *ir.Function) {
	preds := predecessors(fn)
	for _, arm := range slices.Clone(fn.Blocks) {
		switch insts := c.added[arm]; {
		case len(insts) == 0:
		case len(preds[arm]) == 1:
			at := slices.IndexFunc(arm.Instructions, func(inst *ir.Instruction) bool { return inst.Op != "phi" })
			arm.Instructions = slices.Insert(arm.Instructions, at, insts...)
		default: // arm starts a loop
			insertBetween(fn, c.branches[arm], arm, insts, dbgAttachment(terminator(c.branches[arm])))
		}
	}
}
