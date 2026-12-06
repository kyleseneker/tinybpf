package transform

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// addressArithmeticModule rewrites the uintptr arithmetic of each function that computes an address, such as a
// packet's data plus an offset, into pointer arithmetic: getelementptrs from a pointer, and comparisons of pointers,
// as clang compiles C's. Go has no ordered comparisons of pointers, so a Go program checks a packet access with
// uintptrs, which LLVM optimizes as integers where it would keep pointers: it folds data+i+1 > end into data+i >= end
// and computes the address it compares apart from the one it loads. The verifier, which learns how much of a packet a
// pointer can read only from comparing that pointer plus a constant to the packet's end, then rejects the load.
func addressArithmeticModule(m *ir.Module) error {
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		insts := addrInsts(fn)
		addrs := addressValues(insts)
		if len(addrs) == 0 {
			continue
		}
		rewriteAddresses(fn, insts, addrs)
		fn.Modified = true
	}
	return nil
}

// addrInst is an instruction of a form addressArithmeticModule reads: an add or sub of i64s, an inttoptr of an i64,
// a ptrtoint to an i64, an unsigned comparison of i64s, or a phi of i64s.
type addrInst struct {
	name     string   // the value it defines
	op       string   // "add", "sub", "inttoptr", "ptrtoint", "icmp", or "phi"
	pred     string   // the comparison's predicate
	x, y     string   // the operands of an add, sub, or comparison; the operand of a cast in x
	incoming []string // the phi's values
}

// unsignedPredicates are the predicates of the comparisons of addresses addressArithmeticModule rewrites, those of
// uintptrs.
var unsignedPredicates = map[string]bool{"ult": true, "ule": true, "ugt": true, "uge": true}

// parseAddrInst parses inst into an addrInst, and reports whether it is of a form addrInst holds with operands that
// are values or integers.
func parseAddrInst(inst *ir.Instruction) (addrInst, bool) {
	body, ok := instBody(inst)
	if !ok {
		return addrInst{}, false
	}
	op, rest, _ := strings.Cut(body, " ")
	d := addrInst{name: inst.SSAName, op: op}
	switch op {
	case "add", "sub":
		d.x, d.y, ok = twoOperands(strings.TrimPrefix(strings.TrimPrefix(rest, "nuw "), "nsw "), "i64 ")
	case "icmp":
		d.pred, rest, _ = strings.Cut(rest, " ")
		d.x, d.y, ok = twoOperands(rest, "i64 ")
		ok = ok && unsignedPredicates[d.pred]
	case "inttoptr":
		d.x, ok = castOperand(rest, "i64 ", " to ptr")
		ok = ok && isValue(d.x)
	case "ptrtoint":
		d.x, ok = castOperand(rest, "ptr ", " to i64")
		ok = ok && (isValue(d.x) || strings.HasPrefix(d.x, "@"))
	case "phi":
		d.incoming, ok = phiIncoming(rest)
	default:
		ok = false
	}
	if !ok {
		return addrInst{}, false
	}
	return d, true
}

// instBody returns what inst assigns, without its metadata attachments, and reports whether it is an assignment.
func instBody(inst *ir.Instruction) (string, bool) {
	if inst.SSAName == "" {
		return "", false
	}
	_, body, ok := strings.Cut(strings.TrimSpace(inst.Raw), " = ")
	if i := strings.Index(body, ", !"); i >= 0 {
		body = body[:i]
	}
	return body, ok
}

// twoOperands returns the two operands of s, which is typ and then two values or integers, such as "i64 %a, 8".
func twoOperands(s, typ string) (string, string, bool) {
	s, ok := strings.CutPrefix(s, typ)
	if !ok {
		return "", "", false
	}
	ops := splitAggregate(s)
	if len(ops) != 2 || !isOperand(ops[0]) || !isOperand(ops[1]) {
		return "", "", false
	}
	return ops[0], ops[1], true
}

// castOperand returns the operand of a cast, s being typ, the operand, and suffix, such as "i64 %a to ptr".
func castOperand(s, typ, suffix string) (string, bool) {
	s, ok := strings.CutPrefix(s, typ)
	if !ok {
		return "", false
	}
	return strings.CutSuffix(s, suffix)
}

// phiIncoming returns the values of a phi of i64s, s being its type and incoming pairs, such as
// "i64 [ %a, %entry ], [ 0, %loop ]".
func phiIncoming(s string) ([]string, bool) {
	s, ok := strings.CutPrefix(s, "i64 ")
	if !ok {
		return nil, false
	}
	var values []string
	for _, pair := range splitAggregate(s) {
		value, _, _ := strings.Cut(strings.Trim(pair, "[] "), ",")
		values = append(values, strings.TrimSpace(value))
	}
	return values, len(values) > 0
}

// isValue reports whether s names a local value, such as %5, %data, or %"a.b".
func isValue(s string) bool {
	return len(s) > 1 && s[0] == '%' && !strings.ContainsAny(s, " ,") || strings.HasPrefix(s, `%"`) && strings.HasSuffix(s, `"`)
}

// isOperand reports whether s is a local value or an integer.
func isOperand(s string) bool {
	if isValue(s) {
		return true
	}
	_, err := strconv.ParseInt(s, 10, 64)
	return err == nil
}

// addrInsts returns the instructions of fn that addressArithmeticModule reads, in order.
func addrInsts(fn *ir.Function) []addrInst {
	var insts []addrInst
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if d, ok := parseAddrInst(inst); ok {
				insts = append(insts, d)
			}
		}
	}
	return insts
}

// addressValues returns the i64 values of insts that hold addresses: those converted to pointers, and those spread
// finds from them. It visits insts in order, so the base of an add of two values neither otherwise known as an
// address is the same each time: the first.
func addressValues(insts []addrInst) map[string]bool {
	addrs := map[string]bool{}
	for _, d := range insts {
		if d.op == "inttoptr" {
			addrs[d.x] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for _, d := range insts {
			for _, v := range d.spread(addrs) {
				if isValue(v) && !addrs[v] {
					addrs[v] = true
					changed = true
				}
			}
		}
	}
	return addrs
}

// spread returns the values d shows hold addresses, given addrs: the base and the result of an add or sub of an
// address, or of one that computes an address; the operands of a comparison with an address; and a phi of an address
// and each of its values.
func (d addrInst) spread(addrs map[string]bool) []string {
	switch d.op {
	case "add", "sub":
		if base, _, ok := d.base(addrs); ok && (addrs[d.name] || addrs[base]) {
			return []string{base, d.name}
		}
	case "icmp":
		if addrs[d.x] || addrs[d.y] {
			return []string{d.x, d.y}
		}
	case "phi":
		if addrs[d.name] || slices.ContainsFunc(d.incoming, func(v string) bool { return addrs[v] }) {
			return append([]string{d.name}, d.incoming...)
		}
	}
	return nil
}

// base returns the address an add or sub of d offsets and the offset: the operand in addrs, or the first if both or
// neither are, and the other operand, negated for a sub. A sub of a value is no offset, so it reports false for one.
func (d addrInst) base(addrs map[string]bool) (string, string, bool) {
	switch {
	case d.op == "sub":
		n, err := strconv.ParseInt(d.y, 10, 64)
		if err != nil || !isValue(d.x) {
			return "", "", false
		}
		return d.x, strconv.FormatInt(-n, 10), true
	case d.op != "add":
		return "", "", false
	case isValue(d.x) && (addrs[d.x] || !addrs[d.y]):
		return d.x, d.y, true
	case isValue(d.y):
		return d.y, d.x, true
	}
	return "", "", false
}

// addrRewriter rewrites the address arithmetic of a function.
type addrRewriter struct {
	fn    *ir.Function
	insts map[string]addrInst // the instructions addressArithmeticModule reads, by the value each defines
	addrs map[string]bool     // the values that hold addresses
	ptrs  map[string]string   // the pointer to each address named so far
	taken map[string]bool     // the names of the function's values and blocks
}

// rewriteAddresses rewrites fn's address arithmetic, the adds and subs of insts that compute addrs, into
// getelementptrs, and its comparisons of addrs and conversions of them to pointers into those of pointers. Every other
// address, such as a parameter, a load, or a phi, it converts to a pointer once, after it is defined. Each value it
// rewrites stays defined, so its other uses, and the numbering of unnamed values, are as before.
func rewriteAddresses(fn *ir.Function, insts []addrInst, addrs map[string]bool) {
	r := &addrRewriter{
		fn: fn, insts: make(map[string]addrInst, len(insts)), addrs: addrs, ptrs: map[string]string{}, taken: localNames(fn),
	}
	for _, d := range insts {
		r.insts[d.name] = d
	}
	for i, block := range fn.Blocks {
		var out, afterPhis []*ir.Instruction
		if i == 0 {
			out = r.paramPointers()
		}
		for _, inst := range block.Instructions {
			if afterPhis != nil && !strings.Contains(inst.Raw, " = phi ") {
				out = append(out, afterPhis...)
				afterPhis = nil
			}
			rewritten, conv := r.rewrite(inst)
			out = append(out, rewritten...)
			if conv != nil {
				afterPhis = append(afterPhis, conv)
			}
		}
		out = append(out, afterPhis...)
		block.Instructions = out
	}
}

// paramPointers returns the conversions to pointers of the function's parameters that hold addresses, for the start
// of its entry block.
func (r *addrRewriter) paramPointers() []*ir.Instruction {
	var convs []*ir.Instruction
	for _, param := range r.fn.ParamList() {
		fields := strings.Fields(param)
		if len(fields) < 2 || fields[0] != "i64" || !r.addrs[fields[len(fields)-1]] {
			continue
		}
		v := fields[len(fields)-1]
		convs = append(convs, newInst(r.ptr(v), "inttoptr i64 "+v+" to ptr", ""))
	}
	return convs
}

// rewrite returns the instructions that replace inst, and the conversion of the address a phi defines to a pointer,
// which goes after the block's phis.
func (r *addrRewriter) rewrite(inst *ir.Instruction) ([]*ir.Instruction, *ir.Instruction) {
	if r.addrs[inst.SSAName] {
		return r.rewriteAddress(inst)
	}
	d := r.insts[inst.SSAName]
	switch {
	case d.op == "inttoptr" && r.addrs[d.x]:
		body := fmt.Sprintf("getelementptr i8, ptr %s, i64 0", r.ptr(d.x))
		return []*ir.Instruction{newInst(d.name, body, dbgAttachment(inst))}, nil
	case d.op == "icmp" && r.addrs[d.x] && r.addrs[d.y]:
		body := fmt.Sprintf("icmp %s ptr %s, %s", d.pred, r.ptr(d.x), r.ptr(d.y))
		return []*ir.Instruction{newInst(d.name, body, dbgAttachment(inst))}, nil
	}
	return []*ir.Instruction{inst}, nil
}

// rewriteAddress returns the instructions that replace inst, which defines an address: for an offset of an address,
// a getelementptr from its pointer and the pointer's conversion back; for another address, inst and its conversion to
// a pointer, unless inst is a ptrtoint, whose operand is the pointer. A phi's conversion is the second result.
func (r *addrRewriter) rewriteAddress(inst *ir.Instruction) ([]*ir.Instruction, *ir.Instruction) {
	d := r.insts[inst.SSAName]
	dbg := dbgAttachment(inst)
	if base, offset, ok := d.base(r.addrs); ok && r.addrs[base] {
		p := r.ptr(d.name)
		return []*ir.Instruction{
			newInst(p, fmt.Sprintf("getelementptr i8, ptr %s, i64 %s", r.ptr(base), offset), dbg),
			newInst(d.name, "ptrtoint ptr "+p+" to i64", dbg),
		}, nil
	}
	if d.op == "ptrtoint" {
		return []*ir.Instruction{inst}, nil
	}
	conv := newInst(r.ptr(inst.SSAName), "inttoptr i64 "+inst.SSAName+" to ptr", dbg)
	if strings.Contains(inst.Raw, " = phi ") {
		return []*ir.Instruction{inst}, conv
	}
	return []*ir.Instruction{inst, conv}, nil
}

// ptr returns the name of the pointer to the address v: the pointer a ptrtoint defining v converts, or a new name.
func (r *addrRewriter) ptr(v string) string {
	if p, ok := r.ptrs[v]; ok {
		return p
	}
	p := r.insts[v].x
	if r.insts[v].op != "ptrtoint" {
		p = pointerName(v, r.taken)
	}
	r.ptrs[v] = p
	return p
}

// newInst returns an instruction defining name as body, with the debug location attachment dbg, such as ", !dbg !5".
func newInst(name, body, dbg string) *ir.Instruction {
	return &ir.Instruction{SSAName: name, Kind: ir.InstOther, Raw: "  " + name + " = " + body + dbg, Modified: true}
}

// dbgAttachment returns inst's debug location as an attachment to append to an instruction, or "" if it has none.
func dbgAttachment(inst *ir.Instruction) string {
	for _, ma := range inst.Metadata {
		if ma.Key == "dbg" {
			return ", !dbg " + ma.Value
		}
	}
	return ""
}

// localNames returns the names of fn's parameters, values, and blocks, which share a namespace.
func localNames(fn *ir.Function) map[string]bool {
	names := map[string]bool{}
	for _, param := range fn.ParamList() {
		if fields := strings.Fields(param); len(fields) > 0 {
			names[fields[len(fields)-1]] = true
		}
	}
	for _, block := range fn.Blocks {
		names["%"+block.Label] = true
		for _, inst := range block.Instructions {
			if inst.SSAName != "" {
				names[inst.SSAName] = true
			}
		}
	}
	return names
}

// pointerName returns a name for the pointer to the address v, such as %ptr.5 for %5, that is not in taken, and adds
// it to taken.
func pointerName(v string, taken map[string]bool) string {
	quoted := strings.HasPrefix(v, `%"`)
	base := strings.Trim(strings.TrimPrefix(v, "%"), `"`)
	for n := 0; ; n++ {
		name := "ptr." + base
		if n > 0 {
			name += "." + strconv.Itoa(n)
		}
		if quoted {
			name = `"` + name + `"`
		}
		name = "%" + name
		if !taken[name] {
			taken[name] = true
			return name
		}
	}
}
