package transform

import (
	"fmt"
	"slices"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// allocSite records the location and parameters of a runtime.alloc call to replace.
type allocSite struct {
	blockIdx int
	instIdx  int
	varName  string
	size     string
	align    int
}

// defaultAllocAlign is the alignment of an alloca whose runtime.alloc call gives none: BPF's largest access size, as
// the verifier rejects misaligned stack accesses.
const defaultAllocAlign = 8

// The runtime functions TinyGo's new, make, and composite literals call to allocate: allocCallee, and zeroAllocCallee
// for a size of zero.
const (
	allocCallee     = "runtime.alloc"
	zeroAllocCallee = "runtime.alloc_zero"
)

// zeroSizedPointer is what zeroAllocCallee returns: a pointer that is not nil, as Go's new of a type of size zero
// gives, and that nothing reads through.
const zeroSizedPointer = "inttoptr (i64 16 to ptr)"

// unrollArgs are the arguments with which opt inlines the functions that inlineCalls marks, and unrolls the loops that
// markUnroll marks, and no others: fully, if LLVM knows how many passes they make, or at most, up to 512, as many as a
// BPF stack has bytes. sroa and gvn first find the values of variables in memory: those that hold addresses, for
// keptAllocations, and those that count a loop's passes. sccp then removes the loop's last, partial pass.
var unrollArgs = []string{
	"-passes=always-inline,function(sroa,gvn,loop-unroll<no-partial;no-peeling;no-runtime;no-upperbound>,sccp)",
	"-pragma-unroll-full-max-iterations=512",
	"-unroll-max-upperbound=512",
	// The sizes up to which LLVM would unroll other loops, or these in part. 0 would turn off all unrolling.
	"-unroll-threshold=1",
	"-pragma-unroll-threshold=1",
	"-unroll-partial-threshold=1",
}

// replaceAllocModule converts runtime.alloc calls to stack allocas zeroed by memset, and gives runtime.alloc_zero
// calls' results the pointer the runtime function returns. The passes of a loop share an alloca, so a loop that still
// uses what a pass allocated after a later one allocates, such as ps[i] = &point{}, is unrolled first, so that each
// pass has its own. It fails for one LLVM cannot unroll, as BPF has no heap.
func replaceAllocModule(m *ir.Module, opt func(string, ...string) (string, error)) error {
	for last := ""; ; {
		flows := newPointerFlows(m)
		kept := make(map[*ir.Function]objectSet)
		for _, fn := range m.Functions {
			allocs := flows.keptAllocations(fn, nil)
			if len(allocs) == 0 {
				continue
			}
			kept[fn] = allocs
			if last != "" { // opt may show that fn keeps none of them, before it unrolls anything
				unrollLoops(m, flows, fn, allocs)
			}
		}
		if err := replaceAllocs(m, kept); err != nil || len(kept) == 0 {
			return err
		}
		text := ir.Serialize(m)
		if text == last { // opt unrolled none of them
			return keptErrors(m, kept)
		}
		last = text
		if err := optModule(m, opt, unrollArgs...); err != nil {
			return err
		}
	}
}

// unrollLoops marks, for opt to unroll, the loops of fn whose passes each need memory of their own for one of allocs,
// allocations of fn, whose pointers flows follow.
func unrollLoops(m *ir.Module, flows *pointerFlows, fn *ir.Function, allocs objectSet) {
	var unroll []loop
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if allocs[inst.SSAName] {
				unroll = append(unroll, flows.keepingLoops(fn, inst.SSAName, loopsAround(fn, block))...)
			}
		}
	}
	for _, l := range unroll {
		markUnroll(m, l)
	}
	inlineCalls(m, fn, unroll)
}

// inlineCalls marks alwaysinline each function that a loop of loops, loops of fn, a function of m, calls, and that nothing
// else uses: LLVM leaves a loop that calls one as it is, as it expects to inline the function.
func inlineCalls(m *ir.Module, fn *ir.Function, loops []loop) {
	callees, users, noInline := m.FunctionsByName(), functionUsers(m), noInlineAttrRefs(m)
	for _, block := range fn.Blocks {
		isInLoop := slices.ContainsFunc(loopsAround(fn, block), func(l loop) bool {
			return slices.ContainsFunc(loops, func(unrolled loop) bool { return unrolled.header == l.header })
		})
		for _, inst := range block.Instructions {
			callee := callees[inst.CalleeName()]
			if isInLoop && callee != nil && hasLocalLinkage(callee) && !isNoInline(callee, noInline) &&
				len(users[callee.Name]) == 1 && users[callee.Name][fn] == 1 {
				markAlwaysInline(callee)
			}
		}
	}
}

// loopAttachment is the key of the metadata that tells LLVM's passes what to do with a loop, attached to the branches
// back to its header.
const loopAttachment = "llvm.loop"

// markUnroll marks l, a loop of a function of m, unless it is marked, for LLVM to unroll fully: as clang does for
// #pragma unroll(full), or, if only the most passes it makes are known, for #pragma unroll(enable).
func markUnroll(m *ir.Module, l loop) {
	if terminator(l.latches[0]).Metadata.Get(loopAttachment) != "" {
		return
	}
	full, enable := m.AddMetadata(`!{!"llvm.loop.unroll.full"}`), m.AddMetadata(`!{!"llvm.loop.unroll.enable"}`)
	node := m.Meta(m.AddMetadata("distinct !{null, " + full + ", " + enable + "}"))
	node.Tuple[0] = node.Ref() // a loop's metadata names itself, which tells it from other loops'
	for _, latch := range l.latches {
		branch := terminator(latch)
		branch.Metadata = append(branch.Metadata, ir.MetaAttach{Key: loopAttachment, Value: node.Ref()})
	}
}

// keptErrors returns an error for each allocation in kept, by function, which is in a loop opt did not unroll: one for
// all its copies if opt unrolled a loop around that one.
func keptErrors(m *ir.Module, kept map[*ir.Function]objectSet) error {
	var errs []error
	seen := make(map[string]bool)
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if !kept[fn][inst.SSAName] {
					continue
				}
				err := fmt.Errorf("function %s uses memory that an earlier pass of a loop allocated, which the passes "+
					"share%s", fn.Name, goLine(sourceLoc(m, inst)))
				if !seen[err.Error()] {
					seen[err.Error()] = true
					errs = append(errs, err)
				}
			}
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, "BPF has no heap, so each pass of a loop gets its own &v only if the "+
		"loop can be unrolled: if it has a constant bound, of at most 512 passes, as for i := 0; i < 8; i++ has; in "+
		"another loop, keep a copy of v, not its address")
}

// replaceAllocs replaces the calls of the runtime's allocators in m's functions, but those of kept, by function.
func replaceAllocs(m *ir.Module, kept map[*ir.Function]objectSet) error {
	needMemset := false
	var errs []error

	for _, fn := range m.Functions {
		replaceZeroAllocs(fn)
		sites := collectAllocSites(fn, kept[fn], &errs)
		if len(sites) == 0 {
			continue
		}
		needMemset = true
		applyAllocReplacements(fn, sites)
	}

	if err := fail.WrapErrors(diag.StageTransform, errs,
		fail.BugHint); err != nil {
		return err
	}

	if needMemset {
		m.AddDeclaration(memsetDecl)
	}
	return nil
}

// isAllocCall reports whether inst calls allocCallee or zeroAllocCallee.
func isAllocCall(inst *ir.Instruction) bool {
	name := inst.CalleeName()
	return name == allocCallee || name == zeroAllocCallee
}

// constantAllocSize returns the size that inst, a call isAllocCall reports, allocates, and whether it is a constant,
// as an alloca's must be.
func constantAllocSize(inst *ir.Instruction) (string, bool) {
	arg := inst.Call.Arg(0)
	return arg.Value, arg.Type == "i64" && ir.IsDecimal(arg.Value)
}

// replaceZeroAllocs replaces each call of zeroAllocCallee in fn with a zero-offset getelementptr of zeroSizedPointer,
// which defines the call's name where the call was, as an alloc call's alloca does, and removes a call whose result
// is unused.
func replaceZeroAllocs(fn *ir.Function) {
	for _, block := range fn.Blocks {
		kept := block.Instructions[:0]
		for _, inst := range block.Instructions {
			switch {
			case inst.CalleeName() != zeroAllocCallee:
			case inst.SSAName == "":
				continue
			default:
				inst = ir.ParseInstruction(fmt.Sprintf("  %s = getelementptr i8, ptr %s, i64 0%s", inst.SSAName,
					zeroSizedPointer, dbgAttachment(inst)))
			}
			kept = append(kept, inst)
		}
		block.Instructions = kept
	}
}

// collectAllocSites finds all runtime.alloc call sites in a function but those of kept, and reports unparseable
// references as errors.
func collectAllocSites(fn *ir.Function, kept objectSet, errs *[]error) []allocSite {
	var sites []allocSite
	for bi, block := range fn.Blocks {
		for ii, inst := range block.Instructions {
			if site, err := tryParseAllocSite(inst, bi, ii); err != nil {
				*errs = append(*errs, err)
			} else if site != nil && !kept[site.varName] {
				sites = append(sites, *site)
			}
		}
	}
	return sites
}

// tryParseAllocSite checks whether inst is a runtime.alloc call and extracts
// the alloc site parameters. Returns (nil, nil) for non-alloc instructions.
func tryParseAllocSite(inst *ir.Instruction, bi, ii int) (*allocSite, error) {
	allocErr := func() error {
		return fmt.Errorf("line references @runtime.alloc but does not match expected call pattern: %s",
			inst)
	}
	if inst.CalleeName() != allocCallee {
		return nil, nil
	}
	// An alloca's size is a constant; the unsupported pass reports an allocation of a size known only at run time.
	size, ok := constantAllocSize(inst)
	if !ok || inst.SSAName == "" {
		return nil, allocErr()
	}
	align := ir.Align(inst.Call.RetAttrs)
	if align == 0 {
		align = defaultAllocAlign
	}
	return &allocSite{blockIdx: bi, instIdx: ii, varName: inst.SSAName, size: size, align: align}, nil
}

// applyAllocReplacements replaces each alloc call with an alloca at the top of the entry block, with the alignment
// the call gives its result, which a memset zeroes where the call was. The alloca gets a new name, and a zero-offset
// GEP of it defines the call's own name where the call was, since LLVM requires unnamed values, such as %5, to be
// numbered in the order they are defined; opt folds the GEP away.
func applyAllocReplacements(fn *ir.Function, sites []allocSite) {
	at := make(map[[2]int]int, len(sites))
	allocas := make([]*ir.Instruction, len(sites))
	names := allocaNames(fn, len(sites))
	for j, a := range sites {
		at[[2]int{a.blockIdx, a.instIdx}] = j
		allocas[j] = ir.ParseInstruction(fmt.Sprintf("  %s = alloca [%s x i8], align %d", names[j], a.size, a.align))
	}
	for bi, block := range fn.Blocks {
		insts := make([]*ir.Instruction, 0, len(block.Instructions))
		for ii, inst := range block.Instructions {
			j, ok := at[[2]int{bi, ii}]
			if !ok {
				insts = append(insts, inst)
				continue
			}
			a := sites[j]
			def := ir.ParseInstruction(fmt.Sprintf("  %s = getelementptr inbounds i8, ptr %s, i64 0", a.varName, names[j]))
			memset := ir.ParseInstruction(fmt.Sprintf("  call void %s(ptr align %d %s, i8 0, i64 %s, i1 false)%s",
				ir.Ref(memsetIntrinsicName), a.align, names[j], a.size, dbgAttachment(inst)))
			insts = append(insts, def, memset)
		}
		block.Instructions = insts
	}
	fn.Blocks[0].Instructions = append(allocas, fn.Blocks[0].Instructions...)
}

// allocaNames returns n names for allocas that replace alloc calls of fn, which none of its values has.
func allocaNames(fn *ir.Function, n int) []string {
	defs := ssaDefs(fn)
	var names []string
	for i := 0; len(names) < n; i++ {
		if name := fmt.Sprintf("%%tinybpf.alloca.%d", i); defs[name] == nil {
			names = append(names, name)
		}
	}
	return names
}
