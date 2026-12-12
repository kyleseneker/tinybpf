package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/diag"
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

// bugHint is the hint for an error that tinybpf, not the program, causes: IR that does not have the shape a pass
// expects.
const bugHint = "this is a tinybpf bug; please report it with the Go source"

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

// replaceAllocModule converts runtime.alloc calls to stack allocas zeroed by memset, and gives runtime.alloc_zero
// calls' results the pointer the runtime function returns.
func replaceAllocModule(m *ir.Module) error {
	needMemset := false
	var errs []error

	for _, fn := range m.Functions {
		replaceZeroAllocs(fn)
		sites := collectAllocSites(fn, &errs)
		if len(sites) == 0 {
			continue
		}
		needMemset = true
		applyAllocReplacements(fn, sites)
	}

	if err := diag.WrapErrors(diag.StageTransform, "replace-alloc", errs,
		bugHint); err != nil {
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
	return arg.Value, arg.Type == "i64" && isDecimal(arg.Value)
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

// collectAllocSites finds all runtime.alloc call sites in a function and reports
// unparseable references as errors.
func collectAllocSites(fn *ir.Function, errs *[]error) []allocSite {
	var sites []allocSite
	for bi, block := range fn.Blocks {
		for ii, inst := range block.Instructions {
			if site, err := tryParseAllocSite(inst, bi, ii); err != nil {
				*errs = append(*errs, err)
			} else if site != nil {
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
	for j, a := range sites {
		at[[2]int{a.blockIdx, a.instIdx}] = j
		allocas[j] = ir.ParseInstruction(fmt.Sprintf("  %s = alloca [%s x i8], align %d", allocaName(j), a.size, a.align))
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
			def := ir.ParseInstruction(fmt.Sprintf("  %s = getelementptr inbounds i8, ptr %s, i64 0", a.varName, allocaName(j)))
			memset := ir.ParseInstruction(fmt.Sprintf("  call void %s(ptr align %d %s, i8 0, i64 %s, i1 false)%s",
				ir.Ref(memsetIntrinsicName), a.align, allocaName(j), a.size, dbgAttachment(inst)))
			insts = append(insts, def, memset)
		}
		block.Instructions = insts
	}
	fn.Blocks[0].Instructions = append(allocas, fn.Blocks[0].Instructions...)
}

// allocaName returns the name of the alloca that replaces a function's j-th alloc call.
func allocaName(j int) string {
	return fmt.Sprintf("%%tinybpf.alloca.%d", j)
}
