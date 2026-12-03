package transform

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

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

// reRetAlign matches the alignment attribute of a call's return value, such as "align 8 ptr".
var reRetAlign = regexp.MustCompile(`\balign (\d+)\b`)

// replaceAllocModule converts runtime.alloc calls to stack allocas zeroed by memset.
func replaceAllocModule(m *ir.Module) error {
	needMemset := false
	var errs []error

	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)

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

	if needMemset && !hasMemsetDecl(m) {
		insertMemsetDeclInModule(m)
	}
	return nil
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
			strings.TrimSpace(inst.Raw))
	}
	if inst.Kind == ir.InstOther && strings.Contains(inst.Raw, "@runtime.alloc") {
		return nil, allocErr()
	}
	if inst.Kind != ir.InstCall || inst.Call == nil || inst.Call.Callee != "@runtime.alloc" {
		return nil, nil
	}
	firstArg := firstCommaArg(inst.Call.Args)
	parts := strings.Fields(firstArg)
	// An alloca's size is a constant; the unsupported pass reports an allocation of a size known only at run time.
	if len(parts) < 2 || parts[0] != "i64" || !isDecimal(parts[1]) || inst.SSAName == "" {
		return nil, allocErr()
	}
	align := defaultAllocAlign
	if m := reRetAlign.FindStringSubmatch(inst.Call.RetType); m != nil {
		align, _ = strconv.Atoi(m[1])
	}
	return &allocSite{blockIdx: bi, instIdx: ii, varName: inst.SSAName, size: parts[1], align: align}, nil
}

// applyAllocReplacements replaces each alloc call with an alloca at the top of the entry block, with the alignment
// the call gives its result, which a memset zeroes where the call was. The alloca gets a new name, and a zero-offset
// GEP of it defines the call's own name where the call was, since LLVM requires unnamed values, such as %5, to be
// numbered in the order they are defined; opt folds the GEP away.
func applyAllocReplacements(fn *ir.Function, sites []allocSite) {
	fn.Modified = true
	at := make(map[[2]int]int, len(sites))
	allocas := make([]*ir.Instruction, len(sites))
	for j, a := range sites {
		at[[2]int{a.blockIdx, a.instIdx}] = j
		allocas[j] = &ir.Instruction{
			SSAName:  allocaName(j),
			Kind:     ir.InstAlloca,
			Alloca:   &ir.AllocaInst{Type: fmt.Sprintf("[%s x i8]", a.size), Align: a.align},
			Raw:      fmt.Sprintf("  %s = alloca [%s x i8], align %d", allocaName(j), a.size, a.align),
			Modified: true,
		}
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
			def := &ir.Instruction{
				SSAName: a.varName,
				Kind:    ir.InstOther,
				Raw:     fmt.Sprintf("  %s = getelementptr inbounds i8, ptr %s, i64 0", a.varName, allocaName(j)),
			}
			inst.SSAName = ""
			inst.Call.Callee = "@" + memsetIntrinsicName
			inst.Call.RetType = "void"
			inst.Call.Args = fmt.Sprintf("ptr align %d %s, i8 0, i64 %s, i1 false", a.align, allocaName(j), a.size)
			inst.Modified = true
			insts = append(insts, def, inst)
		}
		block.Instructions = insts
	}
	fn.Blocks[0].Instructions = append(allocas, fn.Blocks[0].Instructions...)
}

// allocaName returns the name of the alloca that replaces a function's j-th alloc call.
func allocaName(j int) string {
	return fmt.Sprintf("%%tinybpf.alloca.%d", j)
}

// hasMemsetDecl reports whether the module already declares llvm.memset.p0.i64.
func hasMemsetDecl(m *ir.Module) bool {
	for _, d := range m.Declares {
		if d.Name == memsetIntrinsicName && !d.Removed {
			return true
		}
	}
	for _, e := range m.Entries {
		if !e.Removed && strings.Contains(e.Raw, "@"+memsetIntrinsicName) {
			return true
		}
	}
	return false
}

// insertMemsetDeclInModule adds a declare for llvm.memset.p0.i64 if not already present.
func insertMemsetDeclInModule(m *ir.Module) {
	decl := &ir.Declare{
		Name:    memsetIntrinsicName,
		RetType: "void",
		Params:  "ptr, i8, i64, i1",
		Raw:     memsetDecl,
	}
	m.Declares = append(m.Declares, decl)

	insertIdx := findFirstFuncEntry(m)
	entry := ir.TopLevelEntry{Kind: ir.TopDeclare, Raw: memsetDecl, Declare: decl}
	blankEntry := ir.TopLevelEntry{Kind: ir.TopBlank, Raw: ""}

	if insertIdx >= 0 {
		m.Entries = slices.Insert(m.Entries, insertIdx, entry, blankEntry)
	} else {
		m.Entries = append(m.Entries, entry, blankEntry)
	}
}
