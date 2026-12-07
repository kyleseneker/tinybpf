package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// relaxUnusedAtomicAddsModule gives monotonic ordering to each seq_cst atomic add whose result is unused, such as
// sync/atomic.AddUint32's when the new value is discarded. llc emits BPF's non-fetching atomic add for these, which
// kernels before 5.12 accept, instead of atomic_fetch_add, which it emits for seq_cst since LLVM 20 at -mcpu=v3.
// The non-fetching add is what clang emits for __sync_fetch_and_add at v1 and v2, and at every version before LLVM 20.
func relaxUnusedAtomicAddsModule(m *ir.Module) {
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		relaxUnusedAtomicAdds(fn)
	}
}

// relaxUnusedAtomicAdds gives monotonic ordering to fn's seq_cst atomic adds whose results are unused.
func relaxUnusedAtomicAdds(fn *ir.Function) {
	ir.EnsureBlocks(fn)
	used := map[string]bool{}
	var adds []*ir.Instruction
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			rhs := inst.Raw
			if inst.SSAName != "" {
				_, rhs, _ = strings.Cut(inst.Raw, " = ")
				if reSeqCstAtomicAdd.MatchString(inst.Raw) {
					adds = append(adds, inst)
				}
			}
			for _, ref := range reSSARef.FindAllString(rhs, -1) {
				used[ref] = true
			}
		}
	}
	for _, inst := range adds {
		if used[inst.SSAName] {
			continue
		}
		inst.Raw = reSeqCstAtomicAdd.ReplaceAllString(inst.Raw, "$1 monotonic$2")
		inst.Modified = true
		fn.Modified = true
	}
}
