package transform

import (
	"slices"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// singleThreadScope is the sync scope TinyGo gives atomics when built with -scheduler=none.
const singleThreadScope = "singlethread"

// atomicsModule makes the module's atomic instructions ones the BPF backend emits: in the system scope, and with
// loads and stores lowered to plain ones.
func atomicsModule(m *ir.Module) {
	systemScopeAtomicsModule(m)
	lowerAtomicLoadsStoresModule(m)
}

// systemScopeAtomicsModule removes the single-thread sync scope from every atomic instruction. TinyGo built with
// -scheduler=none runs one goroutine and scopes atomics to it, but a BPF program runs on every CPU at once, so its
// atomics must order accesses across CPUs.
func systemScopeAtomicsModule(m *ir.Module) {
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.SyncScope == singleThreadScope {
					inst.SyncScope = ""
				}
			}
		}
	}
}

// lowerAtomicLoadsStoresModule turns each atomic load and store, such as sync/atomic.LoadUint32's and StoreUint32's,
// into a volatile one, as C BPF programs read and write shared values with READ_ONCE and WRITE_ONCE. llc emits
// atomic loads and stores only at -mcpu=v4, as load-acquire and store-release instructions, which kernels before 6.15
// reject, and rejects sequentially consistent ones, which sync/atomic's are; a naturally aligned volatile access is a
// single load or store instruction, which no other CPU sees half done.
func lowerAtomicLoadsStoresModule(m *ir.Module) {
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if (inst.Op == "load" || inst.Op == "store") && slices.Contains(inst.Flags, "atomic") {
					inst.Flags, inst.SyncScope, inst.Ordering = []string{"volatile"}, "", ""
				}
			}
		}
	}
}
