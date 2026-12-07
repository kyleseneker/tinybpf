package transform

import (
	"regexp"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// reSeqCstAtomicAdd matches a seq_cst atomicrmw add, capturing the text before and after the ordering.
var reSeqCstAtomicAdd = regexp.MustCompile(`^(.*= atomicrmw (?:volatile )?add .*) seq_cst(,.*)?$`)

// singleThreadScope is the sync scope TinyGo gives atomics when built with -scheduler=none.
const singleThreadScope = ` syncscope("singlethread")`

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
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if strings.Contains(inst.Raw, singleThreadScope) {
					inst.Raw = strings.ReplaceAll(inst.Raw, singleThreadScope, "")
					inst.Modified = true
					fn.Modified = true
				}
			}
		}
	}
}

// reAtomicLoadStore matches an atomic load or store, capturing the instruction up to "atomic", its operands, and
// its alignment and metadata, around its sync scope and ordering.
var reAtomicLoadStore = regexp.MustCompile(
	`^(\s*(?:%\S+ = )?(?:load|store) )atomic (?:volatile )?(.*?)(?: syncscope\("[^"]*"\))? ` +
		`(?:unordered|monotonic|acquire|release|acq_rel|seq_cst)(, align .*)$`)

// lowerAtomicLoadsStoresModule turns each atomic load and store, such as sync/atomic.LoadUint32's and StoreUint32's,
// into a volatile one, as C BPF programs read and write shared values with READ_ONCE and WRITE_ONCE. llc emits
// atomic loads and stores only at -mcpu=v4, as load-acquire and store-release instructions, which kernels before 6.15
// reject, and rejects sequentially consistent ones, which sync/atomic's are; a naturally aligned volatile access is a
// single load or store instruction, which no other CPU sees half done.
func lowerAtomicLoadsStoresModule(m *ir.Module) {
	for _, fn := range m.Functions {
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if lowered := reAtomicLoadStore.ReplaceAllString(inst.Raw, "${1}volatile ${2}${3}"); lowered != inst.Raw {
					inst.Raw = lowered
					inst.Modified = true
					fn.Modified = true
				}
			}
		}
	}
}

// reSSARef matches a reference to a local value or label.
var reSSARef = regexp.MustCompile(`%[-A-Za-z0-9$._]+`)
