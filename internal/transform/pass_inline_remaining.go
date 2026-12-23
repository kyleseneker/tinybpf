package transform

import (
	"slices"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// inlineRemainingModule inlines each function opt left a call to that must be inlined into its callers, as mustInline
// reports, by marking it alwaysinline, as force-inline does, and running optRuns, the build's runs of opt, again. Only
// opt's output shows them: a function that calls one that can panic can panic itself once opt inlines that one into it,
// unless opt proves the panic path is never taken, as for an index in range; and the call to a function literal given
// to another function may appear only once opt inlined the other. After each run cleanup removes what is now inlined
// everywhere: opt keeps a function that something but a call still referred to when it inlined the last call to it. It
// stops when opt inlined none of them, as it cannot inline a recursive function, which leaves the error to unreachable
// or llc.
func inlineRemainingModule(m *ir.Module, opt func(string, ...string) (string, error), optRuns [][]string) error {
	var last []string
	for {
		remaining := markRemaining(m)
		if len(remaining) == 0 || slices.Equal(remaining, last) {
			return nil
		}
		for _, args := range optRuns {
			if err := optModule(m, opt, args...); err != nil {
				return err
			}
		}
		if err := cleanupModule(m, opt); err != nil {
			return err
		}
		last = remaining
	}
}

// markRemaining marks alwaysinline each function of m that must be inlined and that m calls, but one marked noinline,
// and returns their names.
func markRemaining(m *ir.Module) []string {
	called := make(map[string]bool)
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				called[inst.CalleeName()] = true
			}
		}
	}
	noInline := noInlineAttrRefs(m)
	var names []string
	for _, fn := range m.Functions {
		if !called[fn.Name] || isNoInline(fn, noInline) {
			continue
		}
		if reason, _ := mustInline(m, fn); reason != "" {
			markAlwaysInline(fn)
			names = append(names, fn.Name)
		}
	}
	return names
}
