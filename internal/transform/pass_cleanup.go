package transform

import "github.com/kyleseneker/tinybpf/internal/ir"

// cleanupModule removes what nothing references any longer, with LLVM's globaldce and strip-dead-prototypes: what the
// stages before left behind, such as a helper's declaration once rewrite-helpers replaced its calls, or the type
// descriptor a panic's call took before panics rewrote it; and what inline-remaining inlined into all its callers. It
// runs whatever the build's opt pipeline, which may have no globaldce: the verifier-safe one has none.
func cleanupModule(m *ir.Module, opt func(string, ...string) (string, error)) error {
	return optModule(m, opt, "-passes=globaldce,strip-dead-prototypes")
}
