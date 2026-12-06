package transform

import (
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// moduleStage pairs a name with an AST-based transform function.
type moduleStage struct {
	name string
	fn   func(*ir.Module) error
}

// buildModuleStages returns the ordered pipeline of AST-based IR transforms.
func buildModuleStages(opts Options) []moduleStage {
	var tailCallTargets []string
	return []moduleStage{
		{"module-rewrite", moduleRewriteModule},
		{"struct-ops", structOpsModule},
		{"prog-arrays", func(m *ir.Module) error {
			var err error
			tailCallTargets, err = progArraysModule(m)
			return err
		}},
		{"initializers", initializersModule},
		{"extract-programs", func(m *ir.Module) error {
			return extractProgramsModule(m, opts.Programs, tailCallTargets, opts.Verbose, opts.Stdout)
		}},
		{"unsupported", unsupportedModule},
		{"panics", panicsModule},
		{"force-inline", forceInlineModule},
		{"replace-alloc", replaceAllocModule},
		{"rewrite-helpers", rewriteHelpersModule},
		{"core", corePassModule},
		{"address-arithmetic", addressArithmeticModule},
		{"sections", func(m *ir.Module) error {
			return sectionsPassModule(m, opts.Sections)
		}},
		{"map-btf", mapBTFPassModule},
		{"closed-world", closedWorldModule},
		{"finalize", func(m *ir.Module) error {
			finalizeModule(m, opts.Stdout)
			return nil
		}},
	}
}
