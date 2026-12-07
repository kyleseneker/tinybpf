package transform

import (
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// moduleStage is one stage of the transform: its name, which names its --dump-ir snapshot, and what it does.
type moduleStage struct {
	name string
	fn   func(*ir.Module) error
}

// preOptStages returns the stages Run runs, in order, on the module TinyGo's IR was linked into.
func preOptStages(opts Options) []moduleStage {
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
			return extractProgramsModule(m, opts.Programs, tailCallTargets, opts.log())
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
		{"string-debug-info", func(m *ir.Module) error {
			stripStringDebugInfoModule(m)
			return nil
		}},
		{"func-btf", func(m *ir.Module) error {
			funcBTFModule(m)
			return nil
		}},
		{"kernel-structs", func(m *ir.Module) error {
			kernelStructsModule(m)
			return nil
		}},
		{"btf-names", func(m *ir.Module) error {
			sanitizeBTFNamesModule(m)
			return nil
		}},
		{"closed-world", closedWorldModule},
		{"finalize", func(m *ir.Module) error {
			finalizeModule(m)
			return nil
		}},
	}
}

// postOptStages returns the stages RunPostOpt runs, in order, on opt's output. They run after opt's cache, so its
// entries stay valid when they change, and the source files they name are the build's, not a cached build's.
func postOptStages(opts Options) []moduleStage {
	return []moduleStage{
		{"map-arguments", mapArgumentsModule},
		{"relax-atomics", func(m *ir.Module) error {
			relaxUnusedAtomicAddsModule(m)
			return nil
		}},
		{"unreachable", func(m *ir.Module) error {
			return rewriteUnreachableModule(m, opts.log())
		}},
		{"source-paths", func(m *ir.Module) error {
			sourcePathsModule(m)
			return nil
		}},
	}
}
