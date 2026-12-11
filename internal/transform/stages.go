package transform

import (
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// moduleStage is one stage of the transform: its name, which names its --dump-ir snapshot, and what it does.
type moduleStage struct {
	name string
	fn   func(*ir.Module) error
}

// preOptStages returns the stages Run runs, in order, on the module TinyGo's IR was linked into. Each stage is the
// file pass_<name>.go.
func preOptStages(opts Options) []moduleStage {
	var tailCallTargets []string
	return []moduleStage{
		{"module-rewrite", moduleRewriteModule},
		{"atomics", infallible(atomicsModule)},
		{"func-btf", infallible(funcBTFModule)},
		{"struct-ops", structOpsModule},
		{"prog-arrays", func(m *ir.Module) error {
			var err error
			tailCallTargets, err = progArraysModule(m)
			return err
		}},
		{"initializers", initializersModule},
		{"extract-programs", func(m *ir.Module) error {
			return extractProgramsModule(m, opts, tailCallTargets)
		}},
		{"unsupported", unsupportedModule},
		{"panics", infallible(panicsModule)},
		{"force-inline", forceInlineModule},
		{"replace-alloc", replaceAllocModule},
		{"rewrite-helpers", rewriteHelpersModule},
		{"core-access", rewriteCoreAccessModule},
		{"core-exists", rewriteCoreExistsModule},
		{"core-type-info", rewriteCoreTypeInfoModule},
		{"core-sanitize", infallible(sanitizeCoreFieldNamesModule)},
		{"address-arithmetic", addressArithmeticModule},
		{"data-sections", assignDataSectionsModule},
		{"place-maps", placeMapsModule},
		{"program-sections", func(m *ir.Module) error {
			return assignProgramSectionsModule(m, opts.Sections)
		}},
		{"export-variables", exportUserGlobalsModule},
		{"map-btf", mapBTFPassModule},
		{"string-debug-info", infallible(stripStringDebugInfoModule)},
		{"kernel-structs", infallible(kernelStructsModule)},
		{"btf-names", infallible(sanitizeBTFNamesModule)},
		{"closed-world", closedWorldModule},
		{"kfuncs", infallible(stripKfuncPrefixModule)},
		{"license", infallible(addLicenseModule)},
		{"cleanup", func(m *ir.Module) error { return cleanupModule(m, opts.Opt) }},
	}
}

// postOptStages returns the stages RunPostOpt runs, in order, on opt's output. They run after opt's cache, so its
// entries stay valid when they change, and the source files they name are the build's, not a cached build's. Each
// stage is the file pass_<name>.go.
func postOptStages(opts Options) []moduleStage {
	return []moduleStage{
		{"map-arguments", mapArgumentsModule},
		{"relax-atomics", infallible(relaxUnusedAtomicAddsModule)},
		{"unreachable", func(m *ir.Module) error {
			return rewriteUnreachableModule(m, opts.log())
		}},
		{"source-paths", infallible(sourcePathsModule)},
	}
}

// infallible makes fn, a stage that cannot fail, a stage's function.
func infallible(fn func(*ir.Module)) func(*ir.Module) error {
	return func(m *ir.Module) error {
		fn(m)
		return nil
	}
}
