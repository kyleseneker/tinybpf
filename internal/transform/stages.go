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
	programs := make(programSet)
	startup := make(map[string]bool) // the package variables that TinyGo sets when the program starts
	return []moduleStage{
		{"module-rewrite", moduleRewriteModule},
		{"atomics", infallible(atomicsModule)},
		{"func-btf", infallible(funcBTFModule)},
		{"struct-ops", func(m *ir.Module) error { return structOpsModule(m, opts.Programs, programs) }},
		{"prog-arrays", func(m *ir.Module) error { return progArraysModule(m, programs) }},
		{"initializers", func(m *ir.Module) error { return initializersModule(m, startup) }},
		{"core-enum-value", rewriteCoreEnumValueModule},
		{"ksym-exists", rewriteKsymExistsModule},
		{"inline-asm", inlineAsmModule},
		{"extract-programs", func(m *ir.Module) error {
			return extractProgramsModule(m, opts, programs)
		}},
		{"program-arguments", programArgumentsModule},
		{"global-functions", globalFunctionsModule},
		{"array-comparisons", infallible(arrayComparisonsModule)},
		{"string-conversions", infallible(stringConversionsModule)},
		{"slice-lengths", infallible(sliceLengthsModule)},
		{"unsupported", func(m *ir.Module) error { return unsupportedModule(m, startup) }},
		{"panics", infallible(panicsModule)},
		{"rewrite-helpers", rewriteHelpersModule},
		{"core-access", rewriteCoreAccessModule},
		{"core-field-info", rewriteCoreFieldInfoModule},
		{"core-type-info", rewriteCoreTypeInfoModule},
		{"core-sanitize", infallible(sanitizeCoreFieldNamesModule)},
		{"force-inline", forceInlineModule},
		{"inline-allocators", func(m *ir.Module) error { return inlineAllocatorsModule(m, opts.Opt) }},
		{"large-values", infallible(largeValuesModule)},
		{"replace-alloc", func(m *ir.Module) error { return replaceAllocModule(m, opts.Opt) }},
		{"address-arithmetic", addressArithmeticModule},
		{"context-fields", infallible(contextFieldsModule)},
		{"data-sections", assignDataSectionsModule},
		{"place-maps", placeMapsModule},
		{"export-variables", exportUserGlobalsModule},
		{"map-btf", mapBTFPassModule},
		{"string-debug-info", infallible(stripStringDebugInfoModule)},
		{"kernel-structs", infallible(kernelStructsModule)},
		{"btf-names", sanitizeBTFNamesModule},
		{"closed-world", closedWorldModule},
		{"kfuncs", stripKfuncPrefixModule},
		{"license", licenseModule},
		{"cleanup", func(m *ir.Module) error { return cleanupModule(m, opts.Opt) }},
	}
}

// postOptStages returns the stages RunPostOpt runs, in order, on opt's output. They run after opt's cache, so its
// entries stay valid when they change, and the source files they name are the build's, not a cached build's. Each
// stage is the file pass_<name>.go.
func postOptStages(opts Options) []moduleStage {
	return []moduleStage{
		{"inline-remaining", func(m *ir.Module) error {
			return inlineRemainingModule(m, opts.Opt, opts.OptRuns)
		}},
		{"context-marks", infallible(contextMarksModule)},
		{"map-arguments", mapArgumentsModule},
		{"loaded-pointers", loadedPointersModule},
		{"callbacks", callbacksModule},
		{"relax-atomics", infallible(relaxUnusedAtomicAddsModule)},
		{"release-iterators", infallible(releaseIteratorsModule)},
		{"clamps", infallible(clampsModule)},
		{"range-checks", infallible(rangeChecksModule)},
		{"copies", infallible(copiesModule)},
		{"word-comparisons", infallible(wordComparisonsModule)},
		{"stack-arrays", infallible(stackArraysModule)},
		{"wide-products", infallible(wideProductsModule)},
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
