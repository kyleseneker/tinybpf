package llvm

import (
	"fmt"
	"slices"
	"strings"
)

// DefaultPassPipeline is the default profile's pipeline, the one clang -O2 runs, with unrollFlag.
const DefaultPassPipeline = "default<O2>"

// unrollFlag raises the size up to which opt fully unrolls a loop from O2's 150 to O3's 300. C BPF programs rely on
// clang -O2 unrolling their bounded loops to fit the verifier's limits, and LLVM costs TinyGo's IR for a loop about half
// again what it costs clang's for the same C loop, as Go's uintptr packet arithmetic is adds where C's is free GEPs.
const unrollFlag = "-unroll-threshold=300"

// loopFlags keep opt from replacing a loop that fills or copies memory with llvm.memset, memcpy, or memmove, as
// -fno-builtin keeps clang: llc cannot compile one whose length is not a constant, and by its length, such as n-k, the
// verifier could not bound the accesses that the loop's own condition, i < n, bounds.
var loopFlags = []string{"-disable-loop-idiom-memset", "-disable-loop-idiom-memcpy"}

// targetPipeline, with targetFlags, runs the passes every build needs of opt: those LLVM's BPF target adds to the start
// of a default pipeline, which have no names to give opt and lower the CO-RE intrinsics llc cannot select; and then
// always-inline, which inlines the functions the transform marks alwaysinline.
const targetPipeline = "default<O0>"

// targetFlags are the flags opt runs targetPipeline with. The first inlines as always-inline does, before default<O0>
// would: with the lifetimes of a function's variables, which llc needs to give its inlined copies the same stack. The
// others turn off what the target adds for O2's sake: it hides comparisons from the passes after it, which could then
// not remove the bounds check of an index the program itself checked, as O2 has by then.
var targetFlags = []string{
	"-passes-ep-pipeline-start=always-inline",
	"-bpf-disable-serialize-icmp",
	"-bpf-disable-avoid-speculation",
}

// VerifierSafePipeline includes only passes known to benefit BPF verifier compliance, after targetPipeline. inline
// inlines by cost, as the default pipelines do, since the verifier restricts what a function called by a BPF call can
// do: it can't return a pointer to its caller's stack or, on older kernels, leave a spin lock held. loop-rotate moves a
// loop's condition to its end, as Linux 6.1 and older reject a loop whose body falls through to a condition at its start.
// memcpyopt removes a copy of an array through another, each of which takes stack.
const VerifierSafePipeline = targetPipeline + "," +
	"cgscc(inline)," +
	"function(" +
	"sroa," +
	"early-cse<memssa>," +
	"instcombine<no-verify-fixpoint>," +
	"simplifycfg<bonus-inst-threshold=4>," +
	"loop(loop-rotate)," +
	"gvn," +
	"memcpyopt," +
	"dse," +
	"mem2reg," +
	"adce," +
	"sccp," +
	"instcombine<no-verify-fixpoint>," +
	"simplifycfg<bonus-inst-threshold=4>," +
	"adce)"

// profiles maps named optimization profiles to LLVM pass pipeline strings.
var profiles = map[string]string{
	"conservative":  "default<O1>",
	"default":       DefaultPassPipeline,
	"aggressive":    "default<O3>",
	"verifier-safe": VerifierSafePipeline,
}

// Profiles returns the sorted list of named optimization profile names.
func Profiles() []string {
	names := make([]string, 0, len(profiles))
	for k := range profiles {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// ValidateProfile returns an error unless name is a profile's, in any case.
func ValidateProfile(name string) error {
	if _, ok := profiles[normalizeProfile(name)]; !ok {
		return fmt.Errorf("%q is not an optimization profile; the profiles are %s", name, strings.Join(Profiles(), ", "))
	}
	return nil
}

// normalizeProfile returns name as profiles keys it.
func normalizeProfile(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// FunctionPasses returns the pipeline that runs custom, LLVM function passes, each with its parameters, if any, and
// without the leading "-", if any, that opt's legacy flags took.
func FunctionPasses(custom []string) string {
	names := make([]string, len(custom))
	for i, p := range custom {
		names[i] = strings.TrimLeft(strings.TrimSpace(p), "-")
	}
	return "function(" + strings.Join(names, ",") + ")"
}

// OptRuns returns the arguments that give each run of opt its passes, in order: passPipeline, or else profile's
// pipeline, which a valid profile names, followed by the custom function passes, with loopFlags. A passPipeline
// without a default pipeline runs after targetPipeline, in a run of its own, as opt reads some pipelines, such as
// sroa,loop(loop-rotate), only alone.
func OptRuns(passPipeline, profile string, custom []string) [][]string {
	pipeline, flags := resolvePassPipeline(passPipeline, profile)
	var runs [][]string
	if !runsTargetPasses(pipeline) {
		runs = append(runs, slices.Concat([]string{"-passes=" + targetPipeline}, targetFlags))
	}
	if len(custom) > 0 {
		pipeline += "," + FunctionPasses(custom)
	}
	return append(runs, slices.Concat([]string{"-passes=" + pipeline}, flags, loopFlags))
}

// runsTargetPasses reports whether pipeline holds a default pipeline, or one that runs before LTO, the pipelines LLVM's
// BPF target adds its passes to.
func runsTargetPasses(pipeline string) bool {
	return strings.Contains(pipeline, "default<") || strings.Contains(pipeline, "lto-pre-link<")
}

// resolvePassPipeline returns the pipeline for an explicit pipeline or profile, and the flags opt runs a profile's with.
func resolvePassPipeline(passPipeline, profile string) (pipeline string, flags []string) {
	if p := strings.TrimSpace(passPipeline); p != "" {
		return p, nil
	}
	name := normalizeProfile(profile)
	switch name {
	case "default":
		flags = []string{unrollFlag}
	case "verifier-safe":
		flags = targetFlags
	}
	return profiles[name], flags
}
