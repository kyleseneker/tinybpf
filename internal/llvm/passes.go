package llvm

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// DefaultPassPipeline is the default profile's pipeline, the one clang -O2 runs, with unrollFlag.
const DefaultPassPipeline = "default<O2>"

// unrollFlag raises the size up to which opt fully unrolls a loop from O2's 150 to O3's 300. C BPF programs rely on
// clang -O2 unrolling their bounded loops to fit the verifier's limits, and LLVM costs TinyGo's IR for a loop about half
// again what it costs clang's for the same C loop, as Go's uintptr packet arithmetic is adds where C's is free GEPs.
const unrollFlag = "-unroll-threshold=300"

// VerifierSafePipeline includes only passes known to benefit BPF verifier compliance.
const VerifierSafePipeline = "function(" +
	"sroa," +
	"early-cse<memssa>," +
	"instcombine<no-verify-fixpoint>," +
	"simplifycfg<bonus-inst-threshold=4>," +
	"gvn," +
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

// validPassName matches the name of an LLVM function pass, with its parameters, if any.
var validPassName = regexp.MustCompile(`^-?[a-zA-Z][a-zA-Z0-9-]*(<[a-zA-Z0-9=,;-]*>)?$`)

// ValidatePassFlag returns an error unless pass is the name of an LLVM function pass, with its parameters, if any, and
// with a leading "-", if any, as opt's legacy flags took it.
func ValidatePassFlag(pass string) error {
	cleaned := strings.TrimSpace(pass)
	if strings.ContainsAny(cleaned, "/\\$`|;&(){}[]!~") {
		return fmt.Errorf("%q holds characters a pass name cannot", pass)
	}
	if !validPassName.MatchString(cleaned) {
		return fmt.Errorf("%q is not a pass name, which matches %s", pass, validPassName)
	}
	return nil
}

// OptArgs returns the arguments that give opt its passes: passPipeline, or else profile's pipeline, which a valid
// profile names, followed by the custom function passes, which ValidatePassFlag accepts.
func OptArgs(passPipeline, profile string, custom []string) []string {
	pipeline, unroll := resolvePassPipeline(passPipeline, profile)
	if len(custom) > 0 {
		names := make([]string, len(custom))
		for i, p := range custom {
			names[i] = strings.TrimLeft(strings.TrimSpace(p), "-")
		}
		pipeline += ",function(" + strings.Join(names, ",") + ")"
	}
	args := []string{"-passes=" + pipeline}
	if unroll {
		args = append(args, unrollFlag)
	}
	return args
}

// resolvePassPipeline returns the pipeline for an explicit pipeline or profile and whether it needs unrollFlag.
func resolvePassPipeline(passPipeline, profile string) (pipeline string, unroll bool) {
	if p := strings.TrimSpace(passPipeline); p != "" {
		return p, false
	}
	name := normalizeProfile(profile)
	return profiles[name], name == "default"
}
