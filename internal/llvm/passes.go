package llvm

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// DefaultPassPipeline is the default profile's pipeline; with optSizeFlag it replaces default<Os>, which LLVM 23 removed.
const DefaultPassPipeline = "default<O2>"

// optSizeFlag makes opt add the optsize attribute to every function before the pipeline runs.
const optSizeFlag = "-force-attribute=optsize"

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
	"aggressive":    "default<O2>",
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

// ValidateProfile returns an error unless name is empty, which selects the default profile, or a named profile.
func ValidateProfile(name string) error {
	if _, ok := profiles[normalizeProfile(name)]; ok || normalizeProfile(name) == "" {
		return nil
	}
	return fmt.Errorf("unknown optimization profile %q; the profiles are %s", name, strings.Join(Profiles(), ", "))
}

// normalizeProfile returns name as profiles keys it.
func normalizeProfile(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// validPassName matches safe LLVM pass identifiers.
var validPassName = regexp.MustCompile(`^-?[a-zA-Z][a-zA-Z0-9-]*(<[a-zA-Z0-9=,;-]*>)?$`)

// ValidatePassFlag checks that a pass string is safe for use as an LLVM opt
// argument.
func ValidatePassFlag(pass string) error {
	cleaned := strings.TrimSpace(pass)
	if cleaned == "" {
		return fmt.Errorf("empty pass flag")
	}
	if strings.ContainsAny(cleaned, "/\\$`|;&(){}[]!~") {
		return fmt.Errorf("pass flag %q contains prohibited characters", cleaned)
	}
	if !validPassName.MatchString(cleaned) {
		return fmt.Errorf("pass flag %q does not match allowed pattern %s", cleaned, validPassName.String())
	}
	return nil
}

// AppendCustomPasses validates and appends user-provided pass names to an
// existing opt argument list.
func AppendCustomPasses(args []string, passes []string) ([]string, error) {
	if len(passes) == 0 {
		return args, nil
	}
	names := make([]string, 0, len(passes))
	for _, p := range passes {
		if err := ValidatePassFlag(p); err != nil {
			return nil, err
		}
		names = append(names, strings.TrimLeft(strings.TrimSpace(p), "-"))
	}
	fragment := "function(" + strings.Join(names, ",") + ")"

	result := make([]string, len(args))
	copy(result, args)
	for i, arg := range result {
		if strings.HasPrefix(arg, "-passes=") {
			result[i] = arg + "," + fragment
			return result, nil
		}
	}
	// No -passes= found; prepend one.
	return append([]string{"-passes=" + fragment}, result...), nil
}

// resolvePassPipeline returns the pipeline for an explicit pipeline or profile and whether it needs optSizeFlag.
func resolvePassPipeline(passPipeline, profile string) (pipeline string, optSize bool) {
	if p := strings.TrimSpace(passPipeline); p != "" {
		return p, false
	}
	name := normalizeProfile(profile)
	if p, ok := profiles[name]; ok && name != "default" {
		return p, false
	}
	return DefaultPassPipeline, true
}

// BuildOptArgs constructs the argument list for the LLVM opt tool.
func BuildOptArgs(inputPath, outputPath, passPipeline, profile string) []string {
	pipeline, optSize := resolvePassPipeline(passPipeline, profile)
	args := []string{"-passes=" + pipeline}
	if optSize {
		args = append(args, optSizeFlag)
	}
	return append(args, "-S", inputPath, "-o", outputPath)
}
