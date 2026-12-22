package tinybpf

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/progtype"
	"github.com/kyleseneker/tinybpf/internal/suggest"
)

// iterReason is why tinybpf rejects iterator programs.
const iterReason = "iterator programs are not supported by tinybpf (require iterator-specific context handling and " +
	"bpf_iter_* kfunc sequencing)"

// rejectedSections maps prefixes of sections that tinybpf rejects to the reason, so users know the boundary rather
// than hitting an obscure failure later. A struct_ops program's section comes from the bpf.StructOps variable that
// holds it, not from a mapping.
var rejectedSections = map[string]string{
	"iter/":         iterReason,
	"iter.s/":       iterReason,
	"struct_ops/":   "a struct_ops program's section comes from the bpf.StructOps variable that holds it, so it takes no mapping",
	"struct_ops.s/": "sleepable struct_ops programs are not supported",
}

// checkPrograms returns an error for programType, if it is not a program type tinybpf builds, and for each program of
// programs whose section is not the section of one, or not of programType, if it is set.
func checkPrograms(programs map[string]string, programType string) []error {
	var errs []error
	if reason, ok := rejectedSectionReason(programType); ok {
		errs = append(errs, fmt.Errorf("Config.ProgramType %q: %s", programType, reason))
		programType = ""
	} else if programType != "" && !isKnownType(programType) {
		errs = append(errs, fmt.Errorf("Config.ProgramType %q is not a BPF program type; the types are %s", programType,
			knownTypeList()))
		programType = ""
	}
	for _, fn := range slices.Sorted(maps.Keys(programs)) {
		if err := checkSection(fn, programs[fn], programType); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// checkSection returns an error unless section, program fn's, is "", or is the section of a program type tinybpf
// builds, and of programType, if it is set, other than fn, which llc cannot emit.
func checkSection(fn, section, programType string) error {
	if section == "" {
		return nil
	}
	if section == fn {
		return fmt.Errorf("program %q is placed in a section of the same name, which llc cannot emit; use the section "+
			"of its BPF type, such as kprobe/<function> or tracepoint/<category>/<event>", fn)
	}
	if reason, ok := rejectedSectionReason(section); ok {
		return fmt.Errorf("section %q for program %q: %s", section, fn, reason)
	}
	if progtype.Of(section) == "" {
		return fmt.Errorf("section %q for program %q is not the section of a BPF program type%s",
			section, fn, suggestSection(section))
	}
	if programType != "" && !progtype.Matches(section, programType) {
		return fmt.Errorf("section %q for program %q is not of Config.ProgramType %q", section, fn, programType)
	}
	return nil
}

// suggestSection returns a question suggesting section with the nearest program type's name in place of its own, or
// "" when no name is near enough to be a misspelling of it.
func suggestSection(section string) string {
	segments := strings.Split(section, "/")
	best, bestDist := "", 0
	for _, name := range slices.Sorted(maps.Keys(progtype.Contexts)) {
		n := strings.Count(name, "/") + 1
		if n > len(segments) {
			continue
		}
		d := suggest.Distance(strings.Join(segments[:n], "/"), name)
		if d <= max(1, len(name)/3) && (best == "" || d < bestDist) {
			best, bestDist = strings.Join(append([]string{name}, segments[n:]...), "/"), d
		}
	}
	if best == "" {
		return ""
	}
	return fmt.Sprintf("; did you mean %q?", best)
}

// rejectedSectionReason reports whether s is a section, or program type, that tinybpf rejects, returning the reason.
func rejectedSectionReason(s string) (string, bool) {
	for prefix, reason := range rejectedSections {
		bare := strings.TrimSuffix(prefix, "/")
		if s == bare || strings.HasPrefix(s, prefix) {
			return reason, true
		}
	}
	return "", false
}

// isKnownType reports whether pt matches a recognized BPF program type.
func isKnownType(pt string) bool {
	_, ok := progtype.Contexts[pt]
	return ok
}

// knownTypeList returns a comma-separated list of all recognized program types.
func knownTypeList() string {
	return strings.Join(slices.Sorted(maps.Keys(progtype.Contexts)), ", ")
}
