package tinybpf

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/progtype"
	"github.com/kyleseneker/tinybpf/internal/suggest"
)

// checkPrograms returns an error for programType, if it is not a program type tinybpf builds, and for each program of
// programs whose section is not the section of one, or not of programType, if it is set.
func checkPrograms(programs map[string]string, programType string) []error {
	var errs []error
	if programType != "" && !isKnownType(programType) {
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
// without its target if its type takes none, or "" when no name is near enough to be a misspelling of it.
func suggestSection(section string) string {
	typ, target, targeted := strings.Cut(section, "/")
	isType := isKnownType(typ)
	best, bestDist := "", 0
	for _, name := range slices.Sorted(maps.Keys(progtype.Types)) {
		given, suggested := section, name
		switch {
		case targeted && !isType && progtype.Types[name].Target:
			given, suggested = typ, name+"/"+target
		case strings.Contains(name, "/") != targeted:
			continue
		}
		if d := suggest.Distance(given, name); d <= max(1, len(name)/3) && (best == "" || d < bestDist) {
			best, bestDist = suggested, d
		}
	}
	if best == "" && isType {
		best = typ
	}
	if best == "" {
		return ""
	}
	return fmt.Sprintf("; did you mean %q?", best)
}

// isKnownType reports whether pt matches a recognized BPF program type.
func isKnownType(pt string) bool {
	_, ok := progtype.Types[pt]
	return ok
}

// knownTypeList returns a comma-separated list of all recognized program types.
func knownTypeList() string {
	return strings.Join(slices.Sorted(maps.Keys(progtype.Types)), ", ")
}
