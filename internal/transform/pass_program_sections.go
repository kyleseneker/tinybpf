package transform

import (
	"fmt"
	"maps"
	"slices"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// assignProgramSectionsModule places each program in the section sections maps it to. A program without a section,
// and a section for a function the module lacks, fail the build.
func assignProgramSectionsModule(m *ir.Module, sections map[string]string) error {
	var errs []error
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed {
			continue
		}
		if e.Kind == ir.TopFunction && e.Function != nil && !e.Function.Removed && e.Function.Section != ".text" {
			if err := assignProgramSection(e.Function, sections[e.Function.Name]); err != nil {
				errs = append(errs, err)
			}
		}
	}
	errs = append(errs, unknownSectionFuncs(m, sections)...)
	return diag.WrapErrors(diag.StageTransform, "program-sections", errs,
		"a program's section, such as kprobe/<function> or xdp, comes from build.programs in tinybpf.json or from "+
			"--section <program>=<section>, which a bpf.ProgArray's programs need too; a struct_ops program's comes "+
			"from the bpf.StructOps variable that holds it")
}

// assignProgramSection places program fn in sec, the section it is mapped to, or keeps the section it has.
func assignProgramSection(fn *ir.Function, sec string) error {
	switch {
	case fn.Section == "" && sec == "":
		return fmt.Errorf("program %s has no section", fn.Name)
	case fn.Section == "":
		fn.Section = sec
		fn.Modified = true
	case sec != "" && sec != fn.Section:
		return fmt.Errorf("program %s is in section %s, so it cannot be mapped to %s", fn.Name, fn.Section, sec)
	}
	return nil
}

// unknownSectionFuncs returns an error for each function sections maps that the module does not define. A program
// that --program left out is still defined, as removed.
func unknownSectionFuncs(m *ir.Module, sections map[string]string) []error {
	defined := make(map[string]bool, len(m.Functions))
	for _, fn := range m.Functions {
		defined[fn.Name] = true
	}
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(sections)) {
		if !defined[name] {
			errs = append(errs, fmt.Errorf("section %s is mapped to %s, which is not a function of the program's package",
				sections[name], name))
		}
	}
	return errs
}
