package transform

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// sectionsPassModule assigns ELF sections to globals and program functions in a single pass.
func sectionsPassModule(m *ir.Module, sections map[string]string) error {
	assignDataSectionsModule(m)
	if err := assignProgramSectionsModule(m, sections); err != nil {
		return err
	}
	return exportUserGlobalsModule(m)
}

// exportUserGlobalsModule gives main-package variables external linkage and unprefixed names so loaders can set them.
func exportUserGlobalsModule(m *ir.Module) error {
	metaByID := metadataByID(m)
	var renames []mapRename
	for _, g := range m.Globals {
		if !isUserVariable(g) {
			continue
		}
		name := strings.TrimPrefix(g.Name, "main.")
		g.Linkage = strings.Replace(g.Linkage, "internal ", "", 1)
		g.Modified = true
		renames = append(renames, mapRename{oldRef: "@" + g.Name, newRef: "@" + name})
		gv, err := globalVarDI(g, metaByID)
		if err != nil {
			return fmt.Errorf("global %s: %w", g.Name, err)
		}
		if gv != nil {
			gv.SetString("name", name)
			if _, ok := gv.Fields["linkageName"]; ok {
				gv.SetString("linkageName", name)
			}
		}
	}
	applyRenames(m, renames)
	return nil
}

// isUserVariable reports whether g is a main-package variable placed in a data or struct_ops section.
func isUserVariable(g *ir.Global) bool {
	if !strings.HasPrefix(g.Name, "main.") || strings.Contains(g.Linkage, "constant") ||
		strings.Contains(g.Linkage, "unnamed_addr") || !strings.HasSuffix(g.Linkage, "global") {
		return false
	}
	return g.Section == ".data" || g.Section == ".bss" || g.Section == ".rodata" || g.Section == structOpsSection
}

// assignDataSectionsModule assigns .data, .bss, or .rodata sections to globals that lack one.
func assignDataSectionsModule(m *ir.Module) {
	for _, g := range m.Globals {
		if g.Section != "" {
			continue
		}
		if isRuntimeGlobal(g.Name) {
			continue
		}
		raw := g.Raw
		if isMapDefRef(raw) {
			continue
		}
		section := classifyGlobalSectionFromAST(g)
		if section != "" {
			g.Section = section
			g.Modified = true
		}
	}
}

// classifyGlobalSectionFromAST returns the ELF section name for a global based on its linkage and initializer, as
// llc places globals without a section: constants in .rodata, then zero-initialized globals, such as TinyGo's
// `global i32 0` for a Go variable without a value, in .bss, and the rest in .data.
func classifyGlobalSectionFromAST(g *ir.Global) string {
	if strings.Contains(g.Linkage, "constant") {
		return ".rodata"
	}
	if isZeroInitializer(g.Initializer) {
		return ".bss"
	}
	if strings.Contains(g.Linkage, "global") || g.Initializer != "" {
		return ".data"
	}
	return ""
}

// zeroInitializers are the initializers of a zero value of a scalar type, or of any type.
var zeroInitializers = map[string]bool{
	"zeroinitializer": true, "0": true, "null": true, "false": true, "undef": true, "poison": true,
	"0.0": true, "0.000000e+00": true,
}

// isZeroInitializer reports whether a global's initializer is a zero value, which llc places in .bss.
func isZeroInitializer(init string) bool {
	return zeroInitializers[strings.TrimSpace(init)]
}

// assignProgramSectionsModule places each program in the section sections maps it to, and map globals in .maps. A
// program without a section, and a section for a function the module lacks, fail the build.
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
		if e.Kind == ir.TopGlobal && e.Global != nil && isMapDefRef(e.Raw) {
			g := e.Global
			g.Linkage = strings.Replace(g.Linkage, "internal ", "", 1)
			if g.Section == "" {
				g.Section = ".maps"
			}
			g.Modified = true
		}
	}
	errs = append(errs, unknownSectionFuncs(m, sections)...)
	return diag.WrapErrors(diag.StageTransform, "sections", errs,
		"a program's section, such as kprobe/<function> or xdp, comes from build.programs in tinybpf.json or from "+
			"--section <program>=<section>; a struct_ops program's comes from the bpf.StructOps variable that holds it")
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
		err := fmt.Errorf("program %s is in section %s, so it cannot be mapped to %s", fn.Name, fn.Section, sec)
		if strings.HasPrefix(sec, "struct_ops.s/") {
			err = fmt.Errorf("%w: sleepable struct_ops programs are not supported", err)
		}
		return err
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
