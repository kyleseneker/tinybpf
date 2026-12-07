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
	if err := diag.WrapErrors(diag.StageTransform, "sections", assignDataSectionsModule(m),
		"a variable's section, from //go:section, must be one that loaders read variables from: .data, .bss, "+
			".rodata, .data.<name>, or .rodata.<name>; extern variables, from //go:extern, are not supported"); err != nil {
		return err
	}
	if err := diag.WrapErrors(diag.StageTransform, "sections", placeMapsModule(m),
		"a map goes in section .maps, which tinybpf gives it, and a variable that is no map goes elsewhere: remove "+
			"the variable's //go:section"); err != nil {
		return err
	}
	if err := assignProgramSectionsModule(m, sections); err != nil {
		return err
	}
	return exportUserGlobalsModule(m)
}

// placeMapsModule places each map, a variable of a map's type, in section .maps with external linkage, as libbpf reads
// maps, and returns an error for a map that //go:section put in another section and for a variable in .maps that is
// not a map, at its Go line. The map passes read only the maps it places there.
func placeMapsModule(m *ir.Module) []error {
	metaByID := metadataByID(m)
	var errs []error
	for _, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		g := e.Global
		isMap := isMapType(g.Type)
		switch {
		case isMap && g.Section != "" && g.Section != ".maps":
			errs = append(errs, fmt.Errorf("map %s is in section %s, but a map goes in .maps%s", g.Name, g.Section,
				inParens(globalLoc(g, metaByID))))
		case !isMap && g.Section == ".maps":
			errs = append(errs, fmt.Errorf("variable %s is in section .maps, but is not a map%s", g.Name,
				inParens(globalLoc(g, metaByID))))
		case isMap:
			g.Linkage = strings.Replace(g.Linkage, "internal ", "", 1)
			g.Section = ".maps"
			g.Modified = true
		}
	}
	return errs
}

// exportUserGlobalsModule gives main-package variables external linkage and their Go names, so loaders can set them,
// and fails for a variable whose Go name another symbol has.
func exportUserGlobalsModule(m *ir.Module) error {
	var vars []*ir.Global
	for _, e := range m.Entries {
		if !e.Removed && e.Kind == ir.TopGlobal && e.Global != nil && isUserVariable(e.Global) {
			vars = append(vars, e.Global)
		}
	}
	renames, errs := goNameRenames(m, vars, "variable")
	if err := diag.WrapErrors(diag.StageTransform, "sections", errs,
		"a variable is named for its Go name in the object, as C names a variable, so a loader can set it by name: "+
			"rename one of them"); err != nil {
		return err
	}
	metaByID := metadataByID(m)
	for _, g := range vars {
		name := goName(g.Name)
		g.Linkage = strings.Replace(g.Linkage, "internal ", "", 1)
		g.Modified = true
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

// isUserVariable reports whether g is a main-package variable placed in a data or struct_ops section, which loaders
// can set.
func isUserVariable(g *ir.Global) bool {
	if !strings.HasPrefix(g.Name, "main.") || strings.Contains(g.Linkage, "constant") ||
		strings.Contains(g.Linkage, "unnamed_addr") || !strings.HasSuffix(g.Linkage, "global") {
		return false
	}
	return isDataSection(g.Section) || g.Section == structOpsSection
}

// isDataSection reports whether sec is a section that both libbpf and cilium/ebpf read variables from.
func isDataSection(sec string) bool {
	return sec == ".data" || sec == ".bss" || sec == ".rodata" ||
		strings.HasPrefix(sec, ".data.") || strings.HasPrefix(sec, ".rodata.")
}

// assignDataSectionsModule places each variable without a section in .data, .bss, or .rodata, and returns an error for
// each variable in a section loaders do not read variables from, and for each extern variable a program uses.
func assignDataSectionsModule(m *ir.Module) []error {
	refs := buildModuleIdentRefs(m)
	var errs []error
	for i := range m.Entries {
		e := &m.Entries[i]
		g := e.Global
		if e.Removed || e.Kind != ir.TopGlobal || g == nil || isRuntimeGlobal(g.Name) || isMapType(g.Type) ||
			isTinyGoData(g.Name) {
			continue
		}
		switch {
		case g.Initializer == "":
			// A declaration: the loader would have to provide the value, from BTF that tinybpf does not emit.
			if identReferencedElsewhere(refs, "@"+g.Name, i) {
				errs = append(errs, fmt.Errorf("variable %s is extern (//go:extern), which is not supported", g.Name))
			}
		case g.Section == "":
			if section := classifyGlobalSectionFromAST(g); section != "" {
				g.Section = section
				g.Modified = true
			}
		default:
			if err := checkVariableSection(g); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

// isTinyGoData reports whether a global is data TinyGo generates, named pkg$kind, such as the bytes of a string
// (main$string) or the elements of a slice (main$alloc), rather than a Go variable. llc places it as it does C's
// literals, such as a string with a NUL in a mergeable .rodata.str1.1.
func isTinyGoData(name string) bool {
	return strings.Contains(name, "$")
}

// checkVariableSection returns an error unless g is in a data section, the license section, or a section of maps.
func checkVariableSection(g *ir.Global) error {
	switch {
	case isDataSection(g.Section) || g.Section == "license" || g.Section == ".maps" || g.Section == structOpsSection:
		return nil
	case strings.HasPrefix(g.Section, ".bss."):
		return fmt.Errorf("variable %s is in section %s; cilium/ebpf reads variables from .bss, but not from .bss.<name>",
			g.Name, g.Section)
	default:
		return fmt.Errorf("variable %s is in section %s, which loaders do not read variables from", g.Name, g.Section)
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
	}
	errs = append(errs, unknownSectionFuncs(m, sections)...)
	return diag.WrapErrors(diag.StageTransform, "sections", errs,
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
