package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// assignDataSectionsModule places each variable without a section in .data, .bss, or .rodata, and returns an error for
// each variable in a section loaders do not read variables from, and for each extern variable a program uses.
func assignDataSectionsModule(m *ir.Module) error {
	refs := buildModuleIdentRefs(m)
	var errs []error
	for i := range m.Entries {
		e := &m.Entries[i]
		g := e.Global
		if e.Kind != ir.TopGlobal || g == nil || isRuntimeSymbol(g.Name) || isLLVMName(g.Name) || isMapType(g.Type) ||
			tinyGoDataKind(g.Name) != "" {
			continue
		}
		switch {
		case g.Initializer == "":
			// A declaration: the loader would have to provide the value, from BTF that tinybpf does not emit.
			if identReferencedElsewhere(refs, g.Name, i) {
				errs = append(errs, fmt.Errorf("variable %s is extern (//go:extern), which is not supported", g.Name))
			}
		case g.Section == "":
			if section := dataSection(g); section != "" {
				g.Section = section
			}
		default:
			if err := checkVariableSection(m, g); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs,
		"a variable's section, from //go:section, must be one that loaders read variables from: .data, .bss, "+
			".rodata, .data.<name>, or .rodata.<name>; extern variables, from //go:extern, are not supported")
}

// isDataSection reports whether sec is a section that both libbpf and cilium/ebpf read variables from.
func isDataSection(sec string) bool {
	return sec == ".data" || sec == ".bss" || sec == ".rodata" ||
		strings.HasPrefix(sec, ".data.") || strings.HasPrefix(sec, ".rodata.")
}

// checkVariableSection returns an error unless g, a global of m, is in a data section, the license section, or a
// section of maps.
func checkVariableSection(m *ir.Module, g *ir.Global) error {
	at := goLine(globalLoc(m, g))
	switch {
	case isDataSection(g.Section) || g.Section == "license" || g.Section == ".maps" || g.Section == structOpsSection:
		return nil
	case strings.HasPrefix(g.Section, ".bss."):
		return fmt.Errorf("variable %s is in section %s%s; cilium/ebpf reads variables from .bss, but not from "+
			".bss.<name>", g.Name, g.Section, at)
	default:
		return fmt.Errorf("variable %s is in section %s, which loaders do not read variables from%s", g.Name, g.Section,
			at)
	}
}

// dataSection returns the ELF section name for a global based on its linkage and initializer, as
// llc places globals without a section: constants in .rodata, then zero-initialized globals, such as TinyGo's
// `global i32 0` for a Go variable without a value, in .bss, and the rest in .data.
func dataSection(g *ir.Global) string {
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
