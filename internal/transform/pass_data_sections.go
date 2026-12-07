package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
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
	return diag.WrapErrors(diag.StageTransform, "data-sections", errs,
		"a variable's section, from //go:section, must be one that loaders read variables from: .data, .bss, "+
			".rodata, .data.<name>, or .rodata.<name>; extern variables, from //go:extern, are not supported")
}

// isDataSection reports whether sec is a section that both libbpf and cilium/ebpf read variables from.
func isDataSection(sec string) bool {
	return sec == ".data" || sec == ".bss" || sec == ".rodata" ||
		strings.HasPrefix(sec, ".data.") || strings.HasPrefix(sec, ".rodata.")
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
