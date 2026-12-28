package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// assignDataSectionsModule places each variable without a section in .data, .bss, or .rodata, and each extern variable
// a program uses where loaders resolve it, and returns an error for each variable in a section loaders do not read
// variables from.
func assignDataSectionsModule(m *ir.Module) error {
	refs := buildModuleIdentRefs(m)
	var errs []error
	for i := range m.Entries {
		e := &m.Entries[i]
		g := e.Global
		if e.Kind != ir.TopGlobal || g == nil || isRuntimeSymbol(g.Name) || isLLVMName(g.Name) ||
			isMapType(globalTypeName(m, g)) || tinyGoDataKind(g.Name) != "" {
			continue
		}
		switch {
		case g.Initializer == "":
			if identReferencedElsewhere(refs, g.Name, i) {
				if err := placeExtern(m, g); err != nil {
					errs = append(errs, err)
				}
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
			".rodata, .data.<name>, or .rodata.<name>; a kconfig variable, from //go:extern, must be a bool, an "+
			"integer, or a byte array")
}

// placeExtern places g, a //go:extern variable of m, where libbpf and cilium/ebpf resolve it, as C's __kconfig and
// __ksym do, and gives it the debug type llc writes its BTF from: a kconfig variable, named CONFIG_ or LINUX_ as libbpf
// requires, goes in .kconfig, typed by its value, and any other variable in .ksyms, as a typeless kernel symbol, of
// type void as cilium/ebpf requires, whose address loaders find in kallsyms.
func placeExtern(m *ir.Module, g *ir.Global) error {
	section, fields := ".ksyms", ""
	if cu := compileUnit(m); cu != nil {
		fields = fmt.Sprintf("scope: %s, file: %s, ", cu.Ref(), cu.Fields["file"])
	}
	if isKconfigName(g.Name) {
		typ, ok := kconfigType(m, g.Type)
		if !ok {
			return fmt.Errorf("kconfig variable %s is a %s, which loaders do not set", g.Name, g.Type)
		}
		section = ".kconfig"
		fields += fmt.Sprintf("type: %s, ", m.AddMetadata(typ))
	}
	g.Section = section
	gv := m.AddMetadata(fmt.Sprintf(`distinct !DIGlobalVariable(name: "%s", %sisLocal: false, isDefinition: false)`,
		g.Name, fields))
	g.Metadata = append(g.Metadata, ir.MetaAttach{Key: "dbg",
		Value: m.AddMetadata(fmt.Sprintf("!DIGlobalVariableExpression(var: %s, expr: !DIExpression())", gv))})
	return nil
}

// isKconfigName reports whether name is a kconfig variable's, which libbpf and cilium/ebpf set from the kernel's
// configuration and version: CONFIG_ and LINUX_ names.
func isKconfigName(name string) bool {
	return strings.HasPrefix(name, "CONFIG_") || strings.HasPrefix(name, "LINUX_")
}

// kconfigType returns a debug type of m for a kconfig variable whose IR type is typ, as loaders set one: a bool, an
// integer, which tinybpf takes as unsigned, or an array of bytes, for a string; and whether typ is one of those.
func kconfigType(m *ir.Module, typ string) (string, bool) {
	switch typ {
	case "i1":
		return `!DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`, true
	case "i8", "i16", "i32", "i64":
		bits := typ[1:]
		return fmt.Sprintf(`!DIBasicType(name: "uint%s", size: %s, encoding: DW_ATE_unsigned)`, bits, bits), true
	}
	var n int
	if _, err := fmt.Sscanf(typ, "[%d x i8]", &n); err != nil || n <= 0 || typ != fmt.Sprintf("[%d x i8]", n) {
		return "", false
	}
	elem := m.AddMetadata(`!DIBasicType(name: "uint8", size: 8, encoding: DW_ATE_unsigned)`)
	count := m.AddMetadata("!{" + m.AddMetadata(fmt.Sprintf("!DISubrange(count: %d)", n)) + "}")
	return fmt.Sprintf("!DICompositeType(tag: DW_TAG_array_type, baseType: %s, size: %d, elements: %s)", elem, n*8,
		count), true
}

// checkVariableSection returns an error unless g, a global of m, is in a data section, the license section, or a
// section of maps.
func checkVariableSection(m *ir.Module, g *ir.Global) error {
	at := goLine(globalLoc(m, g))
	switch {
	case object.IsDataSection(g.Section) || g.Section == licenseSection || g.Section == ".maps" || g.Section == structOpsSection:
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
