package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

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
	if err := diag.WrapErrors(diag.StageTransform, "export-variables", errs,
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
