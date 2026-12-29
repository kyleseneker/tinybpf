package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// exportUserGlobalsModule gives main-package variables external linkage and their Go names, so loaders can set them,
// and fails for a variable whose Go name another symbol has or the kernel rejects.
func exportUserGlobalsModule(m *ir.Module) error {
	var vars []*ir.Global
	for _, e := range m.Entries {
		if e.Kind == ir.TopGlobal && e.Global != nil && isUserVariable(e.Global) {
			vars = append(vars, e.Global)
		}
	}
	errs := applyRenames(m, goNameRenames(vars), "variable")
	if err := fail.WrapErrors(diag.StageTransform, errs,
		"a variable is named for its Go name in the object, as C names a variable, so a loader can set it by name: "+
			"give it another name"); err != nil {
		return err
	}
	for _, g := range vars { // each named for its Go name now
		g.Linkage = strings.Replace(g.Linkage, "internal ", "", 1)
		gv, err := globalVar(m, g)
		if err != nil {
			return fmt.Errorf("global %s: %w", g.Name, err)
		}
		if gv != nil {
			gv.SetString("name", g.Name)
			if _, ok := gv.Fields["linkageName"]; ok {
				gv.SetString("linkageName", g.Name)
			}
		}
	}
	return nil
}

// isUserVariable reports whether g is a main-package variable placed in a data or struct_ops section, which loaders
// can set.
func isUserVariable(g *ir.Global) bool {
	if !isMainVariable(g.Name) || strings.Contains(g.Linkage, "constant") ||
		strings.Contains(g.Linkage, "unnamed_addr") || !strings.HasSuffix(g.Linkage, "global") {
		return false
	}
	return object.IsDataSection(g.Section) || g.Section == structOpsSection
}
