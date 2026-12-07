package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// placeMapsModule places each map, a variable of a map's type, in section .maps with external linkage, as libbpf reads
// maps, and returns an error for a map that //go:section put in another section and for a variable in .maps that is
// not a map, at its Go line. The map passes read only the maps it places there.
func placeMapsModule(m *ir.Module) error {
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
	return diag.WrapErrors(diag.StageTransform, "place-maps", errs,
		"a map goes in section .maps, which tinybpf gives it, and a variable that is no map goes elsewhere: remove "+
			"the variable's //go:section")
}
