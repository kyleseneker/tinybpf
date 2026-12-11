package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// subprogram returns the DISubprogram of fn, a function of m, or nil without debug info.
func subprogram(m *ir.Module, fn *ir.Function) *ir.MetadataNode {
	for _, ma := range fn.Metadata {
		if ma.Key == "dbg" {
			if sp := m.Meta(ma.Value); sp != nil && sp.Kind == "DISubprogram" {
				return sp
			}
		}
	}
	return nil
}

// globalVar returns the DIGlobalVariable that the !dbg attachment of g, a global of m, describes, or nil without
// debug info.
func globalVar(m *ir.Module, g *ir.Global) (*ir.MetadataNode, error) {
	if g == nil {
		return nil, nil
	}
	dbg := ""
	for _, ma := range g.Metadata {
		if ma.Key == "dbg" {
			dbg = ma.Value
			break
		}
	}
	if dbg == "" {
		return nil, nil
	}
	gve := m.Meta(dbg)
	if gve == nil || gve.Kind != "DIGlobalVariableExpression" {
		return nil, fmt.Errorf("!dbg %s is not a DIGlobalVariableExpression", dbg)
	}
	gv := m.Meta(gve.Fields["var"])
	if gv == nil || gv.Kind != "DIGlobalVariable" {
		return nil, fmt.Errorf("%s var %q is not a DIGlobalVariable", dbg, gve.Fields["var"])
	}
	return gv, nil
}

// elements returns the elements of comp, a composite type of m: a struct's members, or an array's subranges.
func elements(m *ir.Module, comp *ir.MetadataNode) []*ir.MetadataNode {
	refs, _ := m.Tuple(comp.Fields["elements"])
	nodes := make([]*ir.MetadataNode, 0, len(refs))
	for _, ref := range refs {
		if mn := m.Meta(ref); mn != nil {
			nodes = append(nodes, mn)
		}
	}
	return nodes
}

// resolveTypedefs follows typedefs from n, a type of m, to the type they name.
func resolveTypedefs(m *ir.Module, n *ir.MetadataNode) *ir.MetadataNode {
	for n != nil && n.Kind == "DIDerivedType" && n.Fields["tag"] == "DW_TAG_typedef" {
		n = m.Meta(n.Fields["baseType"])
	}
	return n
}
