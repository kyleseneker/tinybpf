package transform

import (
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// stripStringDebugInfoModule drops the debug info of TinyGo string constants so they get no BTF variable, as C
// string literals get none.
func stripStringDebugInfoModule(m *ir.Module) {
	for _, g := range m.Globals {
		if tinyGoDataKind(g.Name) != "string" || !strings.Contains(g.Linkage, "unnamed_addr constant") ||
			g.Metadata.Get("dbg") == "" {
			continue
		}
		g.Metadata = slices.DeleteFunc(g.Metadata, func(a ir.MetaAttach) bool { return a.Key == "dbg" })
	}
}
