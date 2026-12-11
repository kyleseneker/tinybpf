package transform

import (
	"regexp"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// reStringName matches the name of a TinyGo string constant, such as main$string or main$string.1.
var reStringName = regexp.MustCompile(`\$string(\.\d+)?$`)

// stripStringDebugInfoModule drops the debug info of TinyGo string constants so they get no BTF variable, as C
// string literals get none.
func stripStringDebugInfoModule(m *ir.Module) {
	for _, g := range m.Globals {
		if !reStringName.MatchString(g.Name) || !strings.Contains(g.Linkage, "unnamed_addr constant") ||
			g.Metadata.Get("dbg") == "" {
			continue
		}
		g.Metadata = slices.DeleteFunc(g.Metadata, func(a ir.MetaAttach) bool { return a.Key == "dbg" })
		g.Modified = true
	}
}
