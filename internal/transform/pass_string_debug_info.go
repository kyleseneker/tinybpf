package transform

import (
	"regexp"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// reStringConstant matches a TinyGo string constant: @"main$string.1" = internal unnamed_addr constant [N x i8] c"...".
var reStringConstant = regexp.MustCompile(`^@"[^"]*\$string(\.\d+)?" = .*unnamed_addr constant `)

// reTrailingDbg matches a trailing !dbg attachment.
var reTrailingDbg = regexp.MustCompile(`, !dbg !\d+$`)

// stripStringDebugInfoModule drops the debug info of TinyGo string constants so they get no BTF variable, as C
// string literals get none.
func stripStringDebugInfoModule(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if !e.Removed && reStringConstant.MatchString(e.Raw) {
			e.Raw = reTrailingDbg.ReplaceAllString(e.Raw, "")
		}
	}
}
