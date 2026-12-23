package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// sliceLengthsModule marks each slice's length and capacity, which TinyGo subtracts the slice's start from another one
// for once it has checked that it isn't after that, as a subtraction that doesn't wrap. opt finds that out itself only in
// some of the optimization profiles, and copiesModule needs it to tell how much of an array a slice has.
func sliceLengthsModule(m *ir.Module) {
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				isLength := strings.HasPrefix(inst.SSAName, "%slice.len") || strings.HasPrefix(inst.SSAName, "%slice.cap")
				if isLength && inst.Op == "sub" && len(inst.Flags) == 0 {
					inst.Flags = []string{"nuw"}
				}
			}
		}
	}
}
