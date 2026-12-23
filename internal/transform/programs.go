package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/progtype"
)

// programSet holds the module's programs by name. struct-ops and prog-arrays add the functions a variable holds, and
// extract-programs those the build names, or the exported functions, and then records the set in the module, which
// isProgram reads.
type programSet map[string]bool

// add makes fn a program, adds it to s, and returns its name: an exported function's own, or, for a function a
// variable holds, its name in package main, which the caller renames it to. A program has the global linkage a loader
// finds it by, and add removes the closure context parameter TinyGo gives a function that is not exported. It fails for
// a name that is not a C identifier, which BTF and the kernel need.
func (s programSet) add(fn *ir.Function) (string, error) {
	name := fn.Name
	// A function that s already has, since another variable holds it too, has its old name until the caller's renames.
	if inMain := strings.TrimPrefix(name, "main."); hasLocalLinkage(fn) || s[inMain] {
		name = inMain
	}
	if !isCIdentifier(name) {
		return "", fmt.Errorf("%s is not a package-level function of package main named with ASCII letters, digits, "+
			"and underscores, as a program is", fn.Name)
	}
	if params, ok := stripContextParam(fn.Params); ok && hasLocalLinkage(fn) {
		fn.Params = params
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				inst.ReplaceValue(contextParam, contextArg.Value)
			}
		}
	}
	fn.Linkage = ""
	s[name] = true
	return name, nil
}

// isCIdentifier reports whether name is a C identifier: ASCII letters, digits, and underscores, not starting with a
// digit.
func isCIdentifier(name string) bool {
	for i, c := range []byte(name) {
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return name != ""
}

// isProgram reports whether fn, a function of a module extract-programs has run on, is a program: extract-programs
// places each program in its section, and each other function in .text, and a declaration has none.
func isProgram(fn *ir.Function) bool {
	return fn.Section != "" && fn.Section != ".text"
}

// isGlobalFunc reports whether fn, a function of a module extract-programs has run on, is a global function: one the
// package exports that is no program, but that a program calls. The kernel verifies it once, by itself, and an freplace
// program can replace it, as it can a C function that is not static. extract-programs gives it weak linkage, as C's
// __weak does, so that opt neither inlines it nor assumes what it returns.
func isGlobalFunc(fn *ir.Function) bool {
	return fn.Section == ".text" && !hasLocalLinkage(fn)
}

// isReplacement reports whether fn, a function of a module extract-programs has run on, is an freplace program.
func isReplacement(fn *ir.Function) bool {
	return isProgram(fn) && progtype.ArgumentsOf(fn.Section) == progtype.Parameters
}
