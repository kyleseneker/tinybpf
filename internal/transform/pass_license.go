package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// licenseSection is the section loaders read a program's license from.
const licenseSection = "license"

// licenseHint says how to declare a license.
const licenseHint = "declare one license, as text: //go:section license above var license = \"Dual MIT/GPL\", or C's " +
	"char LICENSE[] SEC(\"license\"); without one, it is GPL"

// licenseGlobal returns the definition of a global that declares the license text.
func licenseGlobal(text string) string {
	return fmt.Sprintf(`@_license = global [%d x i8] c"%s\00", section "%s", align 1`, len(text)+1, escapeLLVMString(text),
		licenseSection)
}

// describeLicense gives d's module the license the Go program declares, as TinyGo leaves out a variable the program does
// not use. It fails for one the program uses, as only loaders read the license.
func (d *describer) describeLicense() error {
	license, text, err := d.prog.License()
	if err != nil {
		return fail.Wrap(diag.StageCompile, err, licenseHint)
	}
	if license == nil {
		return nil
	}
	if d.m.GlobalsByName()[goSymbolName(license)] != nil {
		at := d.prog.Position(license.Pos())
		return fail.Wrap(diag.StageCompile, fmt.Errorf("the program uses license var %s, which is only for loaders%s",
			license.Name(), goLine(fmt.Sprintf("%s:%d", at.Filename, at.Line))), "keep text the program uses in a const")
	}
	d.m.AddGlobal(licenseGlobal(text))
	return nil
}

// licenseModule has a loader see the module's license, or adds GPL, which the kernel requires of a program that calls
// GPL-only helpers, if it has none. It fails for a license that is no text, and for a second one.
func licenseModule(m *ir.Module) error {
	var license *ir.Global
	for _, g := range m.Globals {
		if g.Section != licenseSection {
			continue
		}
		at := goLine(globalLoc(m, g))
		if !strings.HasSuffix(g.Type, " x i8]") {
			return fail.Wrap(diag.StageTransform, fmt.Errorf("license %s is a %s, not text%s", g.Name, g.Type, at), licenseHint)
		}
		if license != nil {
			return fail.Wrap(diag.StageTransform, fmt.Errorf("the program has two licenses, %s%s and %s%s", license.Name,
				goLine(globalLoc(m, license)), g.Name, at), licenseHint)
		}
		license = g
	}
	if license == nil {
		m.AddGlobal(licenseGlobal("GPL"))
		return nil
	}
	license.Linkage = strings.TrimPrefix(license.Linkage, "internal ")
	return nil
}
