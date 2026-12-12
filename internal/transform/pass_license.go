package transform

import "github.com/kyleseneker/tinybpf/internal/ir"

// licenseGlobal declares the GPL license, which the kernel requires of a program that calls GPL-only helpers.
const licenseGlobal = `@_license = global [4 x i8] c"GPL\00", section "license", align 1`

// addLicenseModule adds licenseGlobal unless a global is in the license section already.
func addLicenseModule(m *ir.Module) error {
	for _, g := range m.Globals {
		if g.Section == "license" {
			return nil
		}
	}
	return m.AddGlobal(licenseGlobal)
}
