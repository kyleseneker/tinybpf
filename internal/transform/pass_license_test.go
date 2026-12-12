package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestAddLicenseModule(t *testing.T) {
	const fn = "define i32 @f() {\nentry:\n  ret i32 0\n}\n"
	const dual = `@lic = global [13 x i8] c"Dual MIT/GPL\00", section "license", align 1`
	tests := []struct {
		name string
		src  string
		want string // the module's one global in the license section
	}{
		{"before the first function", "@g = global i32 0\n\n" + fn, licenseGlobal},
		{"before a function that is the last entry", "@g = global i32 0\n" + fn, licenseGlobal},
		{"a module without functions", "@g = global i32 0\n", licenseGlobal},
		{"a license the module has", dual + "\n\n" + fn, dual},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			addLicenseModule(m)
			var licenses []*ir.Global
			for _, g := range m.Globals {
				if g.Section == "license" {
					licenses = append(licenses, g)
				}
			}
			out := ir.Serialize(m)
			if len(licenses) != 1 || strings.Count(out, `section "license"`) != 1 || !strings.Contains(out, tt.want) {
				t.Errorf("module has %d license globals, want one, %s:\n%s", len(licenses), tt.want, out)
			}
		})
	}
}
