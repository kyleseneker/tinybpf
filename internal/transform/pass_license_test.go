package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestLicenseModule(t *testing.T) {
	const fn = "define i32 @f() {\nentry:\n  ret i32 0\n}\n"
	const dual = `@lic = global [13 x i8] c"Dual MIT/GPL\00", section "license", align 1`
	tests := []struct {
		name    string
		src     string
		want    string // the module's one global in the license section
		wantErr string
	}{
		{name: "before the first function", src: "@g = global i32 0\n\n" + fn, want: licenseGlobal("GPL")},
		{name: "before a function that is the last entry", src: "@g = global i32 0\n" + fn, want: licenseGlobal("GPL")},
		{name: "a module without functions", src: "@g = global i32 0\n", want: licenseGlobal("GPL")},
		{name: "a license the module has", src: dual + "\n\n" + fn, want: dual},
		{name: "a license that opt would remove", src: strings.Replace(dual, "global", "internal global", 1) + "\n", want: dual},
		{name: "a license that is no text", src: "@lic = global { ptr, i64 } zeroinitializer, section \"license\"\n",
			wantErr: "license lic is a { ptr, i64 }, not text"},
		{name: "two licenses", src: dual + "\n" + strings.Replace(dual, "lic", "main.lic", 1) + "\n",
			wantErr: "the program has two licenses, lic and main.lic"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			if err := licenseModule(m); (err != nil) != (tt.wantErr != "") ||
				err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("licenseModule error = %v, want one containing %q", err, tt.wantErr)
			}
			if out := ir.Serialize(m); tt.wantErr == "" &&
				(strings.Count(out, `section "license"`) != 1 || !strings.Contains(out, tt.want)) {
				t.Errorf("want one license, %s:\n%s", tt.want, out)
			}
		})
	}
}

func TestDescriberDescribeLicense(t *testing.T) {
	const used = "@main.license = internal global [3 x i8] c\"MIT\", section \"license\", align 8\n"
	tests := []struct {
		name    string
		source  string // the declarations of package main
		ir      string
		want    string // the globals of the module
		wantErr string
	}{
		{"none", "var license = \"MIT\"\n", "@g = global i32 0\n", "@g = global i32 0", ""},
		{"one", "//go:section license\nvar license = \"MIT\"\n", "@g = global i32 0\n",
			"@g = global i32 0\n\n" + licenseGlobal("MIT"), ""},
		{"one that the program uses", "//go:section license\nvar license = [3]byte{'M', 'I', 'T'}\n", used, "",
			"the program uses license var license, which is only for loaders ("},
		{"one that is no text", "//go:section license\nvar license = 1\n", "@g = global i32 0\n", "",
			"license var license holds no constant text"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir)
			if err != nil {
				t.Fatal(err)
			}
			d := &describer{m: m, prog: loadProgram(t, "package main\n\n"+tt.source)}
			if err := d.describeLicense(); (err != nil) != (tt.wantErr != "") ||
				err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("describeLicense error = %v, want one containing %q", err, tt.wantErr)
			}
			if got := strings.TrimSpace(ir.Serialize(m)); tt.wantErr == "" && got != tt.want {
				t.Errorf("module is\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}
