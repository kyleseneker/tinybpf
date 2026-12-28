package gosrc

import (
	"context"
	"go/types"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// sharedPath is the import path of the package of kfuncs the kitchen sink imports.
const sharedPath = "github.com/kyleseneker/tinybpf/testdata/kitchensink/shared"

// kitchenSink type-checks the kitchen sink, as TinyGo builds it for amd64.
func kitchenSink(t *testing.T) *Program {
	t.Helper()
	p, err := Load(context.Background(), testutil.Root, "./testdata/kitchensink",
		[]string{"GOOS=linux", "GOARCH=amd64"}, []string{"tinygo"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		source  string // a package of its own, in a module of its own; the kitchen sink if empty
		tags    []string
		wantErr string
	}{
		{name: "the kitchen sink", tags: []string{"tinygo"}},
		{name: "a type error", source: "package main\n\nvar x int = \"s\"\n", wantErr: "type-checking ."},
		{name: "a file the tags leave out", source: "//go:build tinygo\n\npackage main\n", wantErr: "build constraints"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, pattern := testutil.Root, "./testdata/kitchensink"
			if tt.source != "" {
				dir, pattern = t.TempDir(), "."
				testutil.WriteFile(t, dir, "go.mod", "module m\n\ngo 1.26\n")
				testutil.WriteFile(t, dir, "main.go", tt.source)
			}
			_, err := Load(context.Background(), dir, pattern, []string{"GOOS=linux", "GOARCH=amd64", "GOWORK=off"},
				tt.tags)
			if tt.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("Load error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestProgramFunc(t *testing.T) {
	p := kitchenSink(t)
	tests := []struct {
		pkg, name string
		want      string // the function's type, or "" for none
	}{
		{"main", "bpfKfuncBpfTaskFromPid", "func(pid int32) *main.bpfCoreTaskStruct"},
		{sharedPath, "bpfKfuncBpfTaskRelease", "func(task *shared.bpfCoreTaskStruct)"},
		{"main", "bpfKfuncNoSuchKfunc", ""},
		{"main", "threshold", ""},
		{"example.com/no/such/package", "f", ""},
	}
	for _, tt := range tests {
		t.Run(tt.pkg+"."+tt.name, func(t *testing.T) {
			fn := p.Func(tt.pkg, tt.name)
			got := ""
			if fn != nil {
				got = types.TypeString(fn.Type(), func(pkg *types.Package) string { return pkg.Name() })
			}
			if got != tt.want {
				t.Errorf("Func(%q, %q) = %q, want %q", tt.pkg, tt.name, got, tt.want)
			}
		})
	}
}

func TestProgramPointees(t *testing.T) {
	const decls = `package main

type inner struct{ F int }

type outer struct {
	inner
	*other
	In inner
	Arr [2]inner
}

type other struct{ G int }

func (outer) method() {}

func get() *outer

func value() outer

func main() {
	var v outer
	p, pp, s, a, arr := &v, new(*outer), []outer{v}, &[2]outer{}, [2]outer{}
	_, _, _, _, _ = p, pp, s, a, arr
	_ = EXPR
}
`
	tests := []struct {
		expr string
		want []string // "" for a nil type; none if EXPR ends in no field selector
	}{
		{"p.In", []string{"main.outer"}},
		{"get().In", []string{"main.outer"}},
		{"(*outer)(nil).In", []string{"main.outer"}},
		{"(**pp).In", []string{"main.outer"}},
		{"s[0].In", []string{"main.outer"}},
		{"a[1].In", []string{"main.outer"}},
		{"v.In", []string{"main.outer"}},
		{"arr[1].In", []string{"main.outer"}},
		{"(*a)[1].In", []string{"main.outer"}},
		{"value().In", []string{""}},
		{"p.In.F", []string{""}},
		{"p.Arr[1].F", []string{""}},
		{"p.F", []string{"main.outer", ""}},
		{"p.G", []string{"main.outer", "main.other"}},
		{"v.G", []string{"main.outer", "main.other"}},
		{"p.method", nil},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			testutil.WriteFile(t, dir, "go.mod", "module m\n\ngo 1.26\n")
			source := strings.Replace(decls, "EXPR", tt.expr, 1)
			testutil.WriteFile(t, dir, "main.go", source)
			// A build can name files, which are in no module, rather than their package.
			p, err := Load(context.Background(), dir, "main.go", []string{"GOOS=linux", "GOARCH=amd64", "GOWORK=off"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			before, _, _ := strings.Cut(source, tt.expr)
			line, column := strings.Count(before, "\n")+1, len("\t_ = ")+strings.LastIndex(tt.expr, ".")+2
			var got []string
			for _, typ := range p.Pointees(filepath.Join(dir, "main.go"), line, column) {
				name := ""
				if typ != nil {
					name = types.TypeString(typ, func(pkg *types.Package) string { return pkg.Name() })
				}
				got = append(got, name)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Pointees = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProgramLicense(t *testing.T) {
	tests := []struct {
		name     string
		source   string // the declarations of package main
		wantVar  string // or "" if there is none
		wantText string
		wantErr  string
	}{
		{name: "none", source: "//go:section .rodata\nvar a uint32\n\n// license is no license.\nvar license = \"MIT\"\n"},
		{name: "a string", source: "//go:section license\nvar l = \"MIT\" + \"/\" + gpl\n\nconst gpl = \"GPL\"\n", wantVar: "l",
			wantText: "MIT/GPL"},
		{name: "a string that ends as C's do", source: "//go:section license\nvar l = \"GPL\\x00\"\n", wantVar: "l", wantText: "GPL"},
		{name: "an array", source: "// l is the license.\n//\n//go:section license\nvar l = [...]byte{'G', p, 76, 0}\n\nconst p = 80\n",
			wantVar: "l", wantText: "GPL"},
		{name: "an array with indexes", source: "//go:section license\nvar l = [8]uint8{1: 'P', 'L', 0: 'G'}\n", wantVar: "l",
			wantText: "GPL"},
		{name: "a block of one var", source: "//go:section license\nvar (\n\tl = \"MIT\"\n)\n", wantVar: "l", wantText: "MIT"},
		{name: "no value", source: "//go:section license\nvar l string\n", wantErr: "license var l holds no constant text (main.go:4)"},
		{name: "a call", source: "//go:section license\nvar l = f()\n\nfunc f() string { return \"GPL\" }\n",
			wantErr: "license var l holds no constant text (main.go:4)"},
		{name: "an array of a variable", source: "//go:section license\nvar l = [1]byte{b}\n\nvar b byte\n",
			wantErr: "license var l holds no constant text (main.go:4)"},
		{name: "an array of numbers", source: "//go:section license\nvar l = [1]uint32{'G'}\n",
			wantErr: "license var l holds no constant text (main.go:4)"},
		{name: "a slice", source: "//go:section license\nvar l = []byte(\"GPL\")\n",
			wantErr: "license var l holds no constant text (main.go:4)"},
		{name: "two", source: "//go:section license\nvar l = \"GPL\"\n\n//go:section license\nvar m = \"MIT\"\n",
			wantErr: "the program has two licenses, var l (main.go:4) and var m (main.go:7)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			testutil.WriteFile(t, dir, "go.mod", "module m\n\ngo 1.26\n")
			testutil.WriteFile(t, dir, "main.go", "package main\n\n"+tt.source)
			p, err := Load(context.Background(), dir, ".", []string{"GOOS=linux", "GOARCH=amd64", "GOWORK=off"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			license, text, err := p.License()
			gotVar, gotErr := "", ""
			if license != nil {
				gotVar = license.Name()
			}
			if err != nil {
				gotErr = strings.ReplaceAll(err.Error(), dir+string(filepath.Separator), "")
			}
			if gotVar != tt.wantVar || text != tt.wantText || gotErr != tt.wantErr {
				t.Errorf("License = %q, %q, %q, want %q, %q, %q", gotVar, text, gotErr, tt.wantVar, tt.wantText, tt.wantErr)
			}
		})
	}
}

func TestProgramIgnoredDirectives(t *testing.T) {
	tests := []struct {
		name   string
		source string // the declarations of package main
		want   []string
	}{
		{
			name: "directives above var declarations of their own, which TinyGo reads",
			source: "//go:section .rodata\nvar a uint32\n\n//go:section .rodata\nvar b, c uint32\n\n" +
				"//go:extern CONFIG_HZ\nvar (\n\thz uint64\n)\n",
		},
		{
			name:   "a directive above a var block of more than one",
			source: "//go:section .rodata\nvar (\n\ta uint32\n\tb, c uint32\n)\n",
			want: []string{"//go:section .rodata on var a, b, c is ignored, as TinyGo reads it only above a var " +
				"declaration of its own (main.go:3)"},
		},
		{
			name:   "a directive on a var in a block",
			source: "var (\n\t//go:section .rodata\n\ta uint32\n\n\t//go:extern CONFIG_HZ\n\thz uint64\n)\n",
			want: []string{
				"//go:section .rodata on var a is ignored, as TinyGo reads it only above a var declaration of its " +
					"own (main.go:4)",
				"//go:extern CONFIG_HZ on var hz is ignored, as TinyGo reads it only above a var declaration of its " +
					"own (main.go:7)",
			},
		},
		{
			name:   "a directive on the only var in a block",
			source: "var (\n\t//go:align 8\n\ta uint32\n)\n",
			want: []string{"//go:align 8 on var a is ignored, as TinyGo reads it only above a var declaration of its " +
				"own (main.go:4)"},
		},
		{
			name:   "comments that are not directives TinyGo reads on a var",
			source: "var (\n\t// a is set by the loader.\n\ta uint32\n\n\t//go:noinline\n\tb uint32\n)\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			testutil.WriteFile(t, dir, "go.mod", "module m\n\ngo 1.26\n")
			testutil.WriteFile(t, dir, "main.go", "package main\n\n"+tt.source)
			p, err := Load(context.Background(), dir, ".", []string{"GOOS=linux", "GOARCH=amd64", "GOWORK=off"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, err := range p.IgnoredDirectives() {
				got = append(got, strings.ReplaceAll(err.Error(), dir+string(filepath.Separator), ""))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("IgnoredDirectives =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

func TestProgramPosition(t *testing.T) {
	p := kitchenSink(t)
	tests := []struct {
		pkg, name, wantFile string
	}{
		{"main", "bpfKfuncBpfTaskFromPid", "kitchensink.go"},
		{sharedPath, "bpfKfuncBpfTaskRelease", "shared.go"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pos := p.Position(p.Func(tt.pkg, tt.name).Pos())
			if filepath.Base(pos.Filename) != tt.wantFile || pos.Line == 0 {
				t.Errorf("Position = %v, want a line of %s", pos, tt.wantFile)
			}
		})
	}
}
