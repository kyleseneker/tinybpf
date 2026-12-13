package gosrc

import (
	"context"
	"go/types"
	"path/filepath"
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
