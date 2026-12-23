package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// programIR is a function, NAME, with LINKAGE and PARAMS, that a variable holds as a value, and its debug information.
const programIR = `define LINKAGE i32 NAME(PARAMS) unnamed_addr #0 DBG {
entry:
  call void @main.helper(ptr %context)
  ret i32 0
}

attributes #0 = { nounwind }

!9 = !DIFile(filename: "x.go", directory: "/")
!20 = distinct !DISubprogram(name: "main.parse", linkageName: "main.parse", scope: !9, file: !9, type: !21, spFlags: DISPFlagDefinition)
!21 = !DISubroutineType(types: !{})
`

// parseProgram returns the module of programIR with its placeholders replaced.
func parseProgram(t *testing.T, name, linkage, params, dbg string) *ir.Module {
	t.Helper()
	src := strings.NewReplacer("NAME", name, "LINKAGE", linkage, "PARAMS", params, "DBG", dbg).Replace(programIR)
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestProgramSetAdd(t *testing.T) {
	tests := []struct {
		name     string
		fn       string
		linkage  string
		params   string
		dbg      string
		held     bool // whether another variable holds the function, so that the set has it
		wantName string
		want     []string
		wantErr  string
	}{
		{
			name: "internal function", fn: "@main.parse", linkage: "internal", params: "ptr %ctx, ptr %context",
			dbg: "!dbg !20", wantName: "parse",
			want: []string{
				// Its callers rename the references to it, its definition's among them.
				`define i32 @main.parse(ptr %ctx) unnamed_addr #0 !dbg !20 {`,
				`call void @main.helper(ptr undef)`,
			},
		},
		{
			name: "private function", fn: "@main.parse", linkage: "private", params: "ptr %ctx, ptr %context",
			dbg: "!dbg !20", wantName: "parse",
			want: []string{`define i32 @main.parse(ptr %ctx) unnamed_addr #0 !dbg !20 {`},
		},
		{
			name: "context with attributes, as from TinyGo 0.45", fn: "@main.parse", linkage: "internal",
			params: "ptr %ctx, ptr readnone captures(none) %context", dbg: "!dbg !20", wantName: "parse",
			want: []string{`define i32 @main.parse(ptr %ctx) unnamed_addr #0 !dbg !20 {`},
		},
		{
			name: "function without a context", fn: "@main.parse", linkage: "internal", params: "ptr %context",
			dbg: "!dbg !20", wantName: "parse",
			want: []string{`define i32 @main.parse() unnamed_addr #0 !dbg !20 {`},
		},
		{
			name: "exported function", fn: "@parse", params: "ptr %ctx", dbg: "!dbg !20", wantName: "parse",
			want: []string{`define i32 @parse(ptr %ctx) unnamed_addr #0 !dbg !20 {`},
		},
		{
			name: "function that another variable holds too", fn: "@main.parse", linkage: "internal",
			params: "ptr %ctx, ptr %context", dbg: "!dbg !20", held: true, wantName: "parse",
			want: []string{
				`define i32 @main.parse(ptr %ctx) unnamed_addr #0 !dbg !20 {`,
				`call void @main.helper(ptr undef)`,
			},
		},
		{
			name: "function with arguments after its context", fn: "@main.parse", linkage: "internal",
			params: "ptr %ctx, i64 %x, ptr %context", dbg: "!dbg !20", wantName: "parse",
			want: []string{`define i32 @main.parse(ptr %ctx, i64 %x) unnamed_addr #0 !dbg !20 {`},
		},
		{
			name: "exported function whose own parameter is named context", fn: "@parse", params: "ptr %context",
			dbg: "!dbg !20", wantName: "parse",
			want: []string{`define i32 @parse(ptr %context) unnamed_addr #0 !dbg !20 {`, `call void @main.helper(ptr %context)`},
		},
		{
			name: "closure", fn: `@"main.parse$1"`, linkage: "internal", params: "ptr %ctx, ptr %context",
			wantErr: "main.parse$1 is not a package-level function of package main named with ASCII letters",
		},
		{
			name: "function of another package", fn: `@"example.com/pkg.Parse"`, linkage: "internal",
			params: "ptr %ctx, ptr %context", wantErr: "example.com/pkg.Parse is not a package-level function of package main",
		},
		{
			name: "exported function named with other letters", fn: `@"café"`, params: "ptr %ctx",
			wantErr: "café is not a package-level function of package main named with ASCII letters",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseProgram(t, tt.fn, tt.linkage, tt.params, tt.dbg)
			programs := make(programSet)
			if tt.held {
				if _, err := programs.add(m.Functions[0]); err != nil {
					t.Fatal(err)
				}
			}
			got, err := programs.add(m.Functions[0])
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("add error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// The function keeps its name, which the caller's renames change, with its references.
			if fn := m.Functions[0]; got != tt.wantName || fn.Name != ir.RefName(tt.fn) || !programs[got] {
				t.Errorf("add = %q, function %q, set %v, want %q, %q, the name", got, fn.Name, programs, tt.wantName,
					ir.RefName(tt.fn))
			}
			requireText(t, ir.Serialize(m), tt.want, []string{"section", "internal", "private"})
		})
	}
}

func TestIsCIdentifier(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"parse", true},
		{"_x1", true},
		{"X", true},
		{"", false},
		{"1x", false},
		{"main.parse", false},
		{"parse$1", false},
		{"café", false},
		{"a-b", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isCIdentifier(tt.name); got != tt.want {
				t.Errorf("isCIdentifier(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestIsProgram(t *testing.T) {
	tests := []struct {
		section string
		want    bool
	}{
		{"xdp", true},
		{"struct_ops/count", true},
		{".text", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			if got := isProgram(&ir.Function{Section: tt.section}); got != tt.want {
				t.Errorf("isProgram(section %q) = %v, want %v", tt.section, got, tt.want)
			}
		})
	}
}

func TestIsGlobalFunc(t *testing.T) {
	tests := []struct {
		name string
		fn   ir.Function
		want bool
	}{
		{"exported function a program calls", ir.Function{Section: ".text", Linkage: "weak"}, true},
		{"function of the package's own", ir.Function{Section: ".text", Linkage: "internal"}, false},
		{"program", ir.Function{Section: "xdp"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isGlobalFunc(&tt.fn); got != tt.want {
				t.Errorf("isGlobalFunc(section %q, linkage %q) = %v, want %v", tt.fn.Section, tt.fn.Linkage, got, tt.want)
			}
		})
	}
}

func TestIsReplacement(t *testing.T) {
	tests := []struct {
		section string
		want    bool
	}{
		{"freplace/hook", true},
		{"freplace", true},
		{"xdp", false},
		{".text", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.section, func(t *testing.T) {
			if got := isReplacement(&ir.Function{Section: tt.section}); got != tt.want {
				t.Errorf("isReplacement(%q) = %v, want %v", tt.section, got, tt.want)
			}
		})
	}
}
