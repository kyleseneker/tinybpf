package transform

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// progSource is the source of the program file in sourceTree.
const progSource = "package main\n\n// probe says \"hi\" \\o/\nfunc probe() {}\n"

// sourceTree writes a module, example.com/m, with the program file bpf/prog.go, and a module cache holding
// example.com/lib at v1.2.0, with lib.go, into a temporary directory, and returns the directory.
func sourceTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"m/go.mod":      "// the module\nmodule example.com/m // comment\n\ngo 1.26\n",
		"m/bpf/prog.go": progSource,
		"gopath/pkg/mod/example.com/lib@v1.2.0/go.mod": "module \"example.com/lib\"\n",
		"gopath/pkg/mod/example.com/lib@v1.2.0/lib.go": "package lib\n",
		"goroot/src/go.mod":                            "module std\n",
		"goroot/src/math/bits/bits.go":                 "package bits\n",
		"tinygo/src/runtime/runtime.go":                "package runtime\n",
		"elsewhere/x.go":                               "package x\n",
	}
	for name, data := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// sourcePathsIR is a program, @probe, whose DISubprogram is in the file !1, and whose instruction is from code inlined
// from a function in !2, in a lexical block of !3. A type is declared in !4, and an unattached DISubprogram in !5.
const sourcePathsIR = `define i32 @probe(ptr %ctx) !dbg !10 {
entry:
  ret i32 0, !dbg !11
}

!llvm.dbg.cu = !{!0}
!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, emissionKind: FullDebug)
!1 = !DIFile(filename: FILE1)
!2 = !DIFile(filename: FILE2)
!3 = !DIFile(filename: FILE3)
!4 = !DIFile(filename: FILE4)
!5 = !DIFile(filename: FILE5)
!10 = distinct !DISubprogram(name: "main.probe", scope: !1, file: !1, unit: !0, spFlags: DISPFlagDefinition)
!11 = !DILocation(line: 3, column: 1, scope: !13, inlinedAt: !12)
!12 = !DILocation(line: 2, column: 1, scope: !10)
!13 = distinct !DILexicalBlock(scope: !14, file: !3, line: 7)
!14 = distinct !DISubprogram(name: "lib.Get", scope: !2, file: !2, unit: !0, spFlags: DISPFlagDefinition)
!15 = !DIBasicType(name: "T", file: !4, size: 32, encoding: DW_ATE_unsigned)
!16 = distinct !DISubprogram(name: "main.unused", scope: !5, file: !5, unit: !0, spFlags: DISPFlagDefinition)
`

func TestSourcePathsModule(t *testing.T) {
	type diFile struct{ name, dir, source string }
	tests := []struct {
		name string
		file string // the fields after DIFile's filename, ROOT the root of sourceTree
		node int    // the DIFile, of sourcePathsIR's
		want diFile
	}{
		{
			name: "the program's file",
			file: `"prog.go", directory: "ROOT/m/bpf"`,
			node: 1,
			want: diFile{"prog.go", "example.com/m/bpf", progSource},
		},
		{
			name: "the file of a function inlined into the program, in the module cache",
			file: `"lib.go", directory: "ROOT/gopath/pkg/mod/example.com/lib@v1.2.0"`,
			node: 2,
			want: diFile{"lib.go", "example.com/lib@v1.2.0", "package lib\n"},
		},
		{
			name: "the file of a lexical block of inlined code, in the standard library",
			file: `"bits.go", directory: "ROOT/goroot/src/math/bits"`,
			node: 3,
			want: diFile{"bits.go", "math/bits", "package bits\n"},
		},
		{
			name: "a file only a type is declared in, in TinyGo's root",
			file: `"runtime.go", directory: "ROOT/tinygo/src/runtime"`,
			node: 4,
			want: diFile{"runtime.go", "runtime", ""},
		},
		{
			name: "a file only an unattached subprogram is in",
			file: `"x.go", directory: "ROOT/elsewhere"`,
			node: 5,
			want: diFile{"x.go", "elsewhere", ""},
		},
		{
			name: "an absolute file name, without a directory",
			file: `"ROOT/m/bpf/prog.go", directory: ""`,
			node: 1,
			want: diFile{"prog.go", "example.com/m/bpf", progSource},
		},
		{
			name: "a file that isn't on this machine",
			file: `"prog.go", directory: "/nonexistent/src/example.com/m/bpf"`,
			node: 1,
			want: diFile{"prog.go", "example.com/m/bpf", ""},
		},
		{
			name: "a file whose source is embedded",
			file: `"prog.go", directory: "ROOT/m/bpf", source: "embedded\0A"`,
			node: 1,
			want: diFile{"prog.go", "example.com/m/bpf", "embedded\n"},
		},
		{
			name: "a file named relative to the build's directory",
			file: `"prog.go", directory: "bpf"`,
			node: 1,
			want: diFile{"prog.go", "bpf", ""},
		},
		{
			name: "a file of Go's types",
			file: `"<Go type>", directory: ""`,
			node: 1,
			want: diFile{"<Go type>", "", ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := sourceTree(t)
			src := sourcePathsIR
			for i := 1; i <= 5; i++ {
				file := `"other.go", directory: ""`
				if i == tt.node {
					file = strings.ReplaceAll(tt.file, "ROOT", root)
				}
				src = strings.Replace(src, "FILE"+string(rune('0'+i)), file, 1)
			}
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			sourcePathsModule(m)
			f := m.Meta(fmt.Sprintf("!%d", tt.node))
			got := diFile{
				unescapeLLVMString(f.Fields["filename"]),
				unescapeLLVMString(f.Fields["directory"]),
				unescapeLLVMString(f.Fields["source"]),
			}
			if got != tt.want {
				t.Errorf("DIFile = %+v, want %+v", got, tt.want)
			}
			if out := ir.Serialize(m); strings.Contains(out, root) {
				t.Errorf("the module still names %s:\n%s", root, out)
			}
		})
	}
}

func TestLineInfoFiles(t *testing.T) {
	tests := []struct {
		name string
		ir   string
		want []int
	}{
		{
			name: "a program, its inlined code and lexical blocks",
			ir:   sourcePathsIR,
			want: []int{1, 2, 3},
		},
		{
			name: "a program without line information",
			ir:   "define i32 @probe(ptr %ctx) {\nentry:\n  ret i32 0\n}\n",
		},
		{
			name: "a location whose scope chain ends at a lexical block file",
			ir: "define i32 @probe(ptr %ctx) {\nentry:\n  ret i32 0, !dbg !3\n}\n\n" +
				"!1 = !DIFile(filename: \"a.go\", directory: \"/a\")\n" +
				"!2 = !DIFile(filename: \"b.go\", directory: \"/b\")\n" +
				"!3 = !DILocation(line: 1, column: 1, scope: !4)\n" +
				"!4 = !DILexicalBlockFile(scope: !5, file: !2, discriminator: 0)\n" +
				"!5 = distinct !DILexicalBlock(scope: !4, file: !1, line: 1)\n",
			want: []int{1, 2},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir)
			if err != nil {
				t.Fatal(err)
			}
			var got []int
			for f := range lineInfoFiles(m) {
				got = append(got, f.ID)
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("lineInfoFiles = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestImportDir(t *testing.T) {
	tests := []struct {
		name string
		dir  string // below the root of sourceTree, or absolute
		want string
	}{
		{"a module's root", "m", "example.com/m"},
		{"a module's package", "m/bpf", "example.com/m/bpf"},
		{"a package of a module in the module cache", "gopath/pkg/mod/example.com/lib@v1.2.0", "example.com/lib@v1.2.0"},
		{"the standard library", "goroot/src/math/bits", "math/bits"},
		{"the standard library's root", "goroot/src", ""},
		{"below a src directory, without a module", "tinygo/src/runtime", "runtime"},
		{"outside a module and a src directory", "elsewhere", "elsewhere"},
		{"not on this machine", "/nonexistent/src/example.com/m", "example.com/m"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := tt.dir
			if !filepath.IsAbs(dir) {
				dir = filepath.Join(sourceTree(t), dir)
			}
			if got := importDir(dir); got != tt.want {
				t.Errorf("importDir(%s) = %q, want %q", dir, got, tt.want)
			}
		})
	}
}

func TestRelSlash(t *testing.T) {
	tests := []struct {
		base, dir, want string
	}{
		{"/a", "/a", ""},
		{"/a", "/a/b/c", "b/c"},
		{"/a", "b", ""},
	}
	for _, tt := range tests {
		if got := relSlash(tt.base, tt.dir); got != tt.want {
			t.Errorf("relSlash(%q, %q) = %q, want %q", tt.base, tt.dir, got, tt.want)
		}
	}
}

func TestGoModPath(t *testing.T) {
	tests := []struct {
		name  string
		gomod string // the go.mod file's contents, or "" for none
		want  string
	}{
		{"a module", "module example.com/m\n\ngo 1.26\n", "example.com/m"},
		{"a quoted module path", "module \"example.com/m\"\n", "example.com/m"},
		{"a module path with a comment", "// the module\nmodule example.com/m // comment\n", "example.com/m"},
		{"a tab before the module path", "module\texample.com/m\n", "example.com/m"},
		{"no module directive", "go 1.26\n", ""},
		{"a directive that starts with module", "modules example.com/m\n", ""},
		{"no go.mod", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "go.mod")
			if tt.gomod != "" {
				if err := os.WriteFile(file, []byte(tt.gomod), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := goModPath(file); got != tt.want {
				t.Errorf("goModPath = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEscapeLLVMString(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"plain text", "plain text"},
		{"a \"quote\" and a \\", `a \22quote\22 and a \5C`},
		{"line\n\ttab", `line\0A\09tab`},
		{"é", `\C3\A9`},
	}
	for _, tt := range tests {
		if got := escapeLLVMString(tt.in); got != tt.want {
			t.Errorf("escapeLLVMString(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestUnescapeLLVMString(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"plain text", "plain text"},
		{`a \22quote\22 and a \5C`, "a \"quote\" and a \\"},
		{`two backslashes \\ are one`, `two backslashes \ are one`},
		{`line\0A\09tab`, "line\n\ttab"},
		{`\C3\A9`, "é"},
		{`not hex \zz, and an end \4`, `not hex \zz, and an end \4`},
	}
	for _, tt := range tests {
		if got := unescapeLLVMString(tt.in); got != tt.want {
			t.Errorf("unescapeLLVMString(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
