package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/codegen"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// runGenerate generates Go loader code from a compiled BPF ELF object.
func runGenerate(_ context.Context, args []string, stdout, stderr io.Writer) int {
	var pkg, output, ident string
	var types multiStringFlag

	fs := newFlagSet(stderr,
		"tinybpf generate [flags] <object.bpf.o>",
		"Generate type-safe Go loader code from a compiled BPF ELF object.")
	fs.StringVar(&pkg, "package", "", "Go package name for generated code (default: directory name of output).")
	fs.StringVar(&output, "output", "", "Output file path (default: <basename>_bpf.go in current directory).")
	fs.StringVar(&ident, "ident", "", "Prefix of the generated types and functions, so a package can hold the loaders of "+
		"several objects: Probe gives ProbeObjects and LoadProbe, and probe keeps them unexported (default: none).")
	fs.Var(&types, "type", "BTF type to declare in Go besides those of the maps and variables, such as the event "+
		"struct a ring buffer carries; repeatable.")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() != 1 {
		return usageErrorf(fs, stderr, "exactly one BPF object argument is required")
	}

	objectPath := fs.Arg(0)

	if output == "" {
		base := filepath.Base(objectPath)
		base = strings.TrimSuffix(base, ".bpf.o")
		base = strings.TrimSuffix(base, ".o")
		output = base + "_bpf.go"
	}

	if pkg == "" {
		absOutput, err := filepath.Abs(output)
		if err != nil {
			return cliErrorf(stderr, "resolve output path: %v", err)
		}
		pkg = filepath.Base(filepath.Dir(absOutput))
	}

	f, err := object.Read(objectPath)
	if err != nil {
		return cliErrorf(stderr, "%v", err)
	}
	contents, err := object.Validate(f, f)
	if err != nil {
		return cliErrorf(stderr, "%v", err)
	}
	declared, err := codegen.Types(contents, types)
	if err != nil {
		return cliErrorf(stderr, "%v", err)
	}

	src, err := codegen.Generate(contents, codegen.Options{
		Package: pkg, EmbedPath: computeEmbedPath(objectPath, output), Types: declared, Ident: ident,
	})
	if err != nil {
		return cliErrorf(stderr, "%v", err)
	}

	if err := os.WriteFile(output, src, 0o644); err != nil { //nolint:gosec // generated Go source is read by the user's tools
		return cliErrorf(stderr, "write %s: %v", output, err)
	}

	fmt.Fprintf(stdout, "wrote %s (%d programs, %d maps, %d variables, %d types)\n",
		output, len(contents.Programs), len(contents.Maps), len(contents.Variables), len(declared))
	return 0
}

// computeEmbedPath returns the relative path from the output file's directory
// to the BPF object, suitable for a //go:embed directive.
func computeEmbedPath(objectPath, outputPath string) string {
	absObj, err := filepath.Abs(objectPath)
	if err != nil {
		return ""
	}
	absOut, err := filepath.Abs(outputPath)
	if err != nil {
		return ""
	}
	outDir := filepath.Dir(absOut)
	rel, err := filepath.Rel(outDir, absObj)
	if err != nil {
		return ""
	}
	if strings.HasPrefix(rel, "..") {
		return ""
	}
	return rel
}
