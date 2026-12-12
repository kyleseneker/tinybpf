package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/codegen"
	"github.com/kyleseneker/tinybpf/internal/files"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// generateCommand registers generate's flags, and returns its action, which generates a Go loader from a BPF ELF
// object.
func generateCommand(fs *flag.FlagSet) action {
	var pkg, output, ident string
	var types multiStringFlag
	fs.StringVar(&pkg, "package", "", "Go package name for generated code (default: $GOPACKAGE, as go generate sets it, "+
		"for a loader in the working directory, or else the name of the output's directory).")
	fs.StringVar(&output, "output", "", "Output file path (default: <basename>_bpf.go in current directory).")
	fs.StringVar(&output, "o", "", "Output file path (shorthand).")
	fs.StringVar(&ident, "ident", "", "Prefix of the generated types and functions, so a package can hold the loaders of "+
		"several objects: Probe gives ProbeObjects and LoadProbe, and probe keeps them unexported (default: none).")
	fs.Var(&types, "type", "BTF type to declare in Go besides those of the maps and variables, such as the event "+
		"struct a ring buffer carries; repeatable.")
	return func(_ context.Context, c *call) int {
		objectPath := c.args[0]
		if output == "" {
			base := filepath.Base(objectPath)
			base = strings.TrimSuffix(base, ".bpf.o")
			base = strings.TrimSuffix(base, ".o")
			output = base + "_bpf.go"
		}
		if pkg == "" {
			var err error
			if pkg, err = loaderPackage(output); err != nil {
				return c.errorf("resolve output path: %v", err)
			}
		}

		f, err := object.Read(objectPath)
		if err != nil {
			return c.errorf("%v", err)
		}
		contents, err := object.Validate(f, f)
		if err != nil {
			return c.errorf("%v", err)
		}
		declared, err := codegen.Types(contents, types)
		if err != nil {
			return c.errorf("%v", err)
		}
		src, err := codegen.Generate(contents, codegen.Options{
			Package: pkg, EmbedPath: computeEmbedPath(objectPath, output), Types: declared, Ident: ident,
		})
		if err != nil {
			return c.errorf("%v", err)
		}
		if err := files.Write(output, src); err != nil {
			return c.errorf("write %s: %v", output, err)
		}
		fmt.Fprintf(c.stdout, "wrote %s (%d programs, %d maps, %d variables, %d types)\n",
			output, len(contents.Programs), len(contents.Maps), len(contents.Variables), len(declared))
		return 0
	}
}

// loaderPackage returns the package of a loader written to output: $GOPACKAGE, which go generate sets to the package
// of the file that runs the command, if output is in the working directory, the directory go generate runs it in; or
// else the name of output's directory.
func loaderPackage(output string) (string, error) {
	abs, err := filepath.Abs(output)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(abs)
	if pkg := os.Getenv("GOPACKAGE"); pkg != "" {
		if wd, err := os.Getwd(); err == nil && wd == dir {
			return pkg, nil
		}
	}
	return filepath.Base(dir), nil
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
