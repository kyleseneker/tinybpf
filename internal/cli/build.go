package cli

import (
	"context"
	"io"

	"github.com/kyleseneker/tinybpf"
)

// runBuild compiles Go source to a BPF ELF object in one step.
func runBuild(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var configPath string
	var flags tinybpf.Config

	fs := newFlagSet(stderr, "tinybpf build [flags] <package>", "Compile Go source to a BPF ELF object in one step.")
	registerBuildFlags(fs, &flags, &configPath)
	fs.StringVar(&flags.Toolchain.TinyGo, "tinygo", "", "Path to tinygo binary (default: discovered from PATH).")
	fs.StringVar(&flags.Arch, "arch", "", "Architecture of the kernels the object is for: amd64 or arm64 (default: $GOARCH, or the host's).")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if fs.NArg() != 1 {
		return usageErrorf(fs, stderr, "exactly one package argument is required")
	}
	flags.Package = fs.Arg(0)

	file, err := loadProjectConfig(configPath)
	if err != nil {
		return cliErrorf(stderr, "%v", err)
	}
	return runBuildAndReport(ctx, file, flags, stdout, stderr)
}
