package cli

import (
	"context"
	"flag"

	"github.com/kyleseneker/tinybpf"
)

// buildCommand registers build's flags, and returns its action, which compiles a Go package to a BPF ELF object.
func buildCommand(fs *flag.FlagSet) action {
	var configPath string
	var flags tinybpf.Config
	registerConfigFlag(fs, &configPath)
	registerBuildFlags(fs, &flags)
	fs.StringVar(&flags.Arch, "arch", "",
		"Architecture of the kernels the object is for: amd64 or arm64 (default: $GOARCH, or the host's).")
	registerTinyGoFlag(fs, &flags.Toolchain)
	return func(ctx context.Context, c *call) int {
		flags.Package = c.args[0]
		file, err := loadProjectConfig(configPath)
		if err != nil {
			return c.errorf("%v", err)
		}
		return buildAndReport(ctx, c, file, flags)
	}
}
