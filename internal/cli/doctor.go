package cli

import (
	"context"
	"flag"
	"time"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/doctor"
	"github.com/kyleseneker/tinybpf/internal/llvm"
)

// doctorCommand registers doctor's flags, and returns its action, which checks the tools a build in the working
// directory would use.
func doctorCommand(fs *flag.FlagSet) action {
	var configPath string
	var flags tinybpf.Config
	var timeout time.Duration
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "Timeout for each version check.")
	registerConfigFlag(fs, &configPath)
	registerToolFlags(fs, &flags.Toolchain)
	registerTinyGoFlag(fs, &flags.Toolchain)
	return func(ctx context.Context, c *call) int {
		file, err := loadProjectConfig(configPath)
		if err != nil {
			return c.errorf("%v", err)
		}
		cfg := tinybpf.Defaults()
		cfg.Override(file)
		cfg.Override(flags)
		if err := doctor.Run(ctx, doctor.Config{
			Tools:   llvm.ToolOverrides(cfg.Toolchain),
			Arch:    cfg.Arch,
			Stdout:  settingsWriter{c.stdout, flags, file},
			Stderr:  c.stderr,
			Timeout: timeout,
		}); err != nil {
			return c.errorf("%s", nameSettings(err.Error(), flags, file))
		}
		return 0
	}
}
