package cli

import (
	"context"
	"io"
	"time"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/doctor"
	"github.com/kyleseneker/tinybpf/internal/llvm"
)

// runDoctor checks the toolchain installation and version compatibility.
func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var flags tinybpf.Config
	var timeout time.Duration
	var configPath string

	fs := newFlagSet(stderr, "tinybpf doctor [flags]", "Check toolchain installation and version compatibility.")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "Timeout for each version check.")
	fs.StringVar(&configPath, "config", "", "Path to tinybpf.json project config (default: auto-discovered).")
	fs.StringVar(&flags.Toolchain.TinyGo, "tinygo", "", "Path to tinygo binary (default: discovered from PATH).")
	registerToolFlags(fs, &flags.Toolchain)

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	// The tools a build in this directory would use.
	file, err := loadProjectConfig(configPath)
	if err != nil {
		return cliErrorf(stderr, "%v", err)
	}
	cfg := tinybpf.Defaults()
	cfg.Override(file)
	cfg.Override(flags)

	if err := doctor.Run(ctx, doctor.Config{
		Tools:   llvm.ToolOverrides(cfg.Toolchain),
		Arch:    cfg.Arch,
		Stdout:  stdout,
		Stderr:  stderr,
		Timeout: timeout,
	}); err != nil {
		return cliErrorf(stderr, "%s", nameSettings(err.Error(), flags, file))
	}
	return 0
}
