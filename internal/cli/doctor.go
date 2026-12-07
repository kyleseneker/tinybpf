package cli

import (
	"context"
	"io"
	"time"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/doctor"
)

// runDoctor checks the toolchain installation and version compatibility.
func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var toolchain tinybpf.Toolchain
	var timeout time.Duration
	var configPath string

	fs := newFlagSet(stderr, "tinybpf doctor [flags]", "Check toolchain installation and version compatibility.")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "Timeout for each version check.")
	fs.StringVar(&configPath, "config", "", "Path to tinybpf.json project config (default: auto-discovered).")
	fs.StringVar(&toolchain.TinyGo, "tinygo", "", "Path to tinygo binary (default: discovered from PATH).")
	registerToolFlags(fs, &toolchain)

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	// The tools a build in this directory would use.
	if err := loadProjectToolchain(fs, configPath, &toolchain); err != nil {
		return cliErrorf(stderr, "%v", err)
	}

	cfg := doctor.Config{
		Tools:   toolchain.ToolOverrides,
		TinyGo:  toolchain.TinyGo,
		Stdout:  stdout,
		Stderr:  stderr,
		Timeout: timeout,
	}

	if err := doctor.Run(ctx, cfg); err != nil {
		return cliErrorf(stderr, "%v", err)
	}
	return 0
}
