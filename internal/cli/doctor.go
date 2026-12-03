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

	fs := newFlagSet(stderr, "tinybpf doctor [flags]", "Check toolchain installation and version compatibility.")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "Timeout for each version check.")
	registerToolFlags(fs, &toolchain)

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	cfg := doctor.Config{
		Tools:   toolchain.ToolOverrides,
		Stdout:  stdout,
		Stderr:  stderr,
		Timeout: timeout,
	}

	if err := doctor.Run(ctx, cfg); err != nil {
		return cliErrorf(stderr, "%v", err)
	}
	return 0
}
