package cli

import (
	"context"
	"flag"

	"github.com/kyleseneker/tinybpf/internal/scaffold"
)

// initCommand returns init's action, which scaffolds a new BPF project in the current directory.
func initCommand(*flag.FlagSet) action {
	return func(_ context.Context, c *call) int {
		if err := scaffold.Run(scaffold.Config{Dir: ".", Program: c.args[0], Stdout: c.stdout}); err != nil {
			return c.errorf("%v", err)
		}
		return 0
	}
}
