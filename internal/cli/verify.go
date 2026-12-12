package cli

import (
	"context"
	"flag"
	"fmt"

	"github.com/kyleseneker/tinybpf/internal/object"
)

// verifyCommand returns verify's action, which validates a BPF ELF object offline.
func verifyCommand(*flag.FlagSet) action {
	return func(_ context.Context, c *call) int {
		path := c.args[0]
		f, err := object.Read(path)
		if err != nil {
			return c.errorf("%v", err)
		}
		if _, err := object.Validate(f, f); err != nil {
			return c.errorf("%v", err)
		}
		fmt.Fprintf(c.stdout, "%s: valid BPF ELF object\n", path)
		return 0
	}
}
