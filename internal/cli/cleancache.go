package cli

import (
	"context"
	"flag"
	"fmt"

	"github.com/kyleseneker/tinybpf/internal/cache"
)

// cleanCacheCommand returns clean-cache's action, which removes every cached build artifact.
func cleanCacheCommand(*flag.FlagSet) action {
	return func(_ context.Context, c *call) int {
		s, err := cache.Open()
		if err != nil {
			return c.errorf("opening cache: %v", err)
		}
		if err := s.Clean(); err != nil {
			return c.errorf("cleaning cache: %v", err)
		}
		fmt.Fprintf(c.stdout, "cleaned cache: %s\n", s.Dir())
		return 0
	}
}
