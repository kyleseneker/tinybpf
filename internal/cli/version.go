package cli

import (
	"context"
	"flag"
	"fmt"
	"runtime/debug"
)

// Version is the CLI's version when set at build time via ldflags; otherwise it comes from the build information:
//
//	go build -ldflags "-X github.com/kyleseneker/tinybpf/internal/cli.Version=v0.1.0"
var Version = ""

// modulePath is the module whose version the CLI reports.
const modulePath = "github.com/kyleseneker/tinybpf"

// version returns Version, or the tinybpf module's version from the build information.
func version() string {
	if Version != "" {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "(dev)"
	}
	return moduleVersion(info)
}

// moduleVersion returns the tinybpf module's version: the main module's for go install, a dependency's for go tool,
// and "(dev)" for a replaced module or a build without a version.
func moduleVersion(info *debug.BuildInfo) string {
	m := &info.Main
	if m.Path != modulePath {
		m = nil
		for _, dep := range info.Deps {
			if dep.Path == modulePath {
				m = dep
				break
			}
		}
	}
	if m == nil || m.Replace != nil || m.Version == "" || m.Version == "(devel)" {
		return "(dev)"
	}
	return m.Version
}

// versionCommand returns version's action, which prints tinybpf's version.
func versionCommand(*flag.FlagSet) action {
	return func(_ context.Context, c *call) int {
		fmt.Fprintf(c.stdout, "tinybpf %s\n", version())
		return 0
	}
}
