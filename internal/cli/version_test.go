package cli

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestModuleVersion(t *testing.T) {
	tinybpf := func(version string, replace *debug.Module) *debug.Module {
		return &debug.Module{Path: modulePath, Version: version, Replace: replace}
	}
	tests := []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{"go install", &debug.BuildInfo{Main: *tinybpf("v0.9.0", nil)}, "v0.9.0"},
		{"go tool", &debug.BuildInfo{Main: debug.Module{Path: "my_probe", Version: "(devel)"}, Deps: []*debug.Module{{Path: "github.com/cilium/ebpf", Version: "v0.22.0"}, tinybpf("v0.9.0", nil)}}, "v0.9.0"},
		{"replaced dependency", &debug.BuildInfo{Main: debug.Module{Path: "my_probe"}, Deps: []*debug.Module{tinybpf("v0.0.0", &debug.Module{Path: "../tinybpf"})}}, "(dev)"},
		{"checkout without a version", &debug.BuildInfo{Main: *tinybpf("(devel)", nil)}, "(dev)"},
		{"not a dependency", &debug.BuildInfo{Main: debug.Module{Path: "other"}}, "(dev)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := moduleVersion(tt.info); got != tt.want {
				t.Errorf("moduleVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRunVersion(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		setup       func(t *testing.T)
		wantContain string
	}{
		{
			name:        "version subcommand",
			args:        []string{"version"},
			wantContain: "tinybpf",
		},
		{
			name:        "--version flag",
			args:        []string{"--version"},
			wantContain: "tinybpf",
		},
		{
			name: "shows injected version variable",
			args: []string{"version"},
			setup: func(t *testing.T) {
				t.Helper()
				old := Version
				Version = "v0.1.0-test"
				t.Cleanup(func() { Version = old })
			},
			wantContain: "v0.1.0-test",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setup != nil {
				tt.setup(t)
			}
			stdout, _, code := runCLI(t, tt.args...)
			if code != 0 {
				t.Fatalf("exit code: got %d, want 0", code)
			}
			if !strings.Contains(stdout, tt.wantContain) {
				t.Fatalf("expected %q in output, got: %q", tt.wantContain, stdout)
			}
		})
	}
}
