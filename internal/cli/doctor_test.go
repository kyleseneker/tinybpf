package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestRunDoctor(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T) []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{
			name: "success",
			setup: func(t *testing.T) []string {
				t.Helper()
				dir := t.TempDir()
				fakeTool := func(name string) string {
					p := filepath.Join(dir, name)
					os.WriteFile(p, []byte("#!/bin/sh\necho ok\n"), 0o755)
					return p
				}
				return []string{
					"doctor",
					"--llvm-link", fakeTool("llvm-link"),
					"--opt", fakeTool("opt"),
					"--llc", fakeTool("llc"),
				}
			},
			wantCode: 0,
		},
		{
			name: "the project config's tools, under its flags",
			setup: func(t *testing.T) []string {
				t.Helper()
				dir := t.TempDir()
				for _, name := range []string{"llvm-link", "opt", "llc"} {
					os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho project-llvm 22\n"), 0o755)
				}
				cfgPath := filepath.Join(dir, "tinybpf.json")
				os.WriteFile(cfgPath, []byte(`{"toolchain": {"llvm_dir": ".", "llc": "./missing-llc"}}`), 0o600)
				return []string{"doctor", "--config", cfgPath, "--llc", filepath.Join(dir, "llc")}
			},
			wantCode: 0,
			wantOut:  "[OK]   llvm-link: project-llvm 22",
		},
		{
			name: "the project config's missing tool",
			setup: func(t *testing.T) []string {
				t.Helper()
				cfgPath := filepath.Join(t.TempDir(), "tinybpf.json")
				os.WriteFile(cfgPath, []byte(`{"toolchain": {"llvm_dir": "llvm"}}`), 0o600)
				return []string{"doctor", "--config", cfgPath}
			},
			wantCode: 1,
			wantErr:  filepath.Join("llvm", "llvm-link"),
		},
		{
			name: "missing tool",
			setup: func(t *testing.T) []string {
				t.Helper()
				return []string{"doctor", "--llvm-link", testutil.BadPath("llvm-link")}
			},
			wantCode: 1,
			wantErr:  "llvm-link",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.setup(t)
			stdout, stderr, code := runCLI(t, args...)
			if code != tt.wantCode {
				t.Fatalf("exit code: got %d, want %d, stderr=%s", code, tt.wantCode, stderr)
			}
			if !strings.Contains(stdout, tt.wantOut) {
				t.Fatalf("expected %q in stdout, got: %s", tt.wantOut, stdout)
			}
			if tt.wantErr != "" && !strings.Contains(stderr, tt.wantErr) {
				t.Fatalf("expected %q in stderr, got: %s", tt.wantErr, stderr)
			}
		})
	}
}
