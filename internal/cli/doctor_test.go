package cli

import (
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
				for _, name := range []string{"llvm-link", "opt", "llc"} {
					testutil.MakeFakeTool(t, dir, name, "echo ok")
				}
				return append([]string{"doctor"}, testutil.FakeLLVMArgs(dir)...)
			},
			wantCode: 0,
		},
		{
			name: "the project config's tools, under its flags",
			setup: func(t *testing.T) []string {
				t.Helper()
				dir := t.TempDir()
				for _, name := range []string{"llvm-link", "opt", "llc"} {
					testutil.MakeFakeTool(t, dir, name, "echo project-llvm 22")
				}
				cfgPath := testutil.WriteFile(t, dir, "tinybpf.json", `{"toolchain": {"llvm_dir": ".", "llc": "./missing-llc"}}`)
				return []string{"doctor", "--config", cfgPath, "--llc", filepath.Join(dir, "llc")}
			},
			wantCode: 0,
			wantOut:  "[OK]   llvm-link: project-llvm 22",
		},
		{
			name: "the project config's missing tool",
			setup: func(t *testing.T) []string {
				t.Helper()
				cfgPath := testutil.WriteFile(t, t.TempDir(), "tinybpf.json", `{"toolchain": {"llvm_dir": "llvm"}}`)
				return []string{"doctor", "--config", cfgPath}
			},
			wantCode: 1,
			wantErr:  filepath.Join("llvm", "llvm-link"),
		},
		{
			name: "a warning, with the settings it names named as the CLI sets them",
			setup: func(t *testing.T) []string {
				t.Helper()
				dir := t.TempDir()
				for _, name := range []string{"llvm-link", "opt", "llc"} {
					testutil.MakeFakeTool(t, dir, name, "echo 'LLVM version 16.0.6'")
				}
				tinygo := testutil.MakeFakeTool(t, dir, "tinygo",
					"echo 'tinygo version 0.45.0 linux/amd64 (using go version go1.26.2 and LLVM version 22.1.4)'")
				return append([]string{"doctor", "--tinygo", tinygo}, testutil.FakeLLVMArgs(dir)...)
			},
			wantOut: "install LLVM 22 or newer, or name its directory with --llvm-dir or toolchain.llvm_dir",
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
