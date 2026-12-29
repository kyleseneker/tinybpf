package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestRunBuild(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		config   string // a tinybpf.json for --config; "" for none
		wantCode int
		wantErr  string
	}{
		{
			name:     "missing package",
			args:     []string{"build"},
			wantCode: 2,
			wantErr:  "tinybpf build takes <package> after its flags",
		},
		{
			name:     "--help",
			args:     []string{"build", "--help"},
			wantCode: 0,
		},
		{
			name:     "unsupported architecture",
			args:     []string{"build", "--arch", "386", "./bpf"},
			wantCode: 1,
			wantErr:  "tinybpf builds objects for amd64 and arm64 kernels, not 386",
		},
		{
			name:     "tinygo not found",
			args:     []string{"build", "--tinygo", testutil.BadPath("tinygo"), "./bpf"},
			wantCode: 1,
			wantErr:  "hint: install tinygo, or name it with --tinygo",
		},
		{
			name:     "the project config's tinygo, in its directory",
			args:     []string{"build", "./bpf"},
			config:   `{"toolchain": {"tinygo": "bin/tinygo"}}`,
			wantCode: 1,
			wantErr:  filepath.Join("bin", "tinygo") + ": no such file or directory\nhint: install tinygo, or name it with toolchain.tinygo",
		},
		{
			name:     "--tinygo, over the project config's",
			args:     []string{"build", "--tinygo", testutil.BadPath("tinygo"), "./bpf"},
			config:   `{"toolchain": {"tinygo": "bin/tinygo"}}`,
			wantCode: 1,
			wantErr:  testutil.BadPath("tinygo") + ": not a directory\nhint: install tinygo, or name it with --tinygo",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.args
			if tt.config != "" {
				path := testutil.WriteFile(t, t.TempDir(), "tinybpf.json", tt.config)
				args = append([]string{args[0], "--config", path}, args[1:]...)
			}
			_, stderr, code := runCLI(t, args...)
			if code != tt.wantCode {
				t.Fatalf("exit code: got %d, want %d, stderr=%s", code, tt.wantCode, stderr)
			}
			if tt.wantErr != "" && !strings.Contains(stderr, tt.wantErr) {
				t.Fatalf("expected %q in stderr, got: %s", tt.wantErr, stderr)
			}
		})
	}
}

func TestRunBuildHappyPath(t *testing.T) {
	tests := []struct {
		name       string
		funcName   string
		wantStdout string
	}{
		{
			name:       "link produces output file",
			funcName:   "my_prog",
			wantStdout: "wrote",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ir := testutil.SampleIR(tt.funcName)
			dir := t.TempDir()
			toolDir := testutil.FakeToolDir(t)

			irFile := testutil.WriteFile(t, dir, "program.ll", ir)

			args := append([]string{
				"link", "--input", irFile, "--output", filepath.Join(dir, "out.o"), "--verbose",
				"--section", tt.funcName + "=kprobe/sys_connect",
			}, testutil.FakeLLVMArgs(toolDir)...)

			stdout, stderr, code := runCLI(t, args...)
			if code != 0 {
				t.Fatalf("exit code: got %d, want 0, stderr=%s", code, stderr)
			}
			if !strings.Contains(stdout, tt.wantStdout) {
				t.Fatalf("expected %q in stdout, got: %s", tt.wantStdout, stdout)
			}
		})
	}
}
