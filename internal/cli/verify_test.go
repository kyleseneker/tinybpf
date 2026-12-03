package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func writeTestELF(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.o")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunVerify(t *testing.T) {
	tests := []struct {
		name     string
		setup    func(t *testing.T) []string
		wantCode int
		wantOut  string
		wantErr  string
	}{
		{
			name:     "--help",
			setup:    func(t *testing.T) []string { t.Helper(); return []string{"verify", "--help"} },
			wantCode: 0,
			wantErr:  "Usage:",
		},
		{
			name:     "missing input",
			setup:    func(t *testing.T) []string { t.Helper(); return []string{"verify"} },
			wantCode: 2,
			wantErr:  "--input is required",
		},
		{
			name: "valid BPF ELF",
			setup: func(t *testing.T) []string {
				t.Helper()
				p := writeTestELF(t, testutil.MinimalBPFELF())
				return []string{"verify", "--input", p}
			},
			wantCode: 0,
			wantOut:  "valid BPF ELF object",
		},
		{
			name: "non-ELF file",
			setup: func(t *testing.T) []string {
				t.Helper()
				p := filepath.Join(t.TempDir(), "bad.o")
				os.WriteFile(p, []byte("not an elf"), 0o600)
				return []string{"verify", "--input", p}
			},
			wantCode: 1,
			wantErr:  "error: reading ",
		},
		{
			name: "missing file",
			setup: func(t *testing.T) []string {
				t.Helper()
				return []string{"verify", "--input", testutil.BadPath("no-such.o")}
			},
			wantCode: 1,
			wantErr:  "error: reading ",
		},
		{
			name: "-i shorthand",
			setup: func(t *testing.T) []string {
				t.Helper()
				p := writeTestELF(t, testutil.MinimalBPFELF())
				return []string{"verify", "-i", p}
			},
			wantCode: 0,
			wantOut:  "valid BPF ELF object",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.setup(t)
			stdout, stderr, code := runCLI(t, args...)
			if code != tt.wantCode {
				t.Fatalf("exit code: got %d, want %d, stderr=%s", code, tt.wantCode, stderr)
			}
			if tt.wantOut != "" && !strings.Contains(stdout, tt.wantOut) {
				t.Fatalf("expected %q in stdout, got: %s", tt.wantOut, stdout)
			}
			if tt.wantErr != "" && !strings.Contains(stderr, tt.wantErr) {
				t.Fatalf("expected %q in stderr, got: %s", tt.wantErr, stderr)
			}
		})
	}
}
