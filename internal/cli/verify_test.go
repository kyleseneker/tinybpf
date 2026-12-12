package cli

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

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
			wantOut:  "Usage: tinybpf verify",
		},
		{
			name:     "no object",
			setup:    func(t *testing.T) []string { t.Helper(); return []string{"verify"} },
			wantCode: 2,
			wantErr:  "tinybpf verify takes <object> after its flags",
		},
		{
			name: "valid BPF ELF",
			setup: func(t *testing.T) []string {
				t.Helper()
				p := testutil.WriteFile(t, t.TempDir(), "test.o", testutil.ELF{}.Bytes())
				return []string{"verify", p}
			},
			wantCode: 0,
			wantOut:  "valid BPF ELF object",
		},
		{
			name: "non-ELF file",
			setup: func(t *testing.T) []string {
				t.Helper()
				p := testutil.WriteFile(t, t.TempDir(), "bad.o", "not an elf")
				return []string{"verify", p}
			},
			wantCode: 1,
			wantErr:  "error: reading ",
		},
		{
			name: "missing file",
			setup: func(t *testing.T) []string {
				t.Helper()
				return []string{"verify", testutil.BadPath("no-such.o")}
			},
			wantCode: 1,
			wantErr:  "error: reading ",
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
