package doctor

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func fakeToolOverrides(t *testing.T, script string) llvm.ToolOverrides {
	t.Helper()
	dir := t.TempDir()
	makeTool := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return llvm.ToolOverrides{
		LLVMLink: makeTool("llvm-link"),
		Opt:      makeTool("opt"),
		LLC:      makeTool("llc"),
	}
}

// addFakeToolsToPath creates fake external tools in a temp dir and prepends it to PATH.
func addFakeToolsToPath(t *testing.T, tools map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, script := range tools {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755)
	}
	old := os.Getenv("PATH")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+old)
}

func TestNormalizeConfig(t *testing.T) {
	tests := []struct {
		name  string
		cfg   Config
		check func(t *testing.T, cfg Config)
	}{
		{
			name: "nil writers default to non-nil",
			cfg:  Config{},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.Stdout == nil || cfg.Stderr == nil {
					t.Error("expected non-nil writers")
				}
			},
		},
		{
			name: "zero timeout defaults to 10s",
			cfg:  Config{},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.Timeout != 10*time.Second {
					t.Errorf("Timeout = %v, want 10s", cfg.Timeout)
				}
			},
		},
		{
			name: "negative timeout defaults to 10s",
			cfg:  Config{Timeout: -1},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.Timeout != 10*time.Second {
					t.Errorf("Timeout = %v, want 10s", cfg.Timeout)
				}
			},
		},
		{
			name: "explicit values preserved",
			cfg:  Config{Stdout: io.Discard, Stderr: io.Discard, Timeout: 30 * time.Second},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.Timeout != 30*time.Second {
					t.Errorf("Timeout = %v, want 30s", cfg.Timeout)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			normalizeConfig(&cfg)
			tt.check(t, cfg)
		})
	}
}

func TestRun(t *testing.T) {
	installs := llvm.InstallGlobs
	t.Cleanup(func() { llvm.InstallGlobs = installs })
	llvm.InstallGlobs = nil
	tests := []struct {
		name        string
		tools       func(t *testing.T) llvm.ToolOverrides
		tinygo      func(t *testing.T) string // the given tinygo; nil for PATH's
		setupPath   func(t *testing.T)
		nilWriters  bool
		wantErr     bool
		wantStdout  []string
		wantStderr  []string
		notInStdout []string
	}{
		{
			name: "prints tool paths and versions",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo fake-tool 1.0.0")
			},
			wantStdout: []string{"tinybpf doctor", "llvm-link:", "[OK]", "fake-tool 1.0.0"},
		},
		{
			name: "reports missing optional tools",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				tools := fakeToolOverrides(t, "echo fake-tool 1.0.0")
				return tools
			},
			setupPath:  func(t *testing.T) { t.Helper(); t.Setenv("PATH", t.TempDir()) },
			wantStdout: []string{"(not found"},
		},
		{
			name: "reports every check, then fails, when a required tool is missing",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				tools := fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
				tools.LLVMLink = testutil.BadPath("llvm-link")
				return tools
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": "echo 'tinygo version 0.45.0'"})
			},
			wantErr: true,
			wantStdout: []string{"llvm-link:     (unusable; see the error below)", "[OK]   opt:", "[OK]   llc:",
				"[OK]   tinygo:", "1 tool(s) unusable"},
		},
		{
			name: "warns of a TinyGo that refuses the Go on PATH",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": `case "$1" in
info) echo 'requires go version 1.26 through 1.27, got go1.30' >&2; exit 1;;
*) echo 'tinygo version 0.45.0 linux/amd64 (using go version go1.30.0 and LLVM version 22.1.4)';;
esac`})
			},
			wantStdout: []string{"TinyGo refuses the Go on PATH (requires go version 1.26 through 1.27, got go1.30)"},
		},
		{
			name: "warns of a TinyGo that can't build",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": `case "$1" in
info) echo 'error: could not find wasm-opt' >&2; exit 1;;
*) echo 'tinygo version 0.45.0';;
esac`})
			},
			wantStdout: []string{"TinyGo can't build: tinygo info failed: error: could not find wasm-opt"},
		},
		{
			name: "warns of another TinyGo release",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": "echo 'tinygo version 0.44.0 linux/amd64'"})
			},
			wantStdout: []string{"TinyGo 0.44.0 is not the TinyGo tinybpf supports, 0.45.x"},
		},
		{
			name: "version check failure",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "exit 1")
			},
			wantStderr: []string{"[FAIL]"},
		},
		{
			name:       "nil writers and default timeout",
			nilWriters: true,
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo ok")
			},
		},
		{
			name: "LLVM version on stderr",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo version-on-stderr >&2")
			},
			wantStdout: []string{"version-on-stderr"},
		},
		{
			name: "no LLVM version output",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "exit 0")
			},
			wantStdout: []string{"(no version output)"},
		},
		{
			name: "discovers optional tools",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				tools := fakeToolOverrides(t, "echo fake-tool 1.0.0")
				dir := filepath.Dir(tools.LLVMLink)
				for _, name := range []string{"llvm-ar", "llvm-objcopy"} {
					os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho fake-tool 1.0.0\n"), 0o755)
				}
				tools.LLVMAr = filepath.Join(dir, "llvm-ar")
				tools.Objcopy = filepath.Join(dir, "llvm-objcopy")
				return tools
			},
			wantStdout: []string{"llvm-ar:", "llvm-objcopy:"},
		},
		{
			name: "warns on old LLVM version",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'Ubuntu LLVM version 18.1.8'")
			},
			wantStdout: []string{"warnings:", "LLVM 18", "warning(s)"},
		},
		{
			name: "tinygo found",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{
					"tinygo": "echo 'tinygo version 0.45.0'",
				})
			},
			wantStdout: []string{"tinygo:", "[OK]   tinygo:", "0.45.0"},
		},
		{
			name: "tinygo not found",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath:  func(t *testing.T) { t.Helper(); t.Setenv("PATH", t.TempDir()) },
			wantStdout: []string{"tinygo:", "(not found)", "TinyGo is not installed"},
		},
		{
			name: "tinygo version check failure",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": "exit 1"})
			},
			wantStderr: []string{"[FAIL] tinygo"},
		},
		{
			name: "tinygo version on stderr",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": "echo 'tinygo version 0.45.0' >&2"})
			},
			wantStdout: []string{"0.45.0"},
		},
		{
			name: "tinygo no version output",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": "exit 0"})
			},
			wantStdout: []string{"(no version output)"},
		},
		{
			name: "pahole found",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{
					"tinygo": "echo 'tinygo version 0.45.0'",
					"pahole": "echo 'v1.27'",
				})
			},
			wantStdout: []string{"pahole:", "[OK]   pahole:", "v1.27"},
		},
		{
			name: "pahole not found warns",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{
					"tinygo": "echo 'tinygo version 0.45.0'",
				})
			},
			wantStdout: []string{"pahole:", "(not found, needed for --btf)", "dwarves"},
		},
		{
			name: "a given pahole, not PATH's",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				tools := fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
				tools.Pahole = filepath.Join(filepath.Dir(tools.LLVMLink), "pahole")
				os.WriteFile(tools.Pahole, []byte("#!/bin/sh\necho v1.27\n"), 0o755)
				return tools
			},
			setupPath:   func(t *testing.T) { t.Helper(); t.Setenv("PATH", t.TempDir()) },
			wantStdout:  []string{"[OK]   pahole: v1.27"},
			notInStdout: []string{"dwarves"},
		},
		{
			name: "a given tinygo, not PATH's",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			tinygo: func(t *testing.T) string {
				t.Helper()
				p := filepath.Join(t.TempDir(), "tinygo")
				os.WriteFile(p, []byte("#!/bin/sh\necho 'tinygo version 0.45.1'\n"), 0o755)
				return p
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": "echo 'tinygo version 0.45.0'"})
			},
			wantStdout:  []string{"[OK]   tinygo: tinygo version 0.45.1"},
			notInStdout: []string{"0.45.0"},
		},
		{
			name: "a given tinygo that isn't there",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			tinygo:     func(t *testing.T) string { t.Helper(); return testutil.BadPath("tinygo") },
			wantStdout: []string{"tinygo:", "(not found)", "tinygo not found at"},
		},
		{
			name: "all checks passed",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{
					"tinygo": "echo 'tinygo version 0.45.0'",
					"pahole": "echo 'v1.27'",
				})
			},
			wantStdout:  []string{"all checks passed"},
			notInStdout: []string{"warnings:"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setupPath != nil {
				tt.setupPath(t)
			}

			var stdout, stderr bytes.Buffer
			cfg := Config{
				Tools:   tt.tools(t),
				Stdout:  &stdout,
				Stderr:  &stderr,
				Timeout: 5 * time.Second,
			}
			if tt.tinygo != nil {
				cfg.TinyGo = tt.tinygo(t)
			}
			if tt.nilWriters {
				cfg.Stdout = nil
				cfg.Stderr = nil
				cfg.Timeout = 0
			}

			err := Run(context.Background(), cfg)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Run error = %v, want an error: %v", err, tt.wantErr)
			}
			for _, want := range tt.wantStdout {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("stdout missing %q, got:\n%s", want, stdout.String())
				}
			}
			for _, want := range tt.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr missing %q, got:\n%s", want, stderr.String())
				}
			}
			for _, absent := range tt.notInStdout {
				if strings.Contains(stdout.String(), absent) {
					t.Errorf("stdout should not contain %q, got:\n%s", absent, stdout.String())
				}
			}
		})
	}
}

func TestPrintSummary(t *testing.T) {
	tests := []struct {
		name        string
		warnings    []string
		failed      int
		wantContain []string
		notContain  []string
	}{
		{
			name:        "failed checks",
			warnings:    []string{"something is wrong"},
			failed:      2,
			wantContain: []string{"warnings:", "something is wrong", "2 tool(s) unusable, 1 warning(s)"},
			notContain:  []string{"all checks passed", "see above"},
		},
		{
			name:        "no warnings",
			warnings:    nil,
			wantContain: []string{"all checks passed"},
			notContain:  []string{"warnings:"},
		},
		{
			name:        "one warning",
			warnings:    []string{"something is wrong"},
			wantContain: []string{"warnings:", "something is wrong", "1 warning(s); see above"},
			notContain:  []string{"all checks passed"},
		},
		{
			name:        "multiple warnings",
			warnings:    []string{"first issue", "second issue"},
			wantContain: []string{"warnings:", "first issue", "second issue", "2 warning(s); see above"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			printSummary(&buf, tt.warnings, tt.failed)
			out := buf.String()
			for _, want := range tt.wantContain {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q, got:\n%s", want, out)
				}
			}
			for _, absent := range tt.notContain {
				if strings.Contains(out, absent) {
					t.Errorf("output should not contain %q, got:\n%s", absent, out)
				}
			}
		})
	}
}

func TestLLVMVersionWarning(t *testing.T) {
	const tg40 = "tinygo version 0.40.1 linux/amd64 (using go version go1.25.9 and LLVM version 20.1.1)"
	const tg44 = "tinygo version 0.44.0 darwin/arm64 (using go version go1.26.2 and LLVM version 22.1.4)"
	tests := []struct {
		name      string
		major     int
		tinygo    string
		wantEmpty bool
		wantSub   string
	}{
		{"zero is no warning", 0, tg44, true, ""},
		{"no tinygo: floor met", 22, "", true, ""},
		{"no tinygo: future version", 25, "", true, ""},
		{"no tinygo: old version warns", 18, "", false, "LLVM 18"},
		{"no tinygo: mentions minimum", 21, "", false, "LLVM 22+"},
		{"matches tinygo 0.40", 20, tg40, true, ""},
		{"newer than tinygo", 22, tg40, true, ""},
		{"matches tinygo 0.44", 22, tg44, true, ""},
		{"older than tinygo 0.44 warns", 20, tg44, false, "older than TinyGo's bundled LLVM 22"},
		{"older than tinygo suggests version", 21, tg44, false, "Install LLVM 22+"},
		{"unparseable tinygo falls back to floor", 22, "tinygo version weird", true, ""},
		{"unparseable tinygo, below floor", 20, "tinygo version weird", false, "LLVM 22+"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := llvmVersionWarning(tt.major, tt.tinygo)
			if tt.wantEmpty && got != "" {
				t.Fatalf("expected empty warning, got %q", got)
			}
			if !tt.wantEmpty && got == "" {
				t.Fatal("expected non-empty warning")
			}
			if tt.wantSub != "" && !strings.Contains(got, tt.wantSub) {
				t.Fatalf("warning missing %q, got %q", tt.wantSub, got)
			}
		})
	}
}

func TestTinygoVersionWarning(t *testing.T) {
	tests := []struct {
		name string
		line string
		want string // in the warning; "" for none
	}{
		{name: "the supported release", line: "tinygo version 0.45.0 linux/amd64 (using go version go1.26.2 and LLVM version 22.1.4)"},
		{name: "a later patch", line: "tinygo version 0.45.1 darwin/arm64"},
		{name: "an earlier release", line: "tinygo version 0.44.0 darwin/arm64", want: "TinyGo 0.44.0 is not the TinyGo tinybpf supports, 0.45.x"},
		{name: "a later release", line: "tinygo version 0.46.0 linux/amd64", want: "TinyGo 0.46.0"},
		{name: "a prefix of it", line: "tinygo version 0.450.0 linux/amd64", want: "TinyGo 0.450.0"},
		{name: "a development build", line: "tinygo version 0.46.0-dev-abc123 linux/amd64", want: "0.46.0-dev-abc123"},
		{name: "no version line", line: "(version check failed)"},
		{name: "none", line: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tinygoVersionWarning(tt.line)
			if (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) {
				t.Errorf("tinygoVersionWarning(%q) = %q, want one with %q", tt.line, got, tt.want)
			}
		})
	}
}

func TestParseLLVMMajor(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantMajor int
		wantOK    bool
	}{
		{"Ubuntu prefix", "Ubuntu LLVM version 22.1.4", 22, true},
		{"plain version", "LLVM version 18.1.8", 18, true},
		{"future version", "LLVM version 21.0.0", 21, true},
		{"major only", "LLVM version 20", 20, true},
		{"unrelated tool", "fake-tool 1.0.0", 0, false},
		{"empty string", "", 0, false},
		{"no digits after prefix", "LLVM version ", 0, false},
		{"non-numeric version", "LLVM version abc", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			major, ok := parseLLVMMajor(tt.input)
			if major != tt.wantMajor || ok != tt.wantOK {
				t.Fatalf("parseLLVMMajor(%q) = (%d, %v), want (%d, %v)",
					tt.input, major, ok, tt.wantMajor, tt.wantOK)
			}
		})
	}
}

func TestFirstNonEmptyLine(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty", "", ""},
		{"only newlines", "\n\n", ""},
		{"first line", "hello\nworld", "hello"},
		{"leading whitespace", "\n  first  \nsecond", "first"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := firstNonEmptyLine(tt.input); got != tt.want {
				t.Errorf("firstNonEmptyLine(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
