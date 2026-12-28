package doctor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func fakeToolOverrides(t *testing.T, script string) llvm.ToolOverrides {
	t.Helper()
	dir := t.TempDir()
	return llvm.ToolOverrides{
		LLVMLink: testutil.MakeFakeTool(t, dir, "llvm-link", script),
		Opt:      testutil.MakeFakeTool(t, dir, "opt", script),
		LLC:      testutil.MakeFakeTool(t, dir, "llc", script),
	}
}

// addFakeToolsToPath creates fake external tools in a temp dir and prepends it to PATH.
func addFakeToolsToPath(t *testing.T, tools map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, script := range tools {
		testutil.MakeFakeTool(t, dir, name, script)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestNormalizeConfig(t *testing.T) {
	tests := []struct {
		name  string
		cfg   Config
		check func(t *testing.T, cfg Config)
	}{
		{
			name: "a nil writer defaults to a non-nil one",
			cfg:  Config{},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.Stdout == nil {
					t.Error("expected a non-nil writer")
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
			cfg:  Config{Stdout: io.Discard, Timeout: 30 * time.Second},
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
		nilWriter   bool
		wantErr     bool
		wantErrText string // in the error, if there is one
		wantStdout  []string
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
			wantStdout: []string{"llvm-ar:", "(not found, needed for .a inputs)"},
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
			name: "tools whose version check fails are unusable",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'no libLLVM.so' >&2; exit 1")
			},
			wantErr:     true,
			wantErrText: "exit status 1: no libLLVM.so",
			wantStdout:  []string{"[FAIL] llvm-link:", "[FAIL] opt:", "[FAIL] llc:", "3 tool(s) unusable"},
			notInStdout: []string{"all checks passed", "[OK]   llc"},
		},
		{
			name: "a context canceled during a version check, which is no tool's fault",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, `: > "$CANCEL"; exec sleep 60`)
			},
			wantErr:     true,
			wantErrText: "context canceled",
			notInStdout: []string{"unusable, "},
		},
		{
			name: "a context canceled during tinygo info, which is no warning",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": `case "$1" in
info) : > "$CANCEL"; exec sleep 60;;
*) echo 'tinygo version 0.45.0';;
esac`})
			},
			wantErr:     true,
			wantErrText: "context canceled",
			wantStdout:  []string{"[OK]   tinygo:"},
			notInStdout: []string{"warning"},
		},
		{
			name:      "nil writer and default timeout",
			nilWriter: true,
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
				tools.LLVMAr = testutil.MakeFakeTool(t, filepath.Dir(tools.LLVMLink), "llvm-ar", "echo fake-tool 1.0.0")
				return tools
			},
			wantStdout: []string{"llvm-ar:"},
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
			name: "warns on an old LLVM that prints its version second, as LLVM's own releases do",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM (http://llvm.org/):'; echo '  LLVM version 18.1.8'")
			},
			setupPath:  func(t *testing.T) { t.Helper(); t.Setenv("PATH", t.TempDir()) },
			wantStdout: []string{"[OK]   llc: LLVM version 18.1.8", "LLVM 18 detected"},
		},
		{
			name: "an llc without the BPF target is unusable",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'; echo '  Registered Targets:'; echo '    arm - ARM'")
			},
			wantErr:     true,
			wantErrText: "was built without the BPF target",
			wantStdout:  []string{"[OK]   opt:", "[FAIL] llc:", "1 tool(s) unusable"},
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
			wantStdout: []string{"tinygo:", "(not found, needed for package builds)", "TinyGo is not installed"},
		},
		{
			name: "a TinyGo whose version check fails is unusable",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": "exit 1"})
			},
			wantErr:     true,
			wantErrText: "tinygo version: exit status 1",
			wantStdout:  []string{"[OK]   llc:", "[FAIL] tinygo:", "1 tool(s) unusable"},
			notInStdout: []string{"[OK]   tinygo", "TinyGo is not installed"},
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
			name: "a given tinygo, not PATH's",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			tinygo: func(t *testing.T) string {
				t.Helper()
				return testutil.MakeFakeTool(t, t.TempDir(), "tinygo", "echo 'tinygo version 0.45.1'")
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
			wantErr:    true,
			wantStdout: []string{"tinygo:", "(unusable; see the error below)", "1 tool(s) unusable"},
		},
		{
			name: "all checks passed, TinyGo's for Linux on the build's architecture",
			tools: func(t *testing.T) llvm.ToolOverrides {
				t.Helper()
				return fakeToolOverrides(t, "echo 'LLVM version 22.1.4'")
			},
			setupPath: func(t *testing.T) {
				t.Helper()
				addFakeToolsToPath(t, map[string]string{"tinygo": `case "$1" in
info) [ "$GOOS/$GOARCH" = linux/arm64 ] || { echo "built for $GOOS/$GOARCH" >&2; exit 1; };;
*) echo 'tinygo version 0.45.0';;
esac`})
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
			cancelFile := filepath.Join(t.TempDir(), "cancel") // a tool that makes it cancels the caller's context
			t.Setenv("CANCEL", cancelFile)

			var stdout bytes.Buffer
			cfg := Config{
				Tools:   tt.tools(t),
				Arch:    "arm64",
				Stdout:  &stdout,
				Timeout: time.Minute, // a machine busy with other tests can take seconds to start a tool
			}
			if tt.tinygo != nil {
				cfg.Tools.TinyGo = tt.tinygo(t)
			}
			if tt.nilWriter {
				cfg.Stdout = nil
				cfg.Timeout = 0
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				for ctx.Err() == nil {
					if _, err := os.Stat(cancelFile); err == nil {
						cancel()
					}
					time.Sleep(time.Millisecond)
				}
			}()
			err := Run(ctx, cfg)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Run error = %v, want an error: %v", err, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), tt.wantErrText) {
				t.Errorf("Run error = %q, want one containing %q", err, tt.wantErrText)
			}
			for _, want := range tt.wantStdout {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("stdout missing %q, got:\n%s", want, stdout.String())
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

func TestVersionWarning(t *testing.T) {
	const tinygo22 = "tinygo version 0.45.0 darwin/arm64 (using go version go1.26.2 and LLVM version 22.1.4)"
	tests := []struct {
		name   string
		major  int    // the LLVM tools' major version; 0 for none
		tinygo string // TinyGo's version line; "" for no TinyGo
		want   string // in the warning; "" for none
	}{
		{name: "TinyGo's LLVM", major: 22, tinygo: tinygo22},
		{name: "newer than TinyGo's", major: 23, tinygo: tinygo22},
		{name: "older than TinyGo's", major: 20, tinygo: tinygo22,
			want: "llvm-link is LLVM 20's, older than TinyGo's LLVM 22, whose IR it can't read; install LLVM 22 or newer"},
		{name: "a Go newer than tinybpf's", major: 22, tinygo: "tinygo version 0.45.0 (using go version go1.999.1 and LLVM version 22.1.4)",
			want: "can't read the source of go1.999.1"},
		{name: "no TinyGo, at the floor", major: 22},
		{name: "no TinyGo, newer", major: 25},
		{name: "no TinyGo, below the floor", major: 18, want: "LLVM 18 detected; tinybpf requires LLVM 22+"},
		{name: "a TinyGo that names no LLVM, below the floor", major: 20, tinygo: "tinygo version weird",
			want: "LLVM 20 detected"},
		{name: "no LLVM version", tinygo: tinygo22},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := "echo fake-tool"
			if tt.major > 0 {
				script = fmt.Sprintf("echo 'LLVM version %d.1.0'", tt.major)
			}
			o := fakeToolOverrides(t, script)
			tools := llvm.Tools{LLVMLink: o.LLVMLink, Opt: o.Opt, LLC: o.LLC}
			if tt.tinygo != "" {
				tools.TinyGo = testutil.MakeFakeTool(t, t.TempDir(), "tinygo", "echo '"+tt.tinygo+"'")
			}
			got := versionWarning(context.Background(), Config{Timeout: 5 * time.Second}, tools, tt.major, tt.tinygo)
			if (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) {
				t.Errorf("versionWarning = %q, want one with %q", got, tt.want)
			}
		})
	}
}

func TestTinygoVersionWarning(t *testing.T) {
	env, err := os.ReadFile(filepath.Join(testutil.Root, "toolchain.env"))
	if err != nil {
		t.Fatal(err)
	}
	supported := regexp.MustCompile(`(?m)^TINYGO_VERSION=(\S+)$`).FindSubmatch(env)
	if supported == nil {
		t.Fatal("toolchain.env gives no TINYGO_VERSION")
	}
	tests := []struct {
		name string
		line string
		want string // in the warning; "" for none
	}{
		{name: "toolchain.env's release", line: "tinygo version " + string(supported[1]) + " linux/amd64 (using go version go1.26.2)"},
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

func TestVersionLine(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want string
	}{
		{"empty", "\n", "(no version output)"},
		{"a distribution's LLVM", "Ubuntu LLVM version 20.1.1\n  Optimized build.\n", "Ubuntu LLVM version 20.1.1"},
		{"LLVM's own release", "LLVM (http://llvm.org/):\n  LLVM version 22.1.0\n  Optimized build.\n", "LLVM version 22.1.0"},
		{"TinyGo", "tinygo version 0.45.0 linux/amd64 (using go version go1.27.0 and LLVM version 22.1.0)\n",
			"tinygo version 0.45.0 linux/amd64 (using go version go1.27.0 and LLVM version 22.1.0)"},
		{"no LLVM version", "\ntool 1.0\nmore\n", "tool 1.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionLine(tt.out); got != tt.want {
				t.Errorf("versionLine(%q) = %q, want %q", tt.out, got, tt.want)
			}
		})
	}
}

func TestLacksBPF(t *testing.T) {
	const targets = "LLVM version 22.1.4\n\n  Registered Targets:\n    arm         - ARM\n"
	tests := []struct {
		name string
		out  string
		want bool
	}{
		{"BPF", targets + "    bpf         - BPF (host endian)\n    bpfeb       - BPF (big endian)\n", false},
		{"other targets only", targets, true},
		{"no target list", "LLVM version 22.1.4\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := lacksBPF(tt.out); got != tt.want {
				t.Errorf("lacksBPF(%q) = %v, want %v", tt.out, got, tt.want)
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
