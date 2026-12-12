package llvm

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func makeTool(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func makeRequiredTools(t *testing.T, dir string) (link, opt, llc string) {
	t.Helper()
	return makeTool(t, dir, "llvm-link"), makeTool(t, dir, "opt"), makeTool(t, dir, "llc")
}

func TestValidateBinary(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{"allowed opt", "/usr/bin/opt", false},
		{"allowed llc", "/usr/local/bin/llc", false},
		{"allowed llvm-link-18", "/usr/bin/llvm-link-18", false},
		{"allowed tinygo", "/usr/bin/tinygo", false},
		{"rejects a tool tinybpf does not run", "/usr/bin/ld.lld", true},
		{"rejects shell semicolon", "/bin/sh;rm -rf /", true},
		{"rejects shell pipe", "/bin/opt|cat", true},
		{"rejects shell dollar", "/tmp/opt$HOME", true},
		{"rejects shell backtick", "/tmp/opt`id`", true},
		{"rejects disallowed binary", "/usr/bin/not-allowed", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateBinary(tt.path)
			if tt.wantErr && err == nil {
				t.Fatalf("expected error for %q", tt.path)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error for %q: %v", tt.path, err)
			}
		})
	}
}

func TestIsVersionSuffix(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"numeric", "18", true},
		{"dotted version", "17.0.6", true},
		{"zero", "0", true},
		{"empty", "", false},
		{"trailing dot", "18.", false},
		{"leading dot", ".18", false},
		{"alpha", "abc", false},
		{"mixed", "18a", false},
		{"dotted alpha", "18.0.a", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isVersionSuffix(tt.in); got != tt.want {
				t.Errorf("isVersionSuffix(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestToolEnv(t *testing.T) {
	t.Setenv("TINYBPF_TEST_VAR", "inherited")
	t.Setenv("GOOS", "darwin")
	tests := []struct {
		name string
		env  []string
		want map[string]string // each variable's value in the environment, as the tool reads it
	}{
		{
			name: "tinybpf's own, in English",
			want: map[string]string{"TINYBPF_TEST_VAR": "inherited", "GOOS": "darwin", "LC_ALL": "C"},
		},
		{
			name: "with env over tinybpf's own",
			env:  []string{"GOOS=linux", "GOARCH=arm64"},
			want: map[string]string{"TINYBPF_TEST_VAR": "inherited", "GOOS": "linux", "GOARCH": "arm64", "LC_ALL": "C"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := map[string]string{}
			for _, kv := range toolEnv(tt.env) {
				name, value, _ := strings.Cut(kv, "=")
				got[name] = value // a later variable of a name overrides an earlier one, as os/exec has it
			}
			for name, want := range tt.want {
				if got[name] != want {
					t.Errorf("%s = %q, want %q", name, got[name], want)
				}
			}
		})
	}
}

// setInstallGlobs makes InstallGlobs the patterns under root, for a test.
func setInstallGlobs(t *testing.T, root string, patterns ...string) {
	t.Helper()
	old := InstallGlobs
	t.Cleanup(func() { InstallGlobs = old })
	InstallGlobs = nil
	for _, p := range patterns {
		InstallGlobs = append(InstallGlobs, filepath.Join(root, p))
	}
}

// makeLLVMInstall makes the bin directory rel under root with the named tools, and returns it.
func makeLLVMInstall(t *testing.T, root, rel string, tools ...string) string {
	t.Helper()
	dir := filepath.Join(root, rel)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range tools {
		makeTool(t, dir, name)
	}
	return dir
}

func TestFindTools(t *testing.T) {
	all := []string{"llvm-link", "opt", "llc", "llvm-ar"}
	tests := []struct {
		name  string
		setup func(t *testing.T, root string) ToolOverrides
		want  []string // each tool's path under root, "" if not found, or "error"
	}{
		{
			name: "each from its override",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				dir := makeLLVMInstall(t, root, "tools", all...)
				return ToolOverrides{
					LLVMLink: filepath.Join(dir, "llvm-link"), Opt: filepath.Join(dir, "opt"), LLC: filepath.Join(dir, "llc"),
					LLVMAr: filepath.Join(dir, "llvm-ar"),
				}
			},
			want: []string{"tools/llvm-link", "tools/opt", "tools/llc", "tools/llvm-ar"},
		},
		{
			name: "every tool, past one that can't be used",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				dir := makeLLVMInstall(t, root, "tools", "opt", "llc")
				return ToolOverrides{LLVMLink: testutil.BadPath("llvm-link"), Opt: filepath.Join(dir, "opt"),
					LLC: filepath.Join(dir, "llc"), LLVMAr: testutil.BadPath("llvm-ar")}
			},
			want: []string{"error", "tools/opt", "tools/llc", "error"},
		},
		{
			name: "off PATH, from an LLVM installation",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				makeLLVMInstall(t, root, "usr/lib/llvm-22/bin", all...)
				setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
				return ToolOverrides{}
			},
			want: []string{"usr/lib/llvm-22/bin/llvm-link", "usr/lib/llvm-22/bin/opt", "usr/lib/llvm-22/bin/llc",
				"usr/lib/llvm-22/bin/llvm-ar"},
		},
		{
			name: "none installed",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				setInstallGlobs(t, root)
				return ToolOverrides{}
			},
			want: []string{"error", "error", "error", ""},
		},
		{
			name: "each from LLVMDir",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				makeLLVMInstall(t, root, "usr/lib/llvm-23/bin", all...)
				return ToolOverrides{LLVMDir: makeLLVMInstall(t, root, "llvm", all...)}
			},
			want: []string{"llvm/llvm-link", "llvm/opt", "llvm/llc", "llvm/llvm-ar"},
		},
		{
			name: "llvm-ar from elsewhere when LLVMDir lacks it, so that only a build that needs it fails",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				makeLLVMInstall(t, root, "usr/lib/llvm-23/bin", "llvm-ar")
				setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
				return ToolOverrides{LLVMDir: makeLLVMInstall(t, root, "llvm", "llvm-link", "opt", "llc")}
			},
			want: []string{"llvm/llvm-link", "llvm/opt", "llvm/llc", "usr/lib/llvm-23/bin/llvm-ar"},
		},
		{
			name: "a required tool LLVMDir lacks, which fails naming it",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				makeLLVMInstall(t, root, "usr/lib/llvm-23/bin", all...)
				setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
				return ToolOverrides{LLVMDir: makeLLVMInstall(t, root, "llvm", "opt", "llc")}
			},
			want: []string{"error", "llvm/opt", "llvm/llc", "usr/lib/llvm-23/bin/llvm-ar"},
		},
		{
			name: "each override over LLVMDir",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				tools := makeLLVMInstall(t, root, "tools", "opt", "llvm-ar")
				return ToolOverrides{LLVMDir: makeLLVMInstall(t, root, "llvm", all...),
					Opt: filepath.Join(tools, "opt"), LLVMAr: filepath.Join(tools, "llvm-ar")}
			},
			want: []string{"llvm/llvm-link", "tools/opt", "llvm/llc", "tools/llvm-ar"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("PATH", t.TempDir())
			setInstallGlobs(t, root)
			found := FindTools(tt.setup(t, root))
			got := make([]string, len(found))
			for i, f := range found {
				switch {
				case f.Err != nil:
					got[i] = "error"
				case f.Path != "":
					got[i], _ = filepath.Rel(root, f.Path)
				}
				if f.Name != all[i] || (f.Note == "") != (i < 3) {
					t.Errorf("tool %d = %+v, want %s, with a note if optional", i, f, all[i])
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("FindTools = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDiscoverTools(t *testing.T) {
	tests := []struct {
		name      string
		overrides func(t *testing.T) ToolOverrides
		wantErr   bool
		errSubstr string
		check     func(t *testing.T, tools Tools)
	}{
		{
			name: "all overrides",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				dir := t.TempDir()
				link, opt, llc := makeRequiredTools(t, dir)
				return ToolOverrides{LLVMLink: link, Opt: opt, LLC: llc}
			},
			check: func(t *testing.T, tools Tools) {
				t.Helper()
				if tools.LLVMLink == "" || tools.Opt == "" || tools.LLC == "" {
					t.Fatalf("required paths empty: %+v", tools)
				}
			},
		},
		{
			name: "with optional tools",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				dir := t.TempDir()
				link, opt, llc := makeRequiredTools(t, dir)
				ar := makeTool(t, dir, "llvm-ar")
				return ToolOverrides{LLVMLink: link, Opt: opt, LLC: llc, LLVMAr: ar}
			},
			check: func(t *testing.T, tools Tools) {
				t.Helper()
				if tools.LLVMAr == "" {
					t.Fatalf("optional tools not resolved: %+v", tools)
				}
			},
		},
		{
			name: "version-suffixed tools",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				dir := t.TempDir()
				link := makeTool(t, dir, "llvm-link-18")
				opt := makeTool(t, dir, "opt-18")
				llc := makeTool(t, dir, "llc-18")
				return ToolOverrides{LLVMLink: link, Opt: opt, LLC: llc}
			},
		},
		{
			name: "rejects disallowed binary",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				bad := makeTool(t, t.TempDir(), "not-allowed")
				return ToolOverrides{LLVMLink: bad}
			},
			wantErr:   true,
			errSubstr: "allowed tool set",
		},
		{
			name: "missing llvm-link",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				return ToolOverrides{LLVMLink: testutil.BadPath("llvm-link")}
			},
			wantErr: true,
		},
		{
			name: "missing opt",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				dir := t.TempDir()
				link := makeTool(t, dir, "llvm-link")
				return ToolOverrides{LLVMLink: link, Opt: testutil.BadPath("opt")}
			},
			wantErr: true,
		},
		{
			name: "missing llc",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				dir := t.TempDir()
				link := makeTool(t, dir, "llvm-link")
				opt := makeTool(t, dir, "opt")
				return ToolOverrides{LLVMLink: link, Opt: opt, LLC: testutil.BadPath("llc")}
			},
			wantErr: true,
		},
		{
			name: "bad llvm-ar override",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				dir := t.TempDir()
				link, opt, llc := makeRequiredTools(t, dir)
				return ToolOverrides{LLVMLink: link, Opt: opt, LLC: llc, LLVMAr: testutil.BadPath("llvm-ar")}
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			overrides := tt.overrides(t)
			tools, err := DiscoverTools(overrides)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
					t.Fatalf("expected %q in error, got: %v", tt.errSubstr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.check != nil {
				tt.check(t, tools)
			}
		})
	}
}

func TestToolsVersionHash(t *testing.T) {
	// tools returns tools whose --version prints llc's version, version, or fails if version is "".
	tools := func(t *testing.T, version string) Tools {
		t.Helper()
		dir := t.TempDir()
		script := "echo LLVM version " + version
		if version == "" {
			script = "exit 1"
		}
		return Tools{LLVMLink: makeTool(t, dir, "llvm-link"), Opt: makeTool(t, dir, "opt"),
			LLC: testutil.MakeFakeTool(t, dir, "llc", script)}
	}
	ctx := context.Background()
	base := tools(t, "22.1.0")
	tests := []struct {
		name     string
		tools    Tools
		wantSame bool
	}{
		{name: "the same versions, of tools elsewhere", tools: tools(t, "22.1.0"), wantSame: true},
		{name: "an upgraded llc", tools: tools(t, "22.1.1")},
		{name: "an llc that prints no version, which its path identifies", tools: tools(t, "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, want := tt.tools.VersionHash(ctx, 5*time.Second), base.VersionHash(ctx, 5*time.Second)
			if same := got == want; same != tt.wantSame {
				t.Errorf("VersionHash = %s, base's %s; same %v, want %v", got, want, same, tt.wantSame)
			}
		})
	}
}

func TestResolveOptional(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T) (override, name string)
		wantErr   bool
		errSubstr string
		check     func(t *testing.T, got string)
	}{
		{
			name: "valid override passes validation",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				return makeTool(t, t.TempDir(), "llvm-ar"), "llvm-ar"
			},
			check: func(t *testing.T, got string) {
				t.Helper()
				if got == "" {
					t.Fatal("expected non-empty path")
				}
			},
		},
		{
			name: "rejects disallowed name",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				bad := makeTool(t, t.TempDir(), "not-allowed")
				return bad, "llvm-ar"
			},
			wantErr:   true,
			errSubstr: "allowed tool set",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			override, name := tt.setup(t)
			got, err := resolveOptional(override, name)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
					t.Fatalf("expected %q in error, got: %v", tt.errSubstr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.check != nil {
				tt.check(t, got)
			}
		})
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		bin     string
		args    []string
		wantErr bool
		check   func(t *testing.T, res Result)
	}{
		{
			name: "success", timeout: 5 * time.Second,
			bin: "/bin/echo", args: []string{"hello"},
			check: func(t *testing.T, res Result) {
				t.Helper()
				if !strings.Contains(res.Stdout, "hello") {
					t.Fatalf("expected hello in stdout, got: %q", res.Stdout)
				}
				if !strings.Contains(res.Command, "echo") {
					t.Fatalf("expected echo in command, got: %q", res.Command)
				}
			},
		},
		{
			name: "failure", timeout: 5 * time.Second,
			bin: "/bin/sh", args: []string{"-c", "echo err >&2; exit 42"},
			wantErr: true,
			check: func(t *testing.T, res Result) {
				t.Helper()
				if !strings.Contains(res.Stderr, "err") {
					t.Fatalf("expected stderr, got: %q", res.Stderr)
				}
			},
		},
		{
			name: "default timeout", timeout: 0,
			bin: "/bin/echo", args: []string{"ok"},
			check: func(t *testing.T, res Result) {
				t.Helper()
				if !strings.Contains(res.Stdout, "ok") {
					t.Fatalf("unexpected stdout: %q", res.Stdout)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Run(context.Background(), tt.timeout, nil, tt.bin, tt.args...)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tt.check != nil {
				tt.check(t, res)
			}
		})
	}
}

func TestRunWith(t *testing.T) {
	tests := []struct {
		name      string
		timeout   time.Duration
		run       commandRunner
		wantErr   bool
		errSubstr string
		check     func(t *testing.T, res Result)
	}{
		{
			name:    "success",
			timeout: 5 * time.Second,
			run: func(_ context.Context, _ string, _, _ []string) ([]byte, []byte, error) {
				return []byte("hello\n"), nil, nil
			},
			check: func(t *testing.T, res Result) {
				t.Helper()
				if !strings.Contains(res.Stdout, "hello") {
					t.Fatalf("expected hello in stdout, got: %q", res.Stdout)
				}
			},
		},
		{
			name:    "failure captures stderr",
			timeout: 5 * time.Second,
			run: func(_ context.Context, _ string, _, _ []string) ([]byte, []byte, error) {
				return nil, []byte("err output"), fmt.Errorf("exit status 1")
			},
			wantErr: true,
			check: func(t *testing.T, res Result) {
				t.Helper()
				if !strings.Contains(res.Stderr, "err output") {
					t.Fatalf("expected stderr, got: %q", res.Stderr)
				}
			},
		},
		{
			name:    "timeout detection",
			timeout: 10 * time.Millisecond,
			run: func(ctx context.Context, _ string, _, _ []string) ([]byte, []byte, error) {
				<-ctx.Done()
				return nil, nil, ctx.Err()
			},
			wantErr:   true,
			errSubstr: "timed out",
		},
		{
			name:    "default timeout applied",
			timeout: 0,
			run: func(_ context.Context, _ string, _, _ []string) ([]byte, []byte, error) {
				return []byte("ok"), nil, nil
			},
			check: func(t *testing.T, res Result) {
				t.Helper()
				if !strings.Contains(res.Stdout, "ok") {
					t.Fatalf("unexpected stdout: %q", res.Stdout)
				}
			},
		},
		{
			name:    "command string recorded",
			timeout: 1 * time.Second,
			run: func(_ context.Context, _ string, _, _ []string) ([]byte, []byte, error) {
				return nil, nil, nil
			},
			check: func(t *testing.T, res Result) {
				t.Helper()
				if !strings.Contains(res.Command, "echo") {
					t.Fatalf("expected echo in command, got: %q", res.Command)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := runWith(context.Background(), tt.timeout, nil, "/usr/bin/echo", []string{"test"}, tt.run)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
					t.Fatalf("expected %q in error, got: %v", tt.errSubstr, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tt.check != nil {
				tt.check(t, res)
			}
		})
	}
}

func TestExecCommand(t *testing.T) {
	tests := []struct {
		name       string
		script     string
		cancel     bool
		grace      time.Duration // how long a cancelled command has to exit after SIGTERM, if not 200ms
		wantStdout string
		wantStderr string
		wantErr    bool
	}{
		{
			name:       "exits",
			script:     "echo out; echo err >&2",
			wantStdout: "out\n",
			wantStderr: "err\n",
		},
		{
			name:    "fails",
			script:  "exit 3",
			wantErr: true,
		},
		{
			// The shell runs a trap only between commands, and wait, unlike sleep, returns for one; the grace leaves
			// the trap time to run on a loaded machine.
			name:       "cancelled: SIGTERM first",
			script:     `trap 'echo term; exit 0' TERM; : > "$READY"; while :; do sleep 0.05 & wait $!; done`,
			cancel:     true,
			grace:      time.Minute,
			wantStdout: "term\n",
			wantErr:    true,
		},
		{
			name:    "cancelled, ignoring SIGTERM: killed",
			script:  `trap '' TERM; : > "$READY"; while :; do sleep 0.05; done`,
			cancel:  true,
			wantErr: true,
		},
	}
	defer func(grace time.Duration) { stopGrace = grace }(stopGrace)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stopGrace = 200 * time.Millisecond
			if tt.grace != 0 {
				stopGrace = tt.grace
			}
			ready := filepath.Join(t.TempDir(), "ready")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.cancel {
				go func() {
					for ctx.Err() == nil {
						if _, err := os.Stat(ready); err == nil {
							cancel()
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
				}()
			}
			env := []string{"READY=" + ready, "PATH=" + os.Getenv("PATH")}
			stdout, stderr, err := execCommand(ctx, "/bin/sh", []string{"-c", tt.script}, env)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error %v", err, tt.wantErr)
			}
			if string(stdout) != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout, tt.wantStdout)
			}
			if string(stderr) != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr, tt.wantStderr)
			}
		})
	}
}

func TestFindRequired(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T) string
		wantErr bool
		check   func(t *testing.T, got string)
	}{
		{
			name:  "absolute path",
			setup: func(t *testing.T) string { t.Helper(); return makeTool(t, t.TempDir(), "tool") },
			check: func(t *testing.T, got string) {
				t.Helper()
				if got == "" {
					t.Fatal("expected non-empty path")
				}
			},
		},
		{
			name: "absolute not executable",
			setup: func(t *testing.T) string {
				t.Helper()
				p := filepath.Join(t.TempDir(), "tool")
				os.WriteFile(p, []byte("data"), 0o600)
				return p
			},
			wantErr: true,
		},
		{
			name:    "absolute missing",
			setup:   func(t *testing.T) string { t.Helper(); return testutil.BadPath("tool") },
			wantErr: true,
		},
		{
			name: "PATH lookup",
			setup: func(t *testing.T) string {
				t.Helper()
				dir := t.TempDir()
				exe := filepath.Join(dir, "my-test-tool")
				os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755)
				t.Setenv("PATH", dir)
				return "my-test-tool"
			},
		},
		{
			name: "PATH missing",
			setup: func(t *testing.T) string {
				t.Helper()
				t.Setenv("PATH", t.TempDir())
				return "nonexistent-tool-xyz"
			},
			wantErr: true,
		},
		{
			name: "off PATH, in an LLVM installation",
			setup: func(t *testing.T) string {
				t.Helper()
				root := t.TempDir()
				makeLLVMInstall(t, root, "llvm-22/bin", "llc")
				setInstallGlobs(t, root, "llvm-*/bin")
				t.Setenv("PATH", t.TempDir())
				return "llc"
			},
			check: func(t *testing.T, got string) {
				t.Helper()
				if !strings.HasSuffix(got, filepath.Join("llvm-22", "bin", "llc")) {
					t.Fatalf("got %q, want the installation's llc", got)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			arg := tt.setup(t)
			got, err := findRequired(arg)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.check != nil {
				tt.check(t, got)
			}
		})
	}
}

func TestFindOptional(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T) (override, name string)
		wantErr bool
		check   func(t *testing.T, got string)
	}{
		{
			name: "empty not on PATH",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				t.Setenv("PATH", t.TempDir())
				return "", "no-such-tool-xyz"
			},
			check: func(t *testing.T, got string) {
				t.Helper()
				if got != "" {
					t.Fatalf("expected empty, got %q", got)
				}
			},
		},
		{
			name: "off PATH, in an LLVM installation",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				root := t.TempDir()
				makeLLVMInstall(t, root, "llvm-22/bin", "llvm-ar")
				setInstallGlobs(t, root, "llvm-*/bin")
				t.Setenv("PATH", t.TempDir())
				return "", "llvm-ar"
			},
			check: func(t *testing.T, got string) {
				t.Helper()
				if !strings.HasSuffix(got, filepath.Join("llvm-22", "bin", "llvm-ar")) {
					t.Fatalf("got %q, want the installation's llvm-ar", got)
				}
			},
		},
		{
			name: "found on PATH",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				dir := t.TempDir()
				os.WriteFile(filepath.Join(dir, "my-tool"), []byte("#!/bin/sh\n"), 0o755)
				t.Setenv("PATH", dir)
				return "", "my-tool"
			},
			check: func(t *testing.T, got string) {
				t.Helper()
				if got == "" {
					t.Fatal("expected tool to be found on PATH")
				}
			},
		},
		{
			name: "explicit override",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				exe := makeTool(t, t.TempDir(), "tool")
				return exe, "default"
			},
			check: func(t *testing.T, got string) {
				t.Helper()
				if got == "" {
					t.Fatal("expected non-empty path")
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			override, name := tt.setup(t)
			got, err := findOptional(override, name)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.check != nil {
				tt.check(t, got)
			}
		})
	}
}

func TestFirstNonEmpty(t *testing.T) {
	tests := []struct {
		val, fallback, want string
	}{
		{"val", "fallback", "val"},
		{"", "fallback", "fallback"},
		{"  ", "fallback", "fallback"},
	}
	for _, tt := range tests {
		if got := firstNonEmpty(tt.val, tt.fallback); got != tt.want {
			t.Errorf("firstNonEmpty(%q, %q) = %q, want %q", tt.val, tt.fallback, got, tt.want)
		}
	}
}

func TestFormatCommand(t *testing.T) {
	tests := []struct {
		name string
		env  []string
		bin  string
		args []string
		want string
	}{
		{
			name: "quoted path",
			bin:  "llc",
			args: []string{"-march=bpf", "input file.ll"},
			want: "llc -march=bpf 'input file.ll'",
		},
		{
			name: "variables before the tool, values quoted",
			env:  []string{"GOOS=linux", "GOFLAGS=-tags=a b"},
			bin:  "/opt/tinygo bin/tinygo",
			args: []string{"build"},
			want: "GOOS=linux GOFLAGS='-tags=a b' '/opt/tinygo bin/tinygo' build",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatCommand(tt.env, tt.bin, tt.args); got != tt.want {
				t.Fatalf("formatCommand = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", "''"},
		{"simple", "simple"},
		{"has space", "'has space'"},
	}
	for _, tt := range tests {
		got := shellQuote(tt.in)
		if got != tt.want {
			t.Errorf("shellQuote(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestInstalledLLVMDirs(t *testing.T) {
	tests := []struct {
		name  string
		dirs  []string // the bin directories that exist
		globs []string
		want  []string
	}{
		{
			name: "the unversioned Homebrew llvm, then the newest major first",
			dirs: []string{"usr/lib/llvm-18/bin", "usr/lib/llvm-22/bin", "brew/opt/llvm@21/bin", "brew/opt/llvm/bin",
				"usr/lib64/llvm19/bin"},
			globs: []string{"brew/opt/llvm/bin", "brew/opt/llvm@*/bin", "usr/lib/llvm-*/bin", "usr/lib64/llvm*/bin"},
			want: []string{"brew/opt/llvm/bin", "usr/lib/llvm-22/bin", "brew/opt/llvm@21/bin", "usr/lib64/llvm19/bin",
				"usr/lib/llvm-18/bin"},
		},
		{
			name:  "a pattern without matches",
			dirs:  []string{"usr/lib/llvm-22/bin"},
			globs: []string{"brew/opt/llvm/bin", "usr/lib/llvm-*/bin"},
			want:  []string{"usr/lib/llvm-22/bin"},
		},
		{
			name:  "none",
			globs: []string{"usr/lib/llvm-*/bin"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for _, d := range tt.dirs {
				makeLLVMInstall(t, root, d)
			}
			setInstallGlobs(t, root, tt.globs...)
			var got []string
			for _, d := range installedLLVMDirs() {
				rel, _ := filepath.Rel(root, d)
				got = append(got, rel)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("installedLLVMDirs = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLLVMDirMajor(t *testing.T) {
	tests := []struct {
		dir  string
		want int
	}{
		{"/usr/lib/llvm-22/bin", 22},
		{"/opt/homebrew/opt/llvm@21/bin", 21},
		{"/usr/lib64/llvm19/bin", 19},
		{"/opt/homebrew/opt/llvm/bin", math.MaxInt},
		{"/usr/lib/llvm-rc/bin", 0},
	}
	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			if got := llvmDirMajor(tt.dir); got != tt.want {
				t.Errorf("llvmDirMajor(%q) = %d, want %d", tt.dir, got, tt.want)
			}
		})
	}
}

func TestLookPath(t *testing.T) {
	tests := []struct {
		name     string
		onPath   bool
		installs []string // LLVM bin directories that have the tool
		want     string   // under root; "" for an error
	}{
		{name: "PATH's over an installation's", onPath: true, installs: []string{"usr/lib/llvm-22/bin"}, want: "path/llc"},
		{name: "off PATH, the newest installation's", installs: []string{"usr/lib/llvm-21/bin", "usr/lib/llvm-22/bin"},
			want: "usr/lib/llvm-22/bin/llc"},
		{name: "nowhere"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			pathDir := makeLLVMInstall(t, root, "path")
			if tt.onPath {
				makeTool(t, pathDir, "llc")
			}
			t.Setenv("PATH", pathDir)
			for _, d := range tt.installs {
				makeLLVMInstall(t, root, d, "llc")
			}
			setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
			got, err := lookPath("llc")
			if tt.want == "" {
				if err == nil {
					t.Fatalf("lookPath = %q, want an error", got)
				}
				return
			}
			if rel, _ := filepath.Rel(root, got); err != nil || rel != tt.want {
				t.Errorf("lookPath = %q, %v, want %s", rel, err, tt.want)
			}
		})
	}
}
