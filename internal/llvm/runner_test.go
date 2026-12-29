package llvm

import (
	"context"
	"errors"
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

func makeRequiredTools(t *testing.T, dir string) (link, opt, llc string) {
	t.Helper()
	return testutil.MakeFakeTool(t, dir, "llvm-link", "exit 0"), testutil.MakeFakeTool(t, dir, "opt", "exit 0"), testutil.MakeFakeTool(t, dir, "llc", "exit 0")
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
		{"allowed in a directory of any name", "/opt/R&D; $x/opt", false},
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
		testutil.MakeFakeTool(t, dir, name, "exit 0")
	}
	return dir
}

func TestFindTools(t *testing.T) {
	all := []string{"llvm-link", "opt", "llc", "llvm-ar", "tinygo"}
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
					LLVMAr: filepath.Join(dir, "llvm-ar"), TinyGo: filepath.Join(dir, "tinygo"),
				}
			},
			want: []string{"tools/llvm-link", "tools/opt", "tools/llc", "tools/llvm-ar", "tools/tinygo"},
		},
		{
			name: "every tool, past one that can't be used",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				dir := makeLLVMInstall(t, root, "tools", "opt", "llc")
				return ToolOverrides{LLVMLink: testutil.BadPath("llvm-link"), Opt: filepath.Join(dir, "opt"),
					LLC: filepath.Join(dir, "llc"), LLVMAr: testutil.BadPath("llvm-ar"), TinyGo: testutil.BadPath("tinygo")}
			},
			want: []string{"error", "tools/opt", "tools/llc", "error", "error"},
		},
		{
			name: "off PATH, from an LLVM installation, which TinyGo is never from",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				makeLLVMInstall(t, root, "usr/lib/llvm-22/bin", all...)
				setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
				return ToolOverrides{}
			},
			want: []string{"usr/lib/llvm-22/bin/llvm-link", "usr/lib/llvm-22/bin/opt", "usr/lib/llvm-22/bin/llc",
				"usr/lib/llvm-22/bin/llvm-ar", ""},
		},
		{
			name: "none installed",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				setInstallGlobs(t, root)
				return ToolOverrides{}
			},
			want: []string{"error", "error", "error", "", ""},
		},
		{
			name: "each LLVM tool from LLVMDir, and TinyGo by name from PATH",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				makeLLVMInstall(t, root, "usr/lib/llvm-23/bin", all...)
				t.Setenv("PATH", makeLLVMInstall(t, root, "path", "tinygo"))
				return ToolOverrides{LLVMDir: makeLLVMInstall(t, root, "llvm", all...), TinyGo: "tinygo"}
			},
			want: []string{"llvm/llvm-link", "llvm/opt", "llvm/llc", "llvm/llvm-ar", "path/tinygo"},
		},
		{
			name: "llvm-ar from elsewhere when LLVMDir lacks it, so that only a build that needs it fails",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				makeLLVMInstall(t, root, "usr/lib/llvm-23/bin", "llvm-ar")
				setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
				return ToolOverrides{LLVMDir: makeLLVMInstall(t, root, "llvm", "llvm-link", "opt", "llc")}
			},
			want: []string{"llvm/llvm-link", "llvm/opt", "llvm/llc", "usr/lib/llvm-23/bin/llvm-ar", ""},
		},
		{
			name: "a required tool LLVMDir lacks, which fails naming it",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				makeLLVMInstall(t, root, "usr/lib/llvm-23/bin", all...)
				setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
				return ToolOverrides{LLVMDir: makeLLVMInstall(t, root, "llvm", "opt", "llc")}
			},
			want: []string{"error", "llvm/opt", "llvm/llc", "usr/lib/llvm-23/bin/llvm-ar", ""},
		},
		{
			name: "each override over LLVMDir",
			setup: func(t *testing.T, root string) ToolOverrides {
				t.Helper()
				tools := makeLLVMInstall(t, root, "tools", "opt", "llvm-ar")
				return ToolOverrides{LLVMDir: makeLLVMInstall(t, root, "llvm", all...),
					Opt: filepath.Join(tools, "opt"), LLVMAr: filepath.Join(tools, "llvm-ar")}
			},
			want: []string{"llvm/llvm-link", "tools/opt", "llvm/llc", "tools/llvm-ar", ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("PATH", t.TempDir())
			setInstallGlobs(t, root)
			tools, found := FindTools(tt.setup(t, root))
			got := make([]string, len(found))
			paths := []string{tools.LLVMLink, tools.Opt, tools.LLC, tools.LLVMAr, tools.TinyGo}
			for i, f := range found {
				if paths[i] != f.Path {
					t.Errorf("Tools' path of %s = %q, want %q", f.Name, paths[i], f.Path)
				}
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
				ar := testutil.MakeFakeTool(t, dir, "llvm-ar", "exit 0")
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
				link := testutil.MakeFakeTool(t, dir, "llvm-link-18", "exit 0")
				opt := testutil.MakeFakeTool(t, dir, "opt-18", "exit 0")
				llc := testutil.MakeFakeTool(t, dir, "llc-18", "exit 0")
				return ToolOverrides{LLVMLink: link, Opt: opt, LLC: llc}
			},
		},
		{
			name: "rejects disallowed binary",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				bad := testutil.MakeFakeTool(t, t.TempDir(), "not-allowed", "exit 0")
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
				link := testutil.MakeFakeTool(t, dir, "llvm-link", "exit 0")
				return ToolOverrides{LLVMLink: link, Opt: testutil.BadPath("opt")}
			},
			wantErr: true,
		},
		{
			name: "missing llc",
			overrides: func(t *testing.T) ToolOverrides {
				t.Helper()
				dir := t.TempDir()
				link := testutil.MakeFakeTool(t, dir, "llvm-link", "exit 0")
				opt := testutil.MakeFakeTool(t, dir, "opt", "exit 0")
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
		return Tools{LLVMLink: testutil.MakeFakeTool(t, dir, "llvm-link", "exit 0"), Opt: testutil.MakeFakeTool(t, dir, "opt", "exit 0"),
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

func TestMajor(t *testing.T) {
	tests := []struct {
		name      string
		version   string
		wantMajor int
		wantOK    bool
	}{
		{"llvm-link's", "LLVM (http://llvm.org/):\n  LLVM version 22.1.4\n  Optimized build.\n", 22, true},
		{"Ubuntu's", "Ubuntu LLVM version 20.1.1", 20, true},
		{"TinyGo's", "tinygo version 0.45.0 linux/amd64 (using go version go1.26.2 and LLVM version 22.1.4)", 22, true},
		{"major only", "LLVM version 20", 20, true},
		{"another tool's", "fake-tool 1.0.0", 0, false},
		{"none", "", 0, false},
		{"no digits", "LLVM version ", 0, false},
		{"not a number", "LLVM version abc", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if major, ok := Major(tt.version); major != tt.wantMajor || ok != tt.wantOK {
				t.Errorf("Major(%q) = (%d, %v), want (%d, %v)", tt.version, major, ok, tt.wantMajor, tt.wantOK)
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
		isDone    bool // the caller's context is done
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
			errSubstr: "timed out after 10ms",
		},
		{
			name:    "a command the caller's context stops, which did not time out",
			timeout: 5 * time.Second,
			isDone:  true,
			run: func(ctx context.Context, _ string, _, _ []string) ([]byte, []byte, error) {
				<-ctx.Done()
				return nil, nil, errors.New("signal: terminated")
			},
			wantErr:   true,
			errSubstr: "signal: terminated",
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
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.isDone {
				cancel()
			}
			res, err := runWith(ctx, tt.timeout, nil, "/usr/bin/echo", []string{"test"}, tt.run)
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

func TestToolSpecFind(t *testing.T) {
	llc := toolSpec{name: "llc", llvm: true}
	llvmAr := toolSpec{name: "llvm-ar", llvm: true, note: "needed for .a inputs"}
	tinygo := toolSpec{name: "tinygo", note: "needed for package builds"}
	with := func(s toolSpec, override string) toolSpec { s.override = override; return s }
	tests := []struct {
		name    string
		spec    toolSpec // an override that starts with "ROOT/" is under root, which is the working directory
		tools   []string // executables under root
		files   []string // files under root that are not executable
		llvmDir string
		want    string // the path under root
		wantErr string
	}{
		{name: "a path", spec: with(llc, "ROOT/tools/llc"), tools: []string{"tools/llc"}, want: "tools/llc"},
		{name: "a path to a file that is not executable", spec: with(llc, "ROOT/tools/llc"), files: []string{"tools/llc"},
			wantErr: "is not executable"},
		{name: "a path to no file", spec: with(llc, "ROOT/tools/llc"), wantErr: "no such file"},
		{name: "a name, on PATH", spec: with(llc, "llc-22"), tools: []string{"path/llc-22"}, want: "path/llc-22"},
		{name: "its name, on PATH", spec: llc, tools: []string{"path/llc", "usr/lib/llvm-22/bin/llc"}, want: "path/llc"},
		{name: "its name, off PATH, in an LLVM installation", spec: llc, tools: []string{"usr/lib/llvm-22/bin/llc"},
			want: "usr/lib/llvm-22/bin/llc"},
		{name: "a required tool found nowhere", spec: llc, wantErr: "executable file not found"},
		{name: "an optional tool found nowhere", spec: llvmAr},
		{name: "an optional tool given, and found nowhere", spec: with(llvmAr, "ROOT/tools/llvm-ar"), wantErr: "no such file"},
		{name: "TinyGo by name, on PATH", spec: with(tinygo, "tinygo"), tools: []string{"path/tinygo"}, want: "path/tinygo"},
		{name: "TinyGo, never from LLVMDir or an LLVM installation", spec: tinygo, llvmDir: "llvm",
			tools: []string{"llvm/tinygo", "usr/lib/llvm-22/bin/tinygo"}},
		{name: "a required tool from LLVMDir, over PATH", spec: llc, llvmDir: "llvm", tools: []string{"llvm/llc", "path/llc"},
			want: "llvm/llc"},
		{name: "a required tool from LLVMDir, the working directory, over PATH", spec: llc, llvmDir: ".",
			tools: []string{"llc", "path/llc"}, want: "llc"},
		{name: "a required tool LLVMDir lacks", spec: llc, llvmDir: "llvm", tools: []string{"path/llc"},
			wantErr: "no such file"},
		{name: "an optional tool LLVMDir lacks, from PATH", spec: llvmAr, llvmDir: "llvm", tools: []string{"path/llvm-ar"},
			want: "path/llvm-ar"},
		{name: "a tool tinybpf does not run", spec: with(llc, "ROOT/tools/bash"), tools: []string{"tools/bash"},
			wantErr: "not in the allowed tool set"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			makeLLVMInstall(t, root, "path")
			for _, rel := range tt.tools {
				makeLLVMInstall(t, root, filepath.Dir(rel), filepath.Base(rel))
			}
			for _, rel := range tt.files {
				testutil.WriteFile(t, makeLLVMInstall(t, root, filepath.Dir(rel)), filepath.Base(rel), "data")
			}
			t.Setenv("PATH", filepath.Join(root, "path"))
			setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
			t.Chdir(root)
			spec := tt.spec
			spec.override = strings.Replace(spec.override, "ROOT", root, 1)
			got, err := spec.find(tt.llvmDir)
			if tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("find error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if got = strings.TrimPrefix(got, root+"/"); got != tt.want {
				t.Errorf("find = %q, want %q under root", got, tt.want)
			}
		})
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
		{"it's", `'it'"'"'s'`},
		{"/opt/llvm@22/bin/opt", "/opt/llvm@22/bin/opt"},
		{"-passes=default<O2>", "'-passes=default<O2>'"},
		{"/src/R&D/$x", "'/src/R&D/$x'"},
		{"/src/über", "/src/über"},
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
		notLLVM  bool     // whether the tool is not LLVM's
		want     string   // under root; "" for an error
	}{
		{name: "PATH's over an installation's", onPath: true, installs: []string{"usr/lib/llvm-22/bin"}, want: "path/llc"},
		{name: "off PATH, the newest installation's", installs: []string{"usr/lib/llvm-21/bin", "usr/lib/llvm-22/bin"},
			want: "usr/lib/llvm-22/bin/llc"},
		{name: "nowhere"},
		{name: "a tool not LLVM's, never an installation's", installs: []string{"usr/lib/llvm-22/bin"}, notLLVM: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			pathDir := makeLLVMInstall(t, root, "path")
			if tt.onPath {
				testutil.MakeFakeTool(t, pathDir, "llc", "exit 0")
			}
			t.Setenv("PATH", pathDir)
			for _, d := range tt.installs {
				makeLLVMInstall(t, root, d, "llc")
			}
			setInstallGlobs(t, root, "usr/lib/llvm-*/bin")
			got, err := lookPath("llc", !tt.notLLVM)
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
