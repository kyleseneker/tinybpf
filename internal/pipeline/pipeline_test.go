package pipeline

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/cache"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func makeFakeTool(t *testing.T, dir, name, script string) string {
	t.Helper()
	return testutil.MakeFakeTool(t, dir, name, script)
}

var (
	copyToolScript = testutil.CopyToolScript
	llcElfScript   = testutil.LLCELFScript
	testIR         = testutil.SampleIR("handle_connect")
)

type pipelineEnv struct {
	Dir     string
	ToolDir string
	Input   string
	Output  string
	Tools   llvm.ToolOverrides
}

func newPipelineEnv(t *testing.T) *pipelineEnv {
	t.Helper()
	tmp := t.TempDir()
	toolDir := filepath.Join(tmp, "tools")
	os.MkdirAll(toolDir, 0o755)

	input := filepath.Join(tmp, "input.ll")
	os.WriteFile(input, []byte(testIR), 0o600)

	makeFakeTool(t, toolDir, "llvm-link", copyToolScript)
	makeFakeTool(t, toolDir, "opt", copyToolScript)
	makeFakeTool(t, toolDir, "llc", llcElfScript)

	return &pipelineEnv{
		Dir:     tmp,
		ToolDir: toolDir,
		Input:   input,
		Output:  filepath.Join(tmp, "output.o"),
		Tools: llvm.ToolOverrides{
			LLVMLink: filepath.Join(toolDir, "llvm-link"),
			Opt:      filepath.Join(toolDir, "opt"),
			LLC:      filepath.Join(toolDir, "llc"),
		},
	}
}

func (e *pipelineEnv) cfg() Config {
	return Config{
		Inputs:   []string{e.Input},
		Output:   e.Output,
		Sections: map[string]string{"handle_connect": "kprobe/sys_connect"},
		Tools:    e.Tools,
		Timeout:  10 * time.Second,
		Stdout:   &bytes.Buffer{},
		Stderr:   &bytes.Buffer{},
	}
}

func TestRunValidation(t *testing.T) {
	tests := []struct {
		name  string
		cfg   Config
		stage diag.Stage
	}{
		{
			name:  "no inputs",
			cfg:   Config{Output: "out.o"},
			stage: diag.StageInput,
		},
		{
			name: "empty output",
			cfg: Config{
				Inputs: []string{filepath.Join(t.TempDir(), "in.ll")},
				Output: "   ",
			},
			stage: diag.StageInput,
		},
		{
			name: "unsupported input extension",
			cfg: func() Config {
				tmp := t.TempDir()
				p := filepath.Join(tmp, "foo.txt")
				os.WriteFile(p, []byte("nope"), 0o600)
				return Config{Inputs: []string{p}, Output: filepath.Join(tmp, "out.o")}
			}(),
			stage: diag.StageInput,
		},
		{
			name: "missing tool",
			cfg: func() Config {
				tmp := t.TempDir()
				p := filepath.Join(tmp, "in.ll")
				os.WriteFile(p, []byte("target triple = \"bpf\"\n"), 0o600)
				return Config{
					Inputs: []string{p},
					Output: filepath.Join(tmp, "out.o"),
					Tools:  llvm.ToolOverrides{LLVMLink: testutil.BadPath("llvm-link")},
				}
			}(),
			stage: diag.StageDiscover,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Run(context.Background(), tt.cfg)
			if err == nil {
				t.Fatal("expected error")
			}
			if !diag.IsStage(err, tt.stage) {
				t.Fatalf("expected stage %v, got: %v", tt.stage, err)
			}
		})
	}
}

func TestRunStageFailures(t *testing.T) {
	tests := []struct {
		name      string
		failTool  string
		wantStage diag.Stage
	}{
		{"link", "llvm-link", diag.StageLink},
		{"opt", "opt", diag.StageOpt},
		{"codegen", "llc", diag.StageCodegen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newPipelineEnv(t)
			makeFakeTool(t, env.ToolDir, tt.failTool, "echo fail >&2; exit 1")

			_, err := Run(context.Background(), env.cfg())
			if err == nil {
				t.Fatal("expected error")
			}
			if !diag.IsStage(err, tt.wantStage) {
				t.Fatalf("expected stage %v, got: %v", tt.wantStage, err)
			}
		})
	}
}

func TestRunErrors(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(t *testing.T, env *pipelineEnv, cfg *Config)
		wantStage diag.Stage
	}{
		{
			name: "transform error",
			setup: func(t *testing.T, env *pipelineEnv, cfg *Config) {
				t.Helper()
				os.WriteFile(env.Input, []byte("@x = global i32 0\n"), 0o600)
			},
			wantStage: diag.StageTransform,
		},
		{
			name: "elfcheck error",
			setup: func(t *testing.T, env *pipelineEnv, cfg *Config) {
				t.Helper()
				makeFakeTool(t, env.ToolDir, "llc", `
out=""
for arg in "$@"; do case "$arg" in -o) n=1;; *) [ "${n:-}" = 1 ] && { out="$arg"; n=0; };; esac; done
echo "not-an-elf" > "$out"; exit 0`)
			},
		},
		{
			name: "make workdir error",
			setup: func(t *testing.T, _ *pipelineEnv, cfg *Config) {
				t.Helper()
				cfg.TempDir = testutil.BadPath()
			},
			wantStage: diag.StageInput,
		},
		{
			name: "normalize error",
			setup: func(t *testing.T, env *pipelineEnv, cfg *Config) {
				t.Helper()
				objInput := filepath.Join(env.Dir, "input.o")
				os.WriteFile(objInput, []byte("obj-data"), 0o600)
				cfg.Inputs = []string{objInput}
			},
		},
		{
			name: "output mkdirall error",
			setup: func(t *testing.T, _ *pipelineEnv, cfg *Config) {
				t.Helper()
				cfg.Output = testutil.BadPath("out.o")
			},
			wantStage: diag.StageFinalize,
		},
		{
			name: "BTF failure",
			setup: func(t *testing.T, env *pipelineEnv, cfg *Config) {
				t.Helper()
				makeFakeTool(t, env.ToolDir, "pahole", "echo btf-fail >&2; exit 1")
				cfg.EnableBTF = true
				cfg.Tools.Pahole = filepath.Join(env.ToolDir, "pahole")
			},
			wantStage: diag.StageBTF,
		},
		{
			name: "invalid custom passes",
			setup: func(t *testing.T, _ *pipelineEnv, cfg *Config) {
				t.Helper()
				cfg.CustomPasses = []string{"-inline;rm -rf /"}
			},
			wantStage: diag.StageOpt,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newPipelineEnv(t)
			cfg := env.cfg()
			if tt.setup != nil {
				tt.setup(t, env, &cfg)
			}
			_, err := Run(context.Background(), cfg)
			if err == nil {
				t.Fatal("expected error")
			}
			if tt.wantStage != "" && !diag.IsStage(err, tt.wantStage) {
				t.Fatalf("expected stage %v, got: %v", tt.wantStage, err)
			}
		})
	}
}

func TestRunSuccess(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, env *pipelineEnv, cfg *Config)
		check func(t *testing.T, artifacts *Artifacts, stdout string)
	}{
		{
			name: "full pipeline fake tools",
			setup: func(t *testing.T, _ *pipelineEnv, cfg *Config) {
				t.Helper()
				cfg.Sections = map[string]string{"handle_connect": "kprobe/sys_connect"}
				cfg.Verbose = true
			},
			check: func(t *testing.T, a *Artifacts, stdout string) {
				t.Helper()
				if !strings.Contains(stdout, "[llvm-link]") {
					t.Errorf("expected verbose stage output, got: %q", stdout)
				}
			},
		},
		{
			name: "pipeline with BTF",
			setup: func(t *testing.T, env *pipelineEnv, cfg *Config) {
				t.Helper()
				makeFakeTool(t, env.ToolDir, "pahole", "exit 0")
				cfg.EnableBTF = true
				cfg.Tools.Pahole = filepath.Join(env.ToolDir, "pahole")
			},
		},
		{
			name: "pipeline with custom passes",
			setup: func(t *testing.T, _ *pipelineEnv, cfg *Config) {
				t.Helper()
				cfg.CustomPasses = []string{"-inline", "-dse"}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newPipelineEnv(t)
			cfg := env.cfg()
			if tt.setup != nil {
				tt.setup(t, env, &cfg)
			}
			stdout := cfg.Stdout.(*bytes.Buffer)
			artifacts, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatalf("pipeline failed: %v", err)
			}
			if artifacts == nil {
				t.Fatal("expected artifacts")
			}
			if _, err := os.Stat(env.Output); err != nil {
				t.Fatalf("output not created: %v", err)
			}
			if tt.check != nil {
				tt.check(t, artifacts, stdout.String())
			}
		})
	}
}

func TestSetupDumpIR(t *testing.T) {
	tests := []struct {
		name    string
		dumpIR  bool
		verbose bool
		badDir  bool
		wantDir bool
		wantLog string
		wantErr bool
	}{
		{
			name:   "disabled",
			dumpIR: false,
		},
		{
			name:    "enabled creates dir",
			dumpIR:  true,
			wantDir: true,
		},
		{
			name:    "enabled verbose logs path",
			dumpIR:  true,
			verbose: true,
			wantDir: true,
			wantLog: "[dump-ir]",
		},
		{
			name:    "bad workdir",
			dumpIR:  true,
			badDir:  true,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			workDir := t.TempDir()
			if tt.badDir {
				workDir = testutil.BadPath()
			}
			var stdout bytes.Buffer
			cfg := Config{DumpIR: tt.dumpIR, Verbose: tt.verbose, Stdout: &stdout}
			dir, err := setupDumpIR(cfg, workDir)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if !diag.IsStage(err, diag.StageTransform) {
					t.Fatalf("expected stage transform, got: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantDir {
				if dir == "" {
					t.Fatal("expected non-empty dir")
				}
				info, statErr := os.Stat(dir)
				if statErr != nil {
					t.Fatalf("dump dir not created: %v", statErr)
				}
				if !info.IsDir() {
					t.Fatal("expected directory")
				}
			} else if dir != "" {
				t.Fatalf("expected empty dir, got %q", dir)
			}
			if tt.wantLog != "" && !strings.Contains(stdout.String(), tt.wantLog) {
				t.Errorf("expected %q in stdout, got %q", tt.wantLog, stdout.String())
			}
		})
	}
}

func TestRunDumpIR(t *testing.T) {
	tests := []struct {
		name    string
		tempDir bool
	}{
		{"in the given directory", true},
		{"in a temporary directory, which is kept", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("XDG_CACHE_HOME", t.TempDir())
			env := newPipelineEnv(t)
			// The second run would hit the transform cache, and must still write the snapshots.
			for run := range 2 {
				cfg := env.cfg()
				cfg.Cache = true
				cfg.DumpIR = true
				if tt.tempDir {
					cfg.TempDir = filepath.Join(env.Dir, "work")
				}
				artifacts, err := Run(context.Background(), cfg)
				if err != nil {
					t.Fatalf("run %d: %v", run, err)
				}
				if !tt.tempDir {
					t.Cleanup(func() { os.RemoveAll(artifacts.TempDir) })
				}
				snapshots, err := os.ReadDir(artifacts.DumpIRDir)
				if err != nil || len(snapshots) == 0 {
					t.Fatalf("run %d: no snapshots in %s: %v", run, artifacts.DumpIRDir, err)
				}
				if err := os.RemoveAll(artifacts.DumpIRDir); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestValidateRequiredFields(t *testing.T) {
	tests := []struct {
		name      string
		cfg       Config
		wantStage diag.Stage
		wantErr   string
	}{
		{
			name:      "no inputs",
			cfg:       Config{Output: "out.o"},
			wantStage: diag.StageInput,
			wantErr:   "no inputs provided",
		},
		{
			name:      "empty output",
			cfg:       Config{Inputs: []string{"in.ll"}, Output: "   "},
			wantStage: diag.StageInput,
			wantErr:   "no output path provided",
		},
		{
			name:      "unsupported extension",
			cfg:       Config{Inputs: []string{"bad.txt"}, Output: "out.o"},
			wantStage: diag.StageInput,
			wantErr:   "unsupported input format",
		},
		{
			name: "valid config passes",
			cfg:  Config{Inputs: []string{"in.ll"}, Output: "out.o"},
		},
		{
			name:      "section named after its program",
			cfg:       Config{Inputs: []string{"in.ll"}, Output: "out.o", Sections: map[string]string{"my_probe": "my_probe"}},
			wantStage: diag.StageInput,
			wantErr:   "section of the same name",
		},
		{
			name: "probe pair without program type passes",
			cfg: Config{Inputs: []string{"in.ll"}, Output: "out.o", Sections: map[string]string{
				"entry": "kprobe/do_unlinkat",
				"exit":  "kretprobe/do_unlinkat",
			}},
		},
		{
			name: "probe pair with program type fails",
			cfg: Config{Inputs: []string{"in.ll"}, Output: "out.o", ProgramType: "kprobe", Sections: map[string]string{
				"entry": "kprobe/do_unlinkat",
				"exit":  "kretprobe/do_unlinkat",
			}},
			wantStage: diag.StageInput,
			wantErr:   "does not match --program-type",
		},
		{
			name: "iterator section in mixed set fails",
			cfg: Config{Inputs: []string{"in.ll"}, Output: "out.o", Sections: map[string]string{
				"entry": "kprobe/do_unlinkat",
				"dump":  "iter/task",
			}},
			wantStage: diag.StageInput,
			wantErr:   "iterator programs are not supported",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRequiredFields(&tt.cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if !diag.IsStage(err, tt.wantStage) {
				t.Errorf("expected stage %v, got: %v", tt.wantStage, err)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected %q in error, got: %v", tt.wantErr, err)
			}
		})
	}
}

func TestApplyConfigDefaults(t *testing.T) {
	tests := []struct {
		name  string
		cfg   Config
		check func(t *testing.T, cfg *Config)
	}{
		{
			name: "CPU defaults to v3",
			cfg:  Config{},
			check: func(t *testing.T, cfg *Config) {
				t.Helper()
				if cfg.CPU != "v3" {
					t.Errorf("CPU = %q, want %q", cfg.CPU, "v3")
				}
			},
		},
		{
			name: "CPU preserved when set",
			cfg:  Config{CPU: "v4"},
			check: func(t *testing.T, cfg *Config) {
				t.Helper()
				if cfg.CPU != "v4" {
					t.Errorf("CPU = %q, want %q", cfg.CPU, "v4")
				}
			},
		},
		{
			name: "Timeout defaults to 30s",
			cfg:  Config{},
			check: func(t *testing.T, cfg *Config) {
				t.Helper()
				if cfg.Timeout != 30*time.Second {
					t.Errorf("Timeout = %v, want %v", cfg.Timeout, 30*time.Second)
				}
			},
		},
		{
			name: "Timeout preserved when set",
			cfg:  Config{Timeout: 10 * time.Second},
			check: func(t *testing.T, cfg *Config) {
				t.Helper()
				if cfg.Timeout != 10*time.Second {
					t.Errorf("Timeout = %v, want %v", cfg.Timeout, 10*time.Second)
				}
			},
		},
		{
			name: "Stdout defaults to non-nil",
			cfg:  Config{},
			check: func(t *testing.T, cfg *Config) {
				t.Helper()
				if cfg.Stdout == nil {
					t.Error("Stdout should not be nil after defaults")
				}
			},
		},
		{
			name: "Stderr defaults to non-nil",
			cfg:  Config{},
			check: func(t *testing.T, cfg *Config) {
				t.Helper()
				if cfg.Stderr == nil {
					t.Error("Stderr should not be nil after defaults")
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			applyConfigDefaults(&cfg)
			tt.check(t, &cfg)
		})
	}
}

func TestEnsureInputSupported(t *testing.T) {
	tests := []struct {
		ext     string
		wantErr bool
	}{
		{".ll", false},
		{".bc", false},
		{".o", false},
		{".a", false},
		{".txt", true},
		{".go", true},
		{".json", true},
		{"", true},
	}
	for _, tt := range tests {
		t.Run(tt.ext, func(t *testing.T) {
			err := ensureInputSupported("test" + tt.ext)
			if (err != nil) != tt.wantErr {
				t.Errorf("ensureInputSupported(%q): err=%v, wantErr=%v", "test"+tt.ext, err, tt.wantErr)
			}
		})
	}
}

func TestRunStage(t *testing.T) {
	tests := []struct {
		name      string
		script    string
		verbose   bool
		wantErr   bool
		wantStage diag.Stage
		check     func(t *testing.T, stdout string)
	}{
		{
			name:   "success",
			script: "echo done",
		},
		{
			name:    "verbose",
			script:  "echo out; echo err >&2",
			verbose: true,
			check: func(t *testing.T, stdout string) {
				t.Helper()
				if !strings.Contains(stdout, "llvm-link") {
					t.Errorf("expected stage name in verbose output, got: %q", stdout)
				}
			},
		},
		{
			name:      "failure",
			script:    "echo bad >&2; exit 1",
			wantErr:   true,
			wantStage: diag.StageLink,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin := makeFakeTool(t, t.TempDir(), "test-tool", tt.script)
			var stdout, stderr bytes.Buffer
			cfg := Config{Timeout: 5 * time.Second, Verbose: tt.verbose, Stdout: &stdout, Stderr: &stderr}
			err := runStage(context.Background(), cfg, diag.StageLink, bin, nil, "hint")
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if tt.wantStage != "" && !diag.IsStage(err, tt.wantStage) {
					t.Fatalf("expected stage %v, got: %v", tt.wantStage, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.check != nil {
				tt.check(t, stdout.String())
			}
		})
	}
}

func TestMakeWorkDir(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T) (dir string, keepTemp bool)
		wantErr bool
		check   func(t *testing.T, dir string, cleanup func())
	}{
		{
			name:  "explicit dir",
			setup: func(t *testing.T) (string, bool) { t.Helper(); return filepath.Join(t.TempDir(), "explicit"), false },
			check: func(t *testing.T, dir string, cleanup func()) {
				t.Helper()
				if !strings.HasSuffix(dir, "explicit") {
					t.Fatal("expected explicit dir name")
				}
			},
		},
		{
			name: "relative dir is made absolute",
			setup: func(t *testing.T) (string, bool) {
				t.Helper()
				t.Chdir(t.TempDir())
				return "t", false
			},
			check: func(t *testing.T, dir string, cleanup func()) {
				t.Helper()
				if !filepath.IsAbs(dir) || filepath.Base(dir) != "t" {
					t.Fatalf("dir = %q, want an absolute path ending in t", dir)
				}
			},
		},
		{
			name:  "explicit dir permissions",
			setup: func(t *testing.T) (string, bool) { t.Helper(); return filepath.Join(t.TempDir(), "workdir"), false },
			check: func(t *testing.T, dir string, cleanup func()) {
				t.Helper()
				info, _ := os.Stat(dir)
				if perm := info.Mode().Perm(); perm != 0o700 {
					t.Fatalf("expected 0700, got %o", perm)
				}
			},
		},
		{
			name: "an existing dir keeps its permissions",
			setup: func(t *testing.T) (string, bool) {
				t.Helper()
				dir := t.TempDir()
				if err := os.Chmod(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				return dir, false
			},
			check: func(t *testing.T, dir string, cleanup func()) {
				t.Helper()
				info, _ := os.Stat(dir)
				if perm := info.Mode().Perm(); perm != 0o755 {
					t.Fatalf("expected 0755, got %o", perm)
				}
			},
		},
		{
			name:  "temp dir cleanup",
			setup: func(t *testing.T) (string, bool) { t.Helper(); return "", false },
			check: func(t *testing.T, dir string, cleanup func()) {
				t.Helper()
				cleanup()
				if _, err := os.Stat(dir); err == nil {
					t.Fatal("temp dir should be removed after cleanup")
				}
			},
		},
		{
			name:  "temp dir keepTemp",
			setup: func(t *testing.T) (string, bool) { t.Helper(); return "", true },
			check: func(t *testing.T, dir string, cleanup func()) {
				t.Helper()
				defer os.RemoveAll(dir)
				if cleanup != nil {
					cleanup()
				}
				if _, err := os.Stat(dir); err != nil {
					t.Fatal("temp dir should be kept with keepTemp")
				}
			},
		},
		{
			name:    "bad path",
			setup:   func(t *testing.T) (string, bool) { t.Helper(); return testutil.BadPath(), false },
			wantErr: true,
		},
		{
			name: "bad TMPDIR",
			setup: func(t *testing.T) (string, bool) {
				t.Helper()
				t.Setenv("TMPDIR", testutil.BadPath("tmpdir"))
				return "", false
			},
			wantErr: true,
		},
		{
			name: "inside file",
			setup: func(t *testing.T) (string, bool) {
				t.Helper()
				tmp := t.TempDir()
				file := filepath.Join(tmp, "not-a-dir")
				os.WriteFile(file, []byte("x"), 0o600)
				return filepath.Join(file, "sub"), false
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dirArg, keepTemp := tt.setup(t)
			dir, cleanup, err := makeWorkDir(dirArg, keepTemp)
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
				tt.check(t, dir, cleanup)
			}
		})
	}
}

func TestStripHostPaths(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"path in a string", `source_filename = "/w/t/input.ll"`, `source_filename = "./input.ll"`},
		{"the directory itself", `!1 = !DIFile(filename: "x.go", directory: "/w/t")`, `!1 = !DIFile(filename: "x.go", directory: ".")`},
		{"longer path that starts with it", `!1 = !DIFile(filename: "x.go", directory: "/w/tests")`, `!1 = !DIFile(filename: "x.go", directory: "/w/tests")`},
		{"no reference", "define void @f() {\nentry:\n  ret void\n}", "define void @f() {\nentry:\n  ret void\n}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ll := filepath.Join(t.TempDir(), "test.ll")
			if err := os.WriteFile(ll, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := stripHostPaths(ll, "/w/t"); err != nil {
				t.Fatal(err)
			}
			if got, _ := os.ReadFile(ll); string(got) != tt.want {
				t.Errorf("stripHostPaths gave %q, want %q", got, tt.want)
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		if err := stripHostPaths(testutil.BadPath("input.ll"), "/tmp"); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestLLCHint(t *testing.T) {
	tests := []struct {
		name, stderr, want string
	}{
		{
			"signed division",
			"error: probe.go:20:17: in function prog i32 (ptr): unsupported signed division, please convert to unsigned div/mod.",
			"BPF CPU v3 has no signed division or remainder",
		},
		{
			"floating point",
			"error: probe.go:18:33: in function prog i32 (ptr): A call to built-in function '__muldf3' is not supported.",
			"BPF has no floating point",
		},
		{
			"conversion to floating point",
			"error: probe.go:18:14: in function prog i32 (ptr): A call to built-in function '__floatundidf' is not supported.",
			"BPF has no floating point",
		},
		{
			"memmove",
			"error: probe.go:27:6: in function prog i32 (ptr): A call to built-in function 'memmove' is not supported.",
			"BPF cannot call memmove or memcpy",
		},
		{
			"integer division routine is not floating point",
			"error: probe.go:5:1: in function prog i32 (ptr): A call to built-in function '__udivti3' is not supported.",
			"ensure llc supports the BPF target and the IR is valid",
		},
		{
			"stack limit",
			"error: probe.go:19:6: in function prog i32 (ptr): Looks like the BPF stack limit is exceeded. Please move large on stack variables into BPF per-cpu array map.",
			"a BPF program's stack is 512 bytes",
		},
		{"other", "error: something else", "ensure llc supports the BPF target and the IR is valid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := llcHint(tt.stderr); !strings.HasPrefix(got, tt.want) {
				t.Errorf("llcHint(%q) = %q, want it to start with %q", tt.stderr, got, tt.want)
			}
		})
	}
}

func TestBuildLLCArgs(t *testing.T) {
	tests := []struct {
		name   string
		cpu    string
		input  string
		output string
		want   []string
	}{
		{
			name:   "v4",
			cpu:    "v4",
			input:  "in.ll",
			output: "out.o",
			want:   []string{"-march=bpf", "-mcpu=v4", "-filetype=obj", "in.ll", "-o", "out.o"},
		},
		{
			name:   "v3",
			cpu:    "v3",
			input:  "prog.ll",
			output: "prog.o",
			want:   []string{"-march=bpf", "-mcpu=v3", "-filetype=obj", "prog.ll", "-o", "prog.o"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildLLCArgs(tt.cpu, tt.input, tt.output)
			if len(got) != len(tt.want) {
				t.Fatalf("arg count: got=%d want=%d", len(got), len(tt.want))
			}
			for i := range tt.want {
				if got[i] != tt.want[i] {
					t.Errorf("args[%d]: got=%q want=%q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestCopyFile(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T) (src, dst string)
		wantErr bool
		check   func(t *testing.T, dst string)
	}{
		{
			name: "success",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				tmp := t.TempDir()
				src := filepath.Join(tmp, "src")
				os.WriteFile(src, []byte("hello"), 0o600)
				return src, filepath.Join(tmp, "dst")
			},
			check: func(t *testing.T, dst string) {
				t.Helper()
				got, _ := os.ReadFile(dst)
				if string(got) != "hello" {
					t.Fatalf("content mismatch: %q", got)
				}
			},
		},
		{
			name: "missing source",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				return testutil.BadPath("src"), filepath.Join(t.TempDir(), "dst")
			},
			wantErr: true,
		},
		{
			name: "destination write failure",
			setup: func(t *testing.T) (string, string) {
				t.Helper()
				tmp := t.TempDir()
				src := filepath.Join(tmp, "src")
				os.WriteFile(src, []byte("data"), 0o600)
				return src, filepath.Join(testutil.BadPath(), "dst")
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src, dst := tt.setup(t)
			err := copyFile(src, dst)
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
				tt.check(t, dst)
			}
		})
	}
}

func TestInjectBTF(t *testing.T) {
	tests := []struct {
		name      string
		script    string
		pahole    bool
		verbose   bool
		wantErr   bool
		wantStage bool
	}{
		{
			name:   "success",
			script: "exit 0",
			pahole: true,
		},
		{
			name:    "verbose output",
			script:  "echo info >&2; exit 0",
			pahole:  true,
			verbose: true,
		},
		{
			name:      "tool failure",
			script:    "echo error >&2; exit 1",
			pahole:    true,
			wantErr:   true,
			wantStage: true,
		},
		{
			name:      "pahole not discovered",
			pahole:    false,
			wantErr:   true,
			wantStage: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmp := t.TempDir()
			out := filepath.Join(tmp, "prog.o")
			os.WriteFile(out, []byte("elf-data"), 0o600)

			tools := llvm.Tools{}
			if tt.pahole {
				p := filepath.Join(tmp, "pahole")
				os.WriteFile(p, []byte("#!/bin/sh\n"+tt.script+"\n"), 0o755)
				tools.Pahole = p
			}

			var stderr bytes.Buffer
			err := injectBTF(context.Background(), Config{
				Timeout: 10 * time.Second,
				Verbose: tt.verbose,
				Stderr:  &stderr,
			}, tools, out)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if tt.wantStage && !diag.IsStage(err, diag.StageBTF) {
					t.Fatalf("expected BTF stage error, got: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.verbose && stderr.Len() == 0 {
				t.Error("expected verbose stderr output")
			}
		})
	}
}

func TestRunCache(t *testing.T) {
	cacheHome := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	env := newPipelineEnv(t)
	// The post-opt passes give the unused atomic add monotonic ordering; the cache must hold opt's output from before.
	atomicIR := strings.Replace(testIR, "  ret i32 0", "  %0 = atomicrmw add ptr %ctx, i32 1 seq_cst, align 4\n  ret i32 0", 1)
	if err := os.WriteFile(env.Input, []byte(atomicIR), 0o600); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(env.Dir, "work")

	run := func() string {
		t.Helper()
		cfg := env.cfg()
		cfg.Cache = true
		cfg.Verbose = true
		cfg.TempDir = workDir
		if _, err := Run(context.Background(), cfg); err != nil {
			t.Fatalf("pipeline failed: %v", err)
		}
		return cfg.Stdout.(*bytes.Buffer).String()
	}

	stages := []string{"link", "transform", "opt", "codegen"}
	first := run()
	for _, s := range stages {
		if !strings.Contains(first, "[cache] miss stage="+s) {
			t.Errorf("first run: expected miss for %s:\n%s", s, first)
		}
	}

	second := run()
	for _, s := range stages {
		if !strings.Contains(second, "[cache] hit stage="+s) {
			t.Errorf("second run: expected hit for %s:\n%s", s, second)
		}
	}
	if _, err := os.Stat(env.Output); err != nil {
		t.Fatalf("cached run produced no output: %v", err)
	}
	if optimized, err := os.ReadFile(filepath.Join(workDir, "03-optimized.ll")); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(string(optimized), "monotonic") {
		t.Errorf("cached run skipped the post-opt passes:\n%s", optimized)
	}
	filepath.WalkDir(cacheHome, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if data, _ := os.ReadFile(path); bytes.Contains(data, []byte("monotonic")) {
				t.Errorf("cache entry %s holds post-opt output", path)
			}
		}
		return nil
	})

	if err := os.WriteFile(env.Input, []byte(atomicIR+"\n; changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	third := run()
	if !strings.Contains(third, "[cache] miss stage=link") {
		t.Errorf("changed input: expected link miss:\n%s", third)
	}
}

func TestStageKey(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "in.ll")
	os.WriteFile(input, []byte("ir"), 0o600)
	store, err := cache.NewStore(filepath.Join(root, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	keyOf := func(store *cache.Store, name string, inputs []string, parts ...string) string {
		rc := &runContext{store: store, tools: llvm.Tools{VersionHash: "v"}}
		return rc.stageKey(name, inputs, parts...)
	}
	base := keyOf(store, "transform", []string{input}, "main", "main=xdp")
	if base == "" {
		t.Fatal("stageKey() = \"\" with a cache and a readable input")
	}
	tests := []struct {
		name      string
		key       string
		wantSame  bool
		wantEmpty bool
	}{
		{name: "same", key: keyOf(store, "transform", []string{input}, "main", "main=xdp"), wantSame: true},
		{name: "another part", key: keyOf(store, "transform", []string{input}, "main", "main=tc")},
		{name: "another stage", key: keyOf(store, "opt", []string{input}, "main", "main=xdp")},
		{name: "another input", key: keyOf(store, "transform", []string{input, input}, "main", "main=xdp")},
		{name: "no cache", key: keyOf(nil, "transform", []string{input}), wantEmpty: true},
		{name: "missing input", key: keyOf(store, "transform", []string{filepath.Join(root, "missing.ll")}), wantEmpty: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if empty := tt.key == ""; empty != tt.wantEmpty {
				t.Fatalf("key = %q, want empty %v", tt.key, tt.wantEmpty)
			}
			if same := tt.key == base; !tt.wantEmpty && same != tt.wantSame {
				t.Errorf("key equal to the base's = %v, want %v", same, tt.wantSame)
			}
		})
	}
}

func TestToolKey(t *testing.T) {
	root := t.TempDir()
	store, err := cache.NewStore(filepath.Join(root, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	// keyOf returns the key of running bin with flags on input, written with content, in the work directory work.
	// input is relative to root, and to work when it starts with "work:".
	keyOf := func(work, input, content, bin string, flags ...string) string {
		workDir := filepath.Join(root, work)
		path := filepath.Join(root, input)
		if rel, ok := strings.CutPrefix(input, "work:"); ok {
			path = filepath.Join(workDir, rel)
		}
		os.MkdirAll(filepath.Dir(path), 0o700)
		os.WriteFile(path, []byte(content), 0o600)
		rc := &runContext{workDir: workDir, store: store, tools: llvm.Tools{VersionHash: "v"}}
		args := append(slices.Clone(flags), "-S", path, "-o", filepath.Join(workDir, "03-optimized.ll"))
		return rc.toolKey("opt", bin, args, []string{path})
	}
	base := keyOf("a", "work:02-transformed.ll", "ir", "opt", "-passes=default<O2>", "-unroll-threshold=300")
	tests := []struct {
		name     string
		key      string
		wantSame bool
	}{
		{"same flags in another work directory", keyOf("b", "work:02-transformed.ll", "ir", "opt", "-passes=default<O2>", "-unroll-threshold=300"), true},
		{"input outside the work directory", keyOf("a", "src/prog.ll", "ir", "opt", "-passes=default<O2>", "-unroll-threshold=300"), true},
		{"another flag", keyOf("a", "work:02-transformed.ll", "ir", "opt", "-passes=default<O2>", "-unroll-threshold=150"), false},
		{"no flag", keyOf("a", "work:02-transformed.ll", "ir", "opt", "-passes=default<O2>"), false},
		{"another pipeline", keyOf("a", "work:02-transformed.ll", "ir", "opt", "-passes=default<O3>", "-unroll-threshold=300"), false},
		{"another input", keyOf("a", "work:02-transformed.ll", "other ir", "opt", "-passes=default<O2>", "-unroll-threshold=300"), false},
		{"another tool", keyOf("a", "work:02-transformed.ll", "ir", "opt-23", "-passes=default<O2>", "-unroll-threshold=300"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if same := tt.key == base; same != tt.wantSame {
				t.Errorf("key equal to the base's = %v, want %v", same, tt.wantSame)
			}
		})
	}
}

func TestCachedStage(t *testing.T) {
	const key = "0123456789abcdef"
	tests := []struct {
		name      string
		noStore   bool
		key       string
		entry     string // the cache's entry for key before the stage
		leftover  string // what the work directory holds at the output path before the stage
		produce   string // what produce writes
		fail      bool   // produce fails after writing
		wantErr   bool
		wantRan   bool
		wantPath  string // the output path's contents after the stage; "" for none
		wantEntry string // the cache's entry for key after the stage; "" for none
	}{
		{name: "miss: runs and stores", key: key, produce: "new", wantRan: true, wantPath: "new", wantEntry: "new"},
		{name: "hit: copies the entry", key: key, entry: "cached", leftover: "stale", wantPath: "cached", wantEntry: "cached"},
		{name: "failure stores nothing", key: key, produce: "partial", fail: true, wantErr: true, wantRan: true, wantPath: "partial"},
		{name: "leftover removed before running", key: key, leftover: "stale", produce: "new", wantRan: true, wantPath: "new", wantEntry: "new"},
		{name: "leftover not cached when the stage writes nothing", key: key, leftover: "stale", fail: true, wantErr: true, wantRan: true},
		{name: "empty key: runs, stores nothing", produce: "new", wantRan: true, wantPath: "new"},
		{name: "no cache: runs", noStore: true, key: key, leftover: "stale", produce: "new", wantRan: true, wantPath: "new"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := cache.NewStore(filepath.Join(dir, "cache"))
			if err != nil {
				t.Fatal(err)
			}
			if tt.entry != "" {
				src := filepath.Join(dir, "entry")
				os.WriteFile(src, []byte(tt.entry), 0o600)
				if err := store.Put(tt.key, src); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, "out")
			if tt.leftover != "" {
				os.WriteFile(path, []byte(tt.leftover), 0o600)
			}
			rc := &runContext{cfg: Config{Stdout: io.Discard}, store: store}
			if tt.noStore {
				rc.store = nil
			}

			ran := false
			err = rc.cachedStage("test", diag.StageOpt, tt.key, path, func() error {
				ran = true
				if _, err := os.Stat(path); err == nil {
					t.Error("produce found the output path already there")
				}
				if tt.produce != "" {
					os.WriteFile(path, []byte(tt.produce), 0o600)
				}
				if tt.fail {
					return errors.New("stage failed")
				}
				return nil
			})
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error %v", err, tt.wantErr)
			}
			if ran != tt.wantRan {
				t.Errorf("ran = %v, want %v", ran, tt.wantRan)
			}
			if got, _ := os.ReadFile(path); string(got) != tt.wantPath {
				t.Errorf("output = %q, want %q", got, tt.wantPath)
			}
			var gotEntry string
			if entry, hit := store.Lookup(key); hit {
				data, _ := os.ReadFile(entry)
				gotEntry = string(data)
			}
			if gotEntry != tt.wantEntry {
				t.Errorf("cache entry = %q, want %q", gotEntry, tt.wantEntry)
			}
		})
	}
}

func TestFinalizeOutput(t *testing.T) {
	tests := []struct {
		name     string
		codegen  []byte
		ir       string // compiled with llc for the codegen object, in place of codegen
		old      []byte // the output path's contents before the build; nil for none
		output   string // the output path, relative to the test's directory
		wantErr  string // a substring of the error; empty for none
		wantOut  []byte
		wantMode fs.FileMode
	}{
		{name: "installed", codegen: testutil.MinimalBPFELF(), output: "prog.o", wantOut: testutil.MinimalBPFELF(), wantMode: 0o600},
		{name: "replaces the old output, keeping its mode", codegen: testutil.MinimalBPFELF(), old: []byte("old"), output: "prog.o", wantOut: testutil.MinimalBPFELF(), wantMode: 0o644},
		{name: "into a new directory", codegen: testutil.MinimalBPFELF(), output: "build/bpf/prog.o", wantOut: testutil.MinimalBPFELF(), wantMode: 0o600},
		{name: "invalid object leaves the old output", codegen: []byte("not an ELF object"), old: []byte("old"), output: "prog.o", wantErr: "bad magic number", wantOut: []byte("old"), wantMode: 0o644},
		{name: "invalid object writes no output", codegen: []byte("not an ELF object"), output: "prog.o", wantErr: "bad magic number"},
		{name: "invalid object names its variable's Go line from the DWARF it then drops", ir: testutil.AddressVariableIR(5), output: "prog.o", wantErr: "which loaders do not relocate (prog.go:12)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			work := filepath.Join(dir, "work")
			os.MkdirAll(work, 0o700)
			output := filepath.Join(dir, tt.output)
			if tt.old != nil {
				os.WriteFile(output, tt.old, 0o644)
			}
			rc := &runContext{
				ctx: context.Background(),
				cfg: Config{Output: output, Timeout: 10 * time.Second, Stdout: io.Discard, Stderr: io.Discard},
				artifacts: &Artifacts{
					CodegenObj: filepath.Join(work, "04-codegen.o"),
					FinalObj:   filepath.Join(work, "05-final.o"),
				},
			}
			codegen := tt.codegen
			if tt.ir != "" {
				obj, err := os.ReadFile(testutil.LLCObject(t, tt.ir))
				if err != nil {
					t.Fatal(err)
				}
				codegen = obj
			}
			os.WriteFile(rc.artifacts.CodegenObj, codegen, 0o600)

			err := rc.finalizeOutput()
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
			got, readErr := os.ReadFile(output)
			if tt.wantOut == nil {
				if readErr == nil {
					t.Fatalf("output = %q, want none", got)
				}
				return
			}
			if !bytes.Equal(got, tt.wantOut) {
				t.Errorf("output = %q, want %q", got, tt.wantOut)
			}
			if info, err := os.Stat(output); err != nil || info.Mode().Perm() != tt.wantMode {
				t.Errorf("output mode = %v (%v), want %v", info.Mode().Perm(), err, tt.wantMode)
			}
		})
	}
}

func TestInstallOutput(t *testing.T) {
	tests := []struct {
		name     string
		src      string // the source's contents; "" for no source
		old      string // the destination's contents before; "" for none
		oldMode  fs.FileMode
		dst      string // the destination, relative to the test's directory
		wantErr  bool
		wantDst  string
		wantMode fs.FileMode
	}{
		{name: "new file", src: "new", dst: "prog.o", wantDst: "new", wantMode: 0o600},
		{name: "replaces, keeping the mode", src: "new", old: "old", oldMode: 0o644, dst: "prog.o", wantDst: "new", wantMode: 0o644},
		{name: "into a new directory", src: "new", dst: "a/b/prog.o", wantDst: "new", wantMode: 0o600},
		{name: "missing source leaves the destination", old: "old", oldMode: 0o644, dst: "prog.o", wantErr: true, wantDst: "old", wantMode: 0o644},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, "src.o")
			if tt.src != "" {
				os.WriteFile(src, []byte(tt.src), 0o600)
			}
			dst := filepath.Join(dir, tt.dst)
			if tt.old != "" {
				os.WriteFile(dst, []byte(tt.old), tt.oldMode)
			}

			err := installOutput(src, dst)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error %v", err, tt.wantErr)
			}
			if got, _ := os.ReadFile(dst); string(got) != tt.wantDst {
				t.Errorf("destination = %q, want %q", got, tt.wantDst)
			}
			if info, err := os.Stat(dst); err != nil || info.Mode().Perm() != tt.wantMode {
				t.Errorf("destination mode = %v (%v), want %v", info.Mode().Perm(), err, tt.wantMode)
			}
			entries, _ := os.ReadDir(filepath.Dir(dst))
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".") {
					t.Errorf("temporary file %s left beside the destination", e.Name())
				}
			}
		})
	}
}
