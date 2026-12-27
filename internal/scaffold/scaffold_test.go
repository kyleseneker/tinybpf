package scaffold

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestRun(t *testing.T) {
	tests := []struct {
		name        string
		cfg         func(dir string) Config
		setup       func(t *testing.T, dir string)
		wantErr     string
		wantFiles   []string
		wantStdout  []string
		wantContain map[string][]string
	}{
		{
			name: "scaffold from name",
			cfg: func(dir string) Config {
				return Config{Dir: dir, Program: "xdp_filter"}
			},
			wantFiles: []string{"tinybpf.json", "bpf/xdp_filter.go", "bpf/xdp_filter_stub.go", "gen.go", "main.go", "Makefile"},
			wantStdout: []string{
				"create tinybpf.json",
				"create bpf/xdp_filter.go",
				"create bpf/xdp_filter_stub.go",
				"create gen.go",
				"create main.go",
				"create Makefile",
			},
			wantContain: map[string][]string{
				"main.go": {
					"package main",
					"objs, err := Load()",
					"objs.XdpFilter",
				},
				"tinybpf.json": {
					`"output"`,
					`"xdp_filter": "tracepoint/syscalls/sys_enter_execve"`,
					`"programs"`,
				},
				"bpf/xdp_filter.go": {
					"//go:build tinygo",
					"package main",
					`"github.com/kyleseneker/tinybpf/bpf"`,
					"bpf.MapDef{",
					"//export xdp_filter",
					"func xdp_filter(ctx unsafe.Pointer) int32",
					"func main() {}",
				},
				"bpf/xdp_filter_stub.go": {
					"//go:build !tinygo",
					"package main",
				},
				"Makefile": {
					"TINYBPF   ?= go tool tinybpf",
					"$(TINYBPF) build --verbose ./bpf",
					"$(TINYBPF) generate --package main",
					"build:\n\t$(TINYBPF) build --verbose ./bpf",
					"generate: build\n",
				},
				"gen.go": {
					"//go:generate go tool tinybpf build --verbose ./bpf",
					"//go:generate go tool tinybpf generate --package main build/xdp_filter.bpf.o",
				},
			},
		},
		{
			name: "nil stdout still creates files",
			cfg: func(dir string) Config {
				return Config{Dir: dir, Program: "tc_filter", Stdout: nil}
			},
			wantFiles: []string{"tinybpf.json", "bpf/tc_filter.go", "bpf/tc_filter_stub.go", "gen.go", "main.go", "Makefile"},
		},
		{
			name:    "missing name",
			cfg:     func(dir string) Config { return Config{Dir: dir} },
			wantErr: "program name is required",
		},
		{
			name:    "whitespace-only name",
			cfg:     func(dir string) Config { return Config{Dir: dir, Program: "   "} },
			wantErr: "program name is required",
		},
		{
			name: "refuses overwrite of first file",
			cfg: func(dir string) Config {
				return Config{Dir: dir, Program: "xdp_filter"}
			},
			setup: func(t *testing.T, dir string) {
				t.Helper()
				testutil.WriteFile(t, dir, "bpf/xdp_filter.go", "existing")
			},
			wantErr: "already exists",
		},
		{
			name: "refuses overwrite of later file",
			cfg: func(dir string) Config {
				return Config{Dir: dir, Program: "xdp_filter"}
			},
			setup: func(t *testing.T, dir string) {
				t.Helper()
				testutil.WriteFile(t, dir, "Makefile", "existing")
			},
			wantErr: "already exists",
		},
		{
			name:    "name with path separator",
			cfg:     func(dir string) Config { return Config{Dir: dir, Program: "foo/bar"} },
			wantErr: "is not a name of ASCII letters",
		},
		{
			name:    "bad directory",
			cfg:     func(_ string) Config { return Config{Dir: testutil.BadPath(), Program: "test"} },
			wantErr: "creating bpf directory",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := tt.cfg(dir)

			if tt.setup != nil {
				tt.setup(t, dir)
			}

			var stdout bytes.Buffer
			if cfg.Stdout == nil {
				cfg.Stdout = &stdout
			}

			err := Run(cfg)

			if tt.wantErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			assertFilesExist(t, dir, tt.wantFiles)
			assertStdoutContains(t, stdout.String(), tt.wantStdout)
			assertFileContents(t, dir, tt.wantContain)
		})
	}
}

func TestBuildPlan(t *testing.T) {
	tests := []struct {
		name        string
		dir         string
		bpfDir      string
		program     string
		wantCount   int
		wantPaths   []string
		wantContain map[int]string // index -> substring that must appear in content
	}{
		{
			name:      "standard project",
			dir:       "/proj",
			bpfDir:    "/proj/bpf",
			program:   "myprobe",
			wantCount: 6,
			wantPaths: []string{
				filepath.Join("/proj", "tinybpf.json"),
				filepath.Join("/proj/bpf", "myprobe.go"),
				filepath.Join("/proj/bpf", "myprobe_stub.go"),
				filepath.Join("/proj", "gen.go"),
				filepath.Join("/proj", "main.go"),
				filepath.Join("/proj", "Makefile"),
			},
			wantContain: map[int]string{
				0: `"myprobe"`,
				1: "//export myprobe",
				2: "func main() {}",
				3: "//go:generate go tool tinybpf generate --package main",
				4: `link.Tracepoint("syscalls", "sys_enter_execve", objs.Myprobe, nil)`,
				5: "$(TINYBPF) build",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := buildPlan(tt.dir, tt.bpfDir, tt.program)
			if len(files) != tt.wantCount {
				t.Fatalf("expected %d planned files, got %d", tt.wantCount, len(files))
			}
			for i, want := range tt.wantPaths {
				if files[i].path != want {
					t.Errorf("files[%d].path = %q, want %q", i, files[i].path, want)
				}
			}
			for idx, substr := range tt.wantContain {
				if !strings.Contains(files[idx].content, substr) {
					t.Errorf("files[%d] missing %q", idx, substr)
				}
			}
		})
	}
}

func TestCheckCollisions(t *testing.T) {
	dir := t.TempDir()
	existing := testutil.WriteFile(t, dir, "exists.go", "x")

	tests := []struct {
		name    string
		files   []plannedFile
		wantErr string
	}{
		{
			name:  "no collisions",
			files: []plannedFile{{path: filepath.Join(dir, "new.go")}},
		},
		{
			name:    "collision detected",
			files:   []plannedFile{{path: existing}},
			wantErr: "already exists",
		},
		{
			name: "collision on second file",
			files: []plannedFile{
				{path: filepath.Join(dir, "new.go")},
				{path: existing},
			},
			wantErr: "already exists",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkCollisions(tt.files)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestWritePlannedFiles(t *testing.T) {
	tests := []struct {
		name    string
		files   []string // the planned files, relative to the directory
		want    string   // what's logged
		wantErr string
	}{
		{name: "each file, logged", files: []string{"a.go", "sub/b.go"}, want: "  create a.go\n  create sub/b.go\n"},
		{name: "a file under a file", files: []string{"a.go", "a.go/b.go"}, want: "  create a.go\n", wantErr: "writing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			var plan []plannedFile
			for _, f := range tt.files {
				plan = append(plan, plannedFile{path: filepath.Join(dir, f), content: f})
			}
			var out bytes.Buffer
			err := writePlannedFiles(dir, &out, plan)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("writePlannedFiles() = %v, want an error with %q", err, tt.wantErr)
			}
			if out.String() != tt.want {
				t.Errorf("logged %q, want %q", out.String(), tt.want)
			}
		})
	}
}

func TestValidateProgramName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{name: "valid name", input: "xdp_filter"},
		{name: "valid single char", input: "x"},
		{name: "empty", input: "", wantErr: "program name is required"},
		{name: "whitespace only", input: "   ", wantErr: "program name is required"},
		{name: "upper case", input: "HandleExec"},
		{name: "the GOOS it builds for", input: "probe_linux"},
		{name: "a leading underscore, which Go leaves out", input: "_probe", wantErr: "gives bpf/_probe.go, a file Go leaves out"},
		{name: "a test file's", input: "probe_test", wantErr: "a file Go leaves out of a build for Linux"},
		{name: "another GOOS's", input: "probe_windows", wantErr: "a file Go leaves out of a build for Linux"},
		{name: "one GOARCH's", input: "probe_arm64", wantErr: "a file Go leaves out of a build for Linux"},
		{name: "forward slash", input: "foo/bar", wantErr: "is not a name of ASCII letters, digits, and underscores"},
		{name: "backslash", input: `foo\bar`, wantErr: "is not a name of ASCII letters"},
		{name: "a hyphen", input: "my-prog", wantErr: "is not a name of ASCII letters"},
		{name: "a leading digit", input: "1st", wantErr: "is not a name of ASCII letters"},
		{name: "non-ASCII", input: "\u00e9t\u00e9", wantErr: "is not a name of ASCII letters"},
		{name: "the blank identifier", input: "_", wantErr: "a file Go leaves out"},
		{name: "a keyword", input: "func", wantErr: "is one of Go's own"},
		{name: "a predeclared type the program uses", input: "int32", wantErr: "is one of Go's own"},
		{name: "the package's main", input: "main", wantErr: "is one the bpf package already has"},
		{name: "Go's init", input: "init", wantErr: "is one the bpf package already has"},
		{name: "the loader's programs", input: "programs", wantErr: "gives the field Programs, which the loader's Objects"},
		{name: "the loader's maps", input: "Maps", wantErr: "gives the field Maps, which the loader's Objects"},
		{name: "the loader's variables", input: "variables", wantErr: "gives the field Variables, which the loader's Objects"},
		{name: "a function of TinyGo's", input: "tinygo_probe", wantErr: "starts with tinygo_"},
		{name: "the package's map", input: "events", wantErr: "is one the bpf package already has"},
		{name: "an import", input: "bpf", wantErr: "is one the bpf package already has"},
		{name: "the map's loader field", input: "Events", wantErr: "name collision"},
		{name: "the Close method's name", input: "Close", wantErr: "its struct's Close method"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateProgramName(tt.input)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func assertFilesExist(t *testing.T, dir string, paths []string) {
	t.Helper()
	// The scaffold writes files with the mode os.Create gives them.
	want := testutil.CreateMode(t)
	for _, f := range paths {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Errorf("expected file %s to exist", f)
			continue
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", f, got, want)
		}
	}
}

func assertStdoutContains(t *testing.T, stdout string, wants []string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout missing %q, got:\n%s", want, stdout)
		}
	}
}

func assertFileContents(t *testing.T, dir string, wantContain map[string][]string) {
	t.Helper()
	for suffix, wants := range wantContain {
		data, err := os.ReadFile(filepath.Join(dir, suffix))
		if err != nil {
			t.Errorf("reading %s: %v", suffix, err)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(string(data), want) {
				t.Errorf("%s missing %q", suffix, want)
			}
		}
	}
}
