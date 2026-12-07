package cli

import (
	"bytes"
	"context"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/config"
)

func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = Run(context.Background(), args, &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestMultiStringFlagBasic(t *testing.T) {
	var m multiStringFlag
	if err := m.Set("one"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set("two"); err != nil {
		t.Fatal(err)
	}
	if len(m) != 2 || m[0] != "one" || m[1] != "two" {
		t.Fatalf("unexpected: %v", m)
	}
	if s := m.String(); s != "one,two" {
		t.Fatalf("unexpected String(): %q", s)
	}
}

func TestMultiStringFlagEmpty(t *testing.T) {
	var m multiStringFlag
	if err := m.Set(""); err != nil {
		t.Fatal(err)
	}
	if len(m) != 1 || m[0] != "" {
		t.Fatalf("unexpected: %v", m)
	}
}

func TestMultiStringFlagWhitespace(t *testing.T) {
	var m multiStringFlag
	if err := m.Set("   "); err != nil {
		t.Fatal(err)
	}
	if len(m) != 1 || m[0] != "" {
		t.Fatalf("unexpected: %v", m)
	}
}

func TestRunExitCodes(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{"unknown flag", []string{"--unknown-flag"}, 2},
		{"doctor parse error", []string{"doctor", "--unknown-flag"}, 2},
		{"init unknown flag", []string{"init", "--unknown-flag"}, 2},
		{"init missing name", []string{"init"}, 2},
		{"verify missing input", []string{"verify"}, 2},
		{"verify unknown flag", []string{"verify", "--unknown-flag"}, 2},
		{"unknown subcommand", []string{"notacommand"}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, code := runCLI(t, tt.args...)
			if code != tt.wantCode {
				t.Fatalf("exit code: got %d, want %d", code, tt.wantCode)
			}
		})
	}
}

func TestRunHelp(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{"help subcommand", []string{"help"}, 0},
		{"--help flag", []string{"--help"}, 0},
		{"-h flag", []string{"-h"}, 0},
		{"no args", []string{}, 2},
		{"doctor --help", []string{"doctor", "--help"}, 0},
		{"init --help", []string{"init", "--help"}, 0},
		{"init -h", []string{"init", "-h"}, 0},
		{"build --help", []string{"build", "--help"}, 0},
		{"link --help", []string{"link", "--help"}, 0},
		{"verify --help", []string{"verify", "--help"}, 0},
		{"verify -h", []string{"verify", "-h"}, 0},
		{"unknown command shows usage", []string{"--input", "/dev/null"}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := runCLI(t, tt.args...)
			if code != tt.wantCode {
				t.Fatalf("exit code: got %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(stdout+stderr, "Usage:") {
				t.Fatalf("expected 'Usage:' in output, got stdout=%q stderr=%q", stdout, stderr)
			}
		})
	}
}

func TestNewFlagSet(t *testing.T) {
	tests := []struct {
		name        string
		usage       string
		desc        string
		addFlag     bool
		wantContain []string
		wantAbsent  []string
	}{
		{
			name:        "basic usage and description",
			usage:       "tinybpf test [flags]",
			desc:        "Test command.",
			wantContain: []string{"Usage: tinybpf test [flags]", "Test command."},
			wantAbsent:  []string{"Flags:"},
		},
		{
			name:        "includes flags section when flags registered",
			usage:       "tinybpf test [flags]",
			desc:        "Test command.",
			addFlag:     true,
			wantContain: []string{"Usage:", "Flags:", "-myflag"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			fs := newFlagSet(&buf, tt.usage, tt.desc)
			if tt.addFlag {
				fs.String("myflag", "", "A test flag.")
			}
			fs.Usage()
			out := buf.String()
			for _, s := range tt.wantContain {
				if !strings.Contains(out, s) {
					t.Errorf("expected %q in output:\n%s", s, out)
				}
			}
			for _, s := range tt.wantAbsent {
				if strings.Contains(out, s) {
					t.Errorf("unexpected %q in output:\n%s", s, out)
				}
			}
		})
	}
}

func TestParseFlags(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOK   bool
	}{
		{"no args", nil, 0, true},
		{"valid flag", []string{"-v"}, 0, true},
		{"help flag", []string{"--help"}, 0, false},
		{"unknown flag", []string{"--unknown"}, 2, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			fs.Bool("v", false, "verbose")
			code, ok := parseFlags(fs, tt.args)
			if code != tt.wantCode || ok != tt.wantOK {
				t.Errorf("parseFlags(%v) = (%d, %v), want (%d, %v)",
					tt.args, code, ok, tt.wantCode, tt.wantOK)
			}
		})
	}
}

func TestRunVersion(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		setup       func(t *testing.T)
		wantContain string
	}{
		{
			name:        "version subcommand",
			args:        []string{"version"},
			wantContain: "tinybpf",
		},
		{
			name:        "--version flag",
			args:        []string{"--version"},
			wantContain: "tinybpf",
		},
		{
			name: "shows injected version variable",
			args: []string{"version"},
			setup: func(t *testing.T) {
				t.Helper()
				old := Version
				Version = "v0.1.0-test"
				t.Cleanup(func() { Version = old })
			},
			wantContain: "v0.1.0-test",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setup != nil {
				tt.setup(t)
			}
			stdout, _, code := runCLI(t, tt.args...)
			if code != 0 {
				t.Fatalf("exit code: got %d, want 0", code)
			}
			if !strings.Contains(stdout, tt.wantContain) {
				t.Fatalf("expected %q in output, got: %q", tt.wantContain, stdout)
			}
		})
	}
}

func TestModuleVersion(t *testing.T) {
	tinybpf := func(version string, replace *debug.Module) *debug.Module {
		return &debug.Module{Path: modulePath, Version: version, Replace: replace}
	}
	tests := []struct {
		name string
		info *debug.BuildInfo
		want string
	}{
		{"go install", &debug.BuildInfo{Main: *tinybpf("v0.9.0", nil)}, "v0.9.0"},
		{"go tool", &debug.BuildInfo{Main: debug.Module{Path: "my_probe", Version: "(devel)"}, Deps: []*debug.Module{{Path: "github.com/cilium/ebpf", Version: "v0.22.0"}, tinybpf("v0.9.0", nil)}}, "v0.9.0"},
		{"replaced dependency", &debug.BuildInfo{Main: debug.Module{Path: "my_probe"}, Deps: []*debug.Module{tinybpf("v0.0.0", &debug.Module{Path: "../tinybpf"})}}, "(dev)"},
		{"checkout without a version", &debug.BuildInfo{Main: *tinybpf("(devel)", nil)}, "(dev)"},
		{"not a dependency", &debug.BuildInfo{Main: debug.Module{Path: "other"}}, "(dev)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := moduleVersion(tt.info); got != tt.want {
				t.Errorf("moduleVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRegisterBuildFlags(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var req tinybpf.Request
	var programs, sections multiStringFlag
	var configPath string
	registerBuildFlags(fs, &req, &programs, &sections, &configPath)

	expected := []struct {
		name     string
		defValue string
	}{
		{"config", ""},
		{"output", "bpf.o"},
		{"o", "bpf.o"},
		{"cpu", "v3"},
		{"keep-temp", "false"},
		{"verbose", "false"},
		{"v", "false"},
		{"pass-pipeline", ""},
		{"opt-profile", "default"},
		{"timeout", "30s"},
		{"tmpdir", ""},
		{"btf", "false"},
		{"dump-ir", "false"},
		{"program-type", ""},
		{"program", ""},
		{"section", ""},
		{"llvm-link", ""},
		{"opt", ""},
		{"llc", ""},
		{"llvm-ar", ""},
		{"llvm-objcopy", ""},
		{"pahole", ""},
	}
	for _, tt := range expected {
		t.Run(tt.name, func(t *testing.T) {
			f := fs.Lookup(tt.name)
			if f == nil {
				t.Fatalf("flag %q not registered", tt.name)
			}
			if f.DefValue != tt.defValue {
				t.Errorf("default: got %q, want %q", f.DefValue, tt.defValue)
			}
		})
	}
}

func TestResolveConfigPath(t *testing.T) {
	tests := []struct {
		name     string
		explicit string
		config   string // where a tinybpf.json is, under the root
		wd       string // the working directory, under the root
		want     string
	}{
		{name: "an explicit path as given", explicit: "conf/tinybpf.json", config: ".", wd: ".", want: "conf/tinybpf.json"},
		{name: "one in the working directory", config: ".", wd: ".", want: config.Filename},
		{name: "one in a parent, relative to the working directory", config: ".", wd: "bpf/sub",
			want: filepath.Join("..", "..", config.Filename)},
		{name: "none", config: "elsewhere", wd: "bpf"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{tt.config, tt.wd} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(root, tt.config, config.Filename), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Chdir(filepath.Join(root, tt.wd))
			got, err := resolveConfigPath(tt.explicit)
			if err != nil || got != tt.want {
				t.Errorf("resolveConfigPath(%q) = %q, %v, want %q", tt.explicit, got, err, tt.want)
			}
		})
	}
}

func TestApplyBuildDefaults(t *testing.T) {
	fileCfg := &config.Config{Build: config.Build{
		Output:       "build/probe.bpf.o",
		Programs:     map[string]string{"handle_exec": "tracepoint/sched/sched_process_exec", "handle_exit": "tracepoint/sched/sched_process_exit"},
		CustomPasses: []string{"instcombine"},
	}}
	fileReq := config.ToRequest(fileCfg)
	tests := []struct {
		name string
		set  []string
		req  tinybpf.Request // the request the flags give
		want tinybpf.Request
	}{
		{
			name: "the config's settings, without flags",
			req:  tinybpf.Request{Output: "bpf.o"},
			want: tinybpf.Request{Output: "build/probe.bpf.o", Programs: fileReq.Programs, Sections: fileReq.Sections,
				CustomPasses: []string{"instcombine"}},
		},
		{
			name: "a flag's setting over the config's",
			set:  []string{"output"},
			req:  tinybpf.Request{Output: "x.o"},
			want: tinybpf.Request{Output: "x.o", Programs: fileReq.Programs, Sections: fileReq.Sections,
				CustomPasses: []string{"instcombine"}},
		},
		{
			name: "--program replaces build.programs, sections too",
			set:  []string{"program"},
			req:  tinybpf.Request{Programs: []string{"handle_exec"}},
			want: tinybpf.Request{Output: "build/probe.bpf.o", Programs: []string{"handle_exec"}, CustomPasses: []string{"instcombine"}},
		},
		{
			name: "--section replaces build.programs, programs too",
			set:  []string{"section"},
			req:  tinybpf.Request{Sections: map[string]string{"handle_exec": "kprobe/do_execve"}},
			want: tinybpf.Request{Output: "build/probe.bpf.o", Sections: map[string]string{"handle_exec": "kprobe/do_execve"},
				CustomPasses: []string{"instcombine"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set := make(map[string]bool)
			for _, f := range tt.set {
				set[f] = true
			}
			req := tt.req
			applyBuildDefaults(set, &req, &fileReq, fileCfg)
			if !reflect.DeepEqual(req, tt.want) {
				t.Errorf("request = %+v, want %+v", req, tt.want)
			}
		})
	}
}

func TestCliErrorf(t *testing.T) {
	tests := []struct {
		name        string
		format      string
		args        []any
		wantCode    int
		wantContain string
	}{
		{
			name:        "basic error",
			format:      "something %s",
			args:        []any{"bad"},
			wantCode:    1,
			wantContain: "error: something bad",
		},
		{
			name:        "no args",
			format:      "plain message",
			wantCode:    1,
			wantContain: "error: plain message",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			code := cliErrorf(&buf, tt.format, tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code: got %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(buf.String(), tt.wantContain) {
				t.Errorf("expected %q in output, got: %q", tt.wantContain, buf.String())
			}
		})
	}
}

func TestParseSectionFlags(t *testing.T) {
	tests := []struct {
		name    string
		flags   []string
		wantMap map[string]string
		wantErr string
	}{
		{
			name:    "nil input",
			flags:   nil,
			wantMap: nil,
		},
		{
			name:    "empty input",
			flags:   []string{},
			wantMap: nil,
		},
		{
			name:    "single mapping",
			flags:   []string{"handler=kprobe/sys_connect"},
			wantMap: map[string]string{"handler": "kprobe/sys_connect"},
		},
		{
			name:    "multiple mappings",
			flags:   []string{"a=xdp", "b=tc"},
			wantMap: map[string]string{"a": "xdp", "b": "tc"},
		},
		{
			name:    "whitespace trimmed",
			flags:   []string{" handler = kprobe/sys_connect "},
			wantMap: map[string]string{"handler": "kprobe/sys_connect"},
		},
		{
			name:    "missing equals",
			flags:   []string{"noequals"},
			wantErr: "invalid --section",
		},
		{
			name:    "empty name",
			flags:   []string{"=kprobe/sys_connect"},
			wantErr: "invalid --section",
		},
		{
			name:    "empty section",
			flags:   []string{"handler="},
			wantErr: "invalid --section",
		},
		{
			name:    "whitespace-only name",
			flags:   []string{"  =kprobe/sys_connect"},
			wantErr: "invalid --section",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSectionFlags(tt.flags)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatal("expected error")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected %q in error, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tt.wantMap) {
				t.Fatalf("got %v, want %v", got, tt.wantMap)
			}
			for k, v := range tt.wantMap {
				if got[k] != v {
					t.Errorf("key %q: got %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

func TestUsageErrorf(t *testing.T) {
	tests := []struct {
		name        string
		format      string
		args        []any
		wantCode    int
		wantContain []string
	}{
		{
			name:        "shows error and usage",
			format:      "something %s",
			args:        []any{"bad"},
			wantCode:    2,
			wantContain: []string{"error: something bad", "Usage:"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			fs := newFlagSet(&buf, "tinybpf test", "Test description.")
			code := usageErrorf(fs, &buf, tt.format, tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code: got %d, want %d", code, tt.wantCode)
			}
			out := buf.String()
			for _, s := range tt.wantContain {
				if !strings.Contains(out, s) {
					t.Errorf("expected %q in output:\n%s", s, out)
				}
			}
		})
	}
}
