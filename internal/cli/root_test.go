package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf"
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
			wantContain: []string{"Usage:", "Flags:", "-myflag", "-wait (default 10s)"},
			wantAbsent:  []string{"(default 0s)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			fs := newFlagSet(&buf, tt.usage, tt.desc)
			if tt.addFlag {
				fs.String("myflag", "", "A test flag.")
				fs.Duration("timeout", 0, "A duration flag whose default is another setting's.")
				fs.Duration("wait", 10*time.Second, "A duration flag with a default.")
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
	tests := []struct {
		name string
		args []string
		want tinybpf.Config
	}{
		{name: "no flags, no settings"},
		{
			name: "each flag its setting",
			args: []string{"-o", "x.o", "--cpu", "v4", "--keep-temp", "-v", "--pass-pipeline", "default<O1>",
				"--opt-profile", "aggressive", "--timeout", "1m", "--tmpdir", "/w", "--dump-ir", "--program-type", "xdp",
				"--llvm-dir", "/llvm", "--llvm-link", "/l", "--opt", "/o", "--llc", "/c", "--llvm-ar", "/a"},
			want: tinybpf.Config{Output: "x.o", CPU: "v4", KeepTemp: true, Verbose: true, PassPipeline: "default<O1>",
				OptProfile: "aggressive", Timeout: time.Minute, TempDir: "/w", DumpIR: true, ProgramType: "xdp",
				Toolchain: tinybpf.Toolchain{LLVMDir: "/llvm", LLVMLink: "/l", Opt: "/o", LLC: "/c", LLVMAr: "/a"}},
		},
		{name: "--cache=false, which a nil Cache isn't", args: []string{"--cache=false"},
			want: tinybpf.Config{Cache: new(false)}},
		{name: "--cache", args: []string{"--cache"}, want: tinybpf.Config{Cache: new(true)}},
		{name: "each --custom-pass, in order", args: []string{"--custom-pass", "instcombine", "--custom-pass", "dse"},
			want: tinybpf.Config{CustomPasses: []string{"instcombine", "dse"}}},
		{
			name: "--program and --section together, in either order",
			args: []string{"--section", "a=xdp", "--program", "a", "--program", "b", "--section", "c=kprobe/x"},
			want: tinybpf.Config{Programs: map[string]string{"a": "xdp", "b": "", "c": "kprobe/x"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			var got tinybpf.Config
			var configPath string
			registerBuildFlags(fs, &got, &configPath)
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("flags %q give %+v, want %+v", tt.args, got, tt.want)
			}
		})
	}
}

func TestOptionalBoolFlagSet(t *testing.T) {
	tests := []struct {
		value   string
		want    *bool
		wantErr string
	}{
		{value: "true", want: new(true)},
		{value: "false", want: new(false)},
		{value: "0", want: new(false)},
		{value: "maybe", wantErr: `invalid syntax`},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			var got *bool
			f := optionalBoolFlag{&got}
			err := f.Set(tt.value)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Set(%q) error = %v, want one containing %q", tt.value, err, tt.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) || f.String() != tt.value && f.String() != strconv.FormatBool(*tt.want) {
				t.Errorf("Set(%q) = %v, %v; String() = %q", tt.value, got, err, f.String())
			}
		})
	}
}

func TestProgramFlagSet(t *testing.T) {
	tests := []struct {
		name    string
		start   map[string]string
		value   string
		want    map[string]string
		wantErr string
	}{
		{name: "the first program", value: "a", want: map[string]string{"a": ""}},
		{name: "no name", value: " ", wantErr: "want a program's name, such as handle_connect"},
		{name: "space trimmed", value: " a ", want: map[string]string{"a": ""}},
		{name: "another program", start: map[string]string{"a": "xdp"}, value: "b",
			want: map[string]string{"a": "xdp", "b": ""}},
		{name: "a program --section gave a section keeps it", start: map[string]string{"a": "xdp"}, value: "a",
			want: map[string]string{"a": "xdp"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := programFlag(tt.start)
			err := got.Set(tt.value)
			if gotErr := fmt.Sprint(err); err != nil && gotErr != tt.wantErr || err == nil && tt.wantErr != "" {
				t.Fatalf("Set(%q) error = %v, want %q", tt.value, err, tt.wantErr)
			}
			if !reflect.DeepEqual(map[string]string(got), tt.want) {
				t.Errorf("Set(%q) = %v, want %v", tt.value, got, tt.want)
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
		{name: "one in the working directory", config: ".", wd: ".", want: tinybpf.ConfigFile},
		{name: "one in a parent, relative to the working directory", config: ".", wd: "bpf/sub",
			want: filepath.Join("..", "..", tinybpf.ConfigFile)},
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
			if err := os.WriteFile(filepath.Join(root, tt.config, tinybpf.ConfigFile), []byte("{}"), 0o600); err != nil {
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

func TestLoadProjectConfig(t *testing.T) {
	tests := []struct {
		name     string
		explicit string // the --config path, under the root; "" for none
		files    map[string]string
		want     tinybpf.Config
		wantErr  string
	}{
		{name: "none"},
		{name: "the one in the working directory", files: map[string]string{"tinybpf.json": `{"build": {"cpu": "v2"}}`},
			want: tinybpf.Config{CPU: "v2"}},
		{name: "the one --config names", explicit: "conf/tinybpf.json",
			files: map[string]string{"tinybpf.json": `{"build": {"cpu": "v2"}}`, "conf/tinybpf.json": `{"build": {"cpu": "v4"}}`},
			want:  tinybpf.Config{CPU: "v4"}},
		{name: "one that can't be read", files: map[string]string{"tinybpf.json": `{"build": {"cpuu": "v2"}}`},
			wantErr: `json: unknown field "cpuu"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for name, data := range tt.files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Chdir(root)
			got, err := loadProjectConfig(tt.explicit)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("loadProjectConfig error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("loadProjectConfig(%q) = %+v, %v, want %+v", tt.explicit, got, err, tt.want)
			}
		})
	}
}

func TestNameSettings(t *testing.T) {
	tests := []struct {
		name  string
		msg   string
		flags tinybpf.Config
		file  tinybpf.Config
		want  string
	}{
		{name: "a setting the flags set, by its flag", msg: `Config.CPU "v9" is not a BPF CPU version`,
			flags: tinybpf.Config{CPU: "v9"}, file: tinybpf.Config{CPU: "v2"}, want: `--cpu "v9" is not a BPF CPU version`},
		{name: "a setting the file sets, by its key", msg: `Config.CPU "v9" is not a BPF CPU version`,
			file: tinybpf.Config{CPU: "v9"}, want: `build.cpu "v9" is not a BPF CPU version`},
		{name: "a setting neither sets, by both", msg: "Config.Arch, or GOARCH, names it",
			want: "--arch or build.arch, or GOARCH, names it"},
		{name: "a tool, by its flag", msg: "install llvm-ar, or name it with Config.Toolchain.LLVMAr",
			flags: tinybpf.Config{Toolchain: tinybpf.Toolchain{LLVMAr: "/a"}}, want: "install llvm-ar, or name it with --llvm-ar"},
		{name: "a tool, by its key", msg: "set Config.Toolchain.LLVMDir or Config.Toolchain.LLC",
			file: tinybpf.Config{Toolchain: tinybpf.Toolchain{LLVMDir: "/llvm"}},
			want: "set toolchain.llvm_dir or --llc or toolchain.llc"},
		{name: "a setting without a key, by its flag", msg: "Config.Jobs is -1, which is negative",
			want: "--jobs is -1, which is negative"},
		{name: "a setting the CLI sets otherwise, as it is", msg: "one of Config.Package and Config.Inputs",
			want: "one of Config.Package and Config.Inputs"},
		{name: "the programs, by both flags", msg: "which Config.Programs names",
			flags: tinybpf.Config{Programs: map[string]string{"a": ""}}, want: "which --program and --section names"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nameSettings(tt.msg, tt.flags, tt.file); got != tt.want {
				t.Errorf("nameSettings(%q) = %q, want %q", tt.msg, got, tt.want)
			}
		})
	}
}

func TestIsSet(t *testing.T) {
	tests := []struct {
		name string
		cfg  tinybpf.Config
		want bool
	}{
		{name: "CPU", want: false},
		{name: "CPU", cfg: tinybpf.Config{CPU: "v2"}, want: true},
		{name: "Cache", cfg: tinybpf.Config{Cache: new(false)}, want: true},
		{name: "Toolchain.LLC", cfg: tinybpf.Config{Toolchain: tinybpf.Toolchain{Opt: "/o"}}, want: false},
		{name: "Toolchain.LLC", cfg: tinybpf.Config{Toolchain: tinybpf.Toolchain{LLC: "/c"}}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSet(tt.cfg, tt.name); got != tt.want {
				t.Errorf("isSet(%+v, %q) = %v, want %v", tt.cfg, tt.name, got, tt.want)
			}
		})
	}
}

// TestSettings checks that settings names each setting the CLI sets by a flag it registers, and by the key tinybpf.json
// has for it.
func TestSettings(t *testing.T) {
	data, err := json.Marshal(tinybpf.Config{Output: "o", CPU: "c", Arch: "a", Programs: map[string]string{"p": ""},
		ProgramType: "t", OptProfile: "o", PassPipeline: "p", CustomPasses: []string{"c"}, Cache: new(true),
		Timeout: time.Second, Toolchain: tinybpf.Toolchain{LLVMDir: "d", LLVMLink: "l", Opt: "o", LLC: "c", LLVMAr: "a", TinyGo: "t"}})
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]map[string]any
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	keys := make(map[string]bool)
	for object, settings := range file {
		for key := range settings {
			keys[object+"."+key] = true
		}
	}
	registered := make(map[string]bool)
	for _, register := range []func(*flag.FlagSet){
		func(fs *flag.FlagSet) { var c string; registerBuildFlags(fs, new(tinybpf.Config), &c) },
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		register(fs)
		fs.VisitAll(func(f *flag.Flag) { registered["--"+f.Name] = true })
	}
	registered["--arch"], registered["--tinygo"], registered["--jobs"] = true, true, true // build's, and link's
	for _, s := range settings {
		t.Run(s.name, func(t *testing.T) {
			for f := range strings.SplitSeq(s.flag, " and ") {
				if !registered[f] {
					t.Errorf("setting %s's flag %s is not registered", s.name, f)
				}
			}
			if s.key != "" && !keys[s.key] {
				t.Errorf("setting %s's key %s is not tinybpf.json's", s.name, s.key)
			}
			delete(keys, s.key)
		})
	}
	for key := range keys {
		t.Errorf("tinybpf.json's key %s is no setting's", key)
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

func TestSectionFlagSet(t *testing.T) {
	tests := []struct {
		name    string
		start   map[string]string
		value   string
		want    map[string]string
		wantErr bool
	}{
		{name: "the first section", value: "handler=kprobe/sys_connect",
			want: map[string]string{"handler": "kprobe/sys_connect"}},
		{name: "space trimmed", value: " handler = kprobe/sys_connect ",
			want: map[string]string{"handler": "kprobe/sys_connect"}},
		{name: "a program --program named gets it", start: map[string]string{"handler": "", "b": "tc"},
			value: "handler=xdp", want: map[string]string{"handler": "xdp", "b": "tc"}},
		{name: "missing equals", value: "noequals", wantErr: true},
		{name: "empty name", value: "=kprobe/sys_connect", wantErr: true},
		{name: "empty section", value: "handler=", wantErr: true},
		{name: "whitespace-only name", value: "  =kprobe/sys_connect", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sectionFlag(tt.start)
			err := got.Set(tt.value)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "want <program>=<section>") {
					t.Fatalf("Set(%q) error = %v, want one asking for <program>=<section>", tt.value, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(map[string]string(got), tt.want) {
				t.Errorf("Set(%q) = %v, %v, want %v", tt.value, got, err, tt.want)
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
