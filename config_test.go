package tinybpf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestLoadConfig(t *testing.T) {
	tests := []struct {
		name    string
		json    string // the file's contents; "" for no file
		want    func(dir string) Config
		wantErr string
	}{
		{
			name: "the file's settings, its paths in its directory",
			json: `{"build": {"output": "build/probe.bpf.o", "cpu": "v2", "timeout": "1m"},
				"toolchain": {"llc": "tools/llc", "opt": "opt-22"}}`,
			want: func(dir string) Config {
				return Config{Output: filepath.Join(dir, "build", "probe.bpf.o"), CPU: "v2", Timeout: time.Minute,
					Toolchain: Toolchain{LLC: filepath.Join(dir, "tools", "llc"), Opt: "opt-22"}}
			},
		},
		{
			name: "settings Build checks, unchecked",
			json: `{"build": {"timeout": "-5s", "opt_profile": "fastest"}}`,
			want: func(string) Config { return Config{Timeout: -5 * time.Second, OptProfile: "fastest"} },
		},
		{name: "a file that is not tinybpf.json's", json: `{"build": {"outptu": "x.o"}}`,
			wantErr: `parsing config "DIR/tinybpf.json": json: unknown field "outptu"`},
		{name: "no file", wantErr: `reading config "DIR/tinybpf.json"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, ConfigFile)
			if tt.json != "" {
				testutil.WriteFile(t, dir, ConfigFile, tt.json)
			}
			got, err := LoadConfig(path)
			if tt.wantErr != "" {
				if want := strings.ReplaceAll(tt.wantErr, "DIR", dir); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("LoadConfig error = %v, want one containing %q", err, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := tt.want(dir); !reflect.DeepEqual(got, want) {
				t.Errorf("LoadConfig = %+v, want %+v", got, want)
			}
		})
	}
}

func TestConfigResolvePaths(t *testing.T) {
	tests := []struct {
		name string
		dir  string
		cfg  Config
		want Config
	}{
		{name: "nothing to resolve", dir: "/proj"},
		{
			name: "relative paths in the directory",
			dir:  "/proj",
			cfg: Config{Output: "out/probe.bpf.o", Toolchain: Toolchain{LLVMDir: "llvm/bin", LLVMLink: "bin/llvm-link",
				Opt: "./opt", LLC: "tools/llc", LLVMAr: "ar/llvm-ar", TinyGo: "./tinygo"}},
			want: Config{Output: "/proj/out/probe.bpf.o", Toolchain: Toolchain{LLVMDir: "/proj/llvm/bin",
				LLVMLink: "/proj/bin/llvm-link", Opt: "/proj/opt", LLC: "/proj/tools/llc", LLVMAr: "/proj/ar/llvm-ar",
				TinyGo: "/proj/tinygo"}},
		},
		{
			name: "a tool's path in the working directory, which is no name",
			dir:  ".",
			cfg:  Config{Output: "probe.bpf.o", Toolchain: Toolchain{LLC: "./llc", Opt: "bin/opt", TinyGo: "tinygo"}},
			want: Config{Output: "probe.bpf.o", Toolchain: Toolchain{LLC: "./llc", Opt: "bin/opt", TinyGo: "tinygo"}},
		},
		{
			name: "absolute paths, and tools by name, as they are",
			dir:  "/proj",
			cfg:  Config{Output: "/out/probe.bpf.o", Toolchain: Toolchain{LLVMDir: "/llvm", LLC: "llc-22", TinyGo: "tinygo"}},
			want: Config{Output: "/out/probe.bpf.o", Toolchain: Toolchain{LLVMDir: "/llvm", LLC: "llc-22", TinyGo: "tinygo"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.cfg
			got.resolvePaths(tt.dir)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("resolvePaths = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestFindConfig(t *testing.T) {
	tests := []struct {
		name   string
		config string // where a tinybpf.json is, under the root; "" for none
		module string // where a go.mod is, under the root; "" for none
		temp   bool   // whether the root is the system's temporary directory
		start  string // the directory to start from, under the root
		want   string // the path found, under the root; "" for none
	}{
		{name: "in the directory", config: ".", start: ".", want: ConfigFile},
		{name: "in a parent", config: ".", module: ".", start: "sub/deep", want: ConfigFile},
		{name: "the nearest", config: "sub", module: ".", start: "sub/deep", want: filepath.Join("sub", ConfigFile)},
		{name: "above the module", config: ".", module: "sub", start: "sub/deep"},
		{name: "in a parent, in no module", config: ".", start: "sub/deep"},
		{name: "in the temporary directory, whose go.mod makes no module", config: ".", module: ".", temp: true, start: "sub/deep"},
		{name: "none", module: ".", start: "sub"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "sub", "deep"), 0o750); err != nil {
				t.Fatal(err)
			}
			if tt.config != "" {
				testutil.WriteFile(t, filepath.Join(root, tt.config), ConfigFile, "{}")
				if tt.config != "." { // a tinybpf.json above the nearest is not found
					testutil.WriteFile(t, root, ConfigFile, "{}")
				}
			}
			if tt.module != "" {
				testutil.WriteFile(t, filepath.Join(root, tt.module), "go.mod", "module x\n")
			}
			if tt.temp {
				t.Setenv("TMPDIR", root)
			}
			want := ""
			if tt.want != "" {
				want = filepath.Join(root, tt.want)
			}
			got, err := FindConfig(filepath.Join(root, tt.start))
			if err != nil || got != want {
				t.Errorf("FindConfig = %q, %v, want %q", got, err, want)
			}
		})
	}
}

func TestConfigOverride(t *testing.T) {
	base := Config{
		Output:    "build/probe.bpf.o",
		Programs:  map[string]string{"handle_exec": "tracepoint/sched/sched_process_exec", "handle_exit": ""},
		Cache:     new(true),
		Timeout:   time.Minute,
		Toolchain: Toolchain{LLVMDir: "/llvm", LLC: "/llvm/llc"},
	}
	tests := []struct {
		name string
		o    Config
		want func(c *Config)
	}{
		{name: "nothing set, nothing changed", want: func(*Config) {}},
		{
			name: "each setting o sets",
			o:    Config{Output: "x.o", CPU: "v4", Timeout: time.Second, Verbose: true, Stdout: os.Stdout},
			want: func(c *Config) {
				c.Output, c.CPU, c.Timeout, c.Verbose, c.Stdout = "x.o", "v4", time.Second, true, os.Stdout
			},
		},
		{name: "a bool turned off", o: Config{Cache: new(false)}, want: func(c *Config) { c.Cache = new(false) }},
		{
			name: "programs replaced whole",
			o:    Config{Programs: map[string]string{"handle_exec": "kprobe/do_execve"}},
			want: func(c *Config) { c.Programs = map[string]string{"handle_exec": "kprobe/do_execve"} },
		},
		{
			name: "the toolchain tool by tool",
			o:    Config{Toolchain: Toolchain{LLC: "llc-22", TinyGo: "/tinygo"}},
			want: func(c *Config) { c.Toolchain.LLC, c.Toolchain.TinyGo = "llc-22", "/tinygo" },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, want := base, base
			got.Override(tt.o)
			tt.want(&want)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("Override = %+v, want %+v", got, want)
			}
		})
	}
}

func TestConfigMarshalJSON(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{name: "nothing set", want: `{"build":{}}`},
		{
			name: "the settings under build, the timeout as text",
			cfg: Config{Output: "build/probe.bpf.o", Programs: map[string]string{"probe": "kprobe/do_unlinkat"},
				Cache: new(false), Timeout: 90 * time.Second},
			want: `{"build":{"output":"build/probe.bpf.o","programs":{"probe":"kprobe/do_unlinkat"},"cache":false,` +
				`"timeout":"1m30s"}}`,
		},
		{
			name: "the toolchain under toolchain, without what is not in tinybpf.json",
			cfg:  Config{Package: "./bpf", Verbose: true, Jobs: 4, Toolchain: Toolchain{LLC: "llc-22"}},
			want: `{"build":{},"toolchain":{"llc":"llc-22"}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.cfg)
			if err != nil || string(got) != tt.want {
				t.Errorf("Marshal = %s, %v, want %s", got, err, tt.want)
			}
		})
	}
}

func TestConfigUnmarshalJSON(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		want    Config
		wantErr string
	}{
		{name: "empty object", json: `{}`},
		{
			name: "every key",
			json: `{"build": {"output": "o.bpf.o", "cpu": "v2", "arch": "arm64", "programs": {"p": "xdp", "q": ""},
				"program_type": "xdp", "opt_profile": "aggressive", "pass_pipeline": "default<O1>",
				"custom_passes": ["dse"], "cache": false, "timeout": "45s"},
				"toolchain": {"llvm_dir": "/llvm", "llvm_link": "/l", "opt": "/o", "llc": "/c", "llvm_ar": "/a",
				"tinygo": "/t"}}`,
			want: Config{Output: "o.bpf.o", CPU: "v2", Arch: "arm64", Programs: map[string]string{"p": "xdp", "q": ""},
				ProgramType: "xdp", OptProfile: "aggressive", PassPipeline: "default<O1>", CustomPasses: []string{"dse"},
				Cache: new(false), Timeout: 45 * time.Second,
				Toolchain: Toolchain{LLVMDir: "/llvm", LLVMLink: "/l", Opt: "/o", LLC: "/c", LLVMAr: "/a", TinyGo: "/t"}},
		},
		{name: "whitespace after the object", json: "{}\n\n"},
		{name: "invalid JSON", json: `{not json}`, wantErr: "invalid character 'n'"},
		{name: "data after the object", json: `{} {}`, wantErr: "invalid character '{' after top-level value"},
		{name: "unknown top-level key", json: `{"biuld": {}}`, wantErr: `json: unknown field "biuld"`},
		{name: "unknown build key", json: `{"build": {"outptu": "x.o"}}`, wantErr: `json: unknown field "outptu"`},
		{name: "a setting not in tinybpf.json", json: `{"build": {"verbose": true}}`,
			wantErr: `json: unknown field "verbose"`},
		{name: "the toolchain under build", json: `{"build": {"toolchain": {}}}`,
			wantErr: `json: unknown field "toolchain"`},
		{name: "unknown toolchain key", json: `{"toolchain": {"llvmdir": "/usr/lib/llvm-22/bin"}}`,
			wantErr: `json: unknown field "llvmdir"`},
		{name: "a timeout that is no duration", json: `{"build": {"timeout": "soon"}}`,
			wantErr: `timeout: time: invalid duration "soon"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got Config
			err := json.Unmarshal([]byte(tt.json), &got)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Unmarshal error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Unmarshal = %+v, want %+v", got, tt.want)
			}
		})
	}
}
