package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/llvm"
)

func checkFullRequest(t *testing.T, req tinybpf.Request) {
	t.Helper()
	if req.Output != "out.o" {
		t.Errorf("Output = %q", req.Output)
	}
	if req.CPU != "v2" {
		t.Errorf("CPU = %q", req.CPU)
	}
	if req.Arch != "arm64" {
		t.Errorf("Arch = %q", req.Arch)
	}
	if req.OptProfile != "aggressive" {
		t.Errorf("OptProfile = %q", req.OptProfile)
	}
	if !req.EnableBTF {
		t.Error("EnableBTF should be true")
	}
	if req.Timeout.Seconds() != 45 {
		t.Errorf("Timeout = %v", req.Timeout)
	}
	if strings.Join(req.Programs, ",") != "handler,prog2" {
		t.Errorf("Programs = %v, want [handler prog2]", req.Programs)
	}
	if req.Sections["handler"] != "kprobe/sys_connect" {
		t.Errorf("Sections[handler] = %q", req.Sections["handler"])
	}
	if _, ok := req.Sections["prog2"]; ok {
		t.Error("prog2 should not have a section (empty value)")
	}
	if len(req.CustomPasses) != 1 || req.CustomPasses[0] != "inline" {
		t.Errorf("CustomPasses = %v", req.CustomPasses)
	}
	if req.Toolchain.LLVMLink != "/opt/llvm/bin/llvm-link" {
		t.Errorf("Toolchain.LLVMLink = %q", req.Toolchain.LLVMLink)
	}
	if req.Toolchain.TinyGo != "/opt/tinygo/bin/tinygo" {
		t.Errorf("Toolchain.TinyGo = %q", req.Toolchain.TinyGo)
	}
}

func TestToRequest(t *testing.T) {
	trueVal := true

	tests := []struct {
		name  string
		cfg   *Config
		check func(t *testing.T, req tinybpf.Request)
	}{
		{
			name: "maps all fields",
			cfg: &Config{
				Build: Build{
					Output:       "out.o",
					CPU:          "v2",
					Arch:         "arm64",
					OptProfile:   "aggressive",
					BTF:          &trueVal,
					Timeout:      "45s",
					Programs:     map[string]string{"prog2": "", "handler": "kprobe/sys_connect"},
					CustomPasses: []string{"inline"},
				},
				Toolchain: Toolchain{
					LLVMDir: "/opt/llvm/bin",
					TinyGo:  "/opt/tinygo/bin/tinygo",
				},
			},
			check: checkFullRequest,
		},
		{
			name: "empty config uses zero values",
			cfg:  &Config{},
			check: func(t *testing.T, req tinybpf.Request) {
				t.Helper()
				if req.Output != "" {
					t.Errorf("Output = %q, want empty", req.Output)
				}
				if req.EnableBTF {
					t.Error("EnableBTF should be false")
				}
				if req.Timeout != 0 {
					t.Errorf("Timeout = %v, want 0", req.Timeout)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := ToRequest(tt.cfg)
			tt.check(t, req)
		})
	}
}

func TestResolveToolchain(t *testing.T) {
	all := []string{"llvm-link", "opt", "llc", "llvm-ar", "llvm-objcopy"}
	tests := []struct {
		name string
		tc   Toolchain
		has  []string // the tools a directory has, given as llvm_dir; nil for no llvm_dir
		want func(dir string) tinybpf.Toolchain
	}{
		{
			name: "llvm_dir gives every LLVM tool it has, and not pahole",
			has:  all,
			want: func(dir string) tinybpf.Toolchain {
				return tinybpf.Toolchain{ToolOverrides: llvm.ToolOverrides{
					LLVMLink: filepath.Join(dir, "llvm-link"), Opt: filepath.Join(dir, "opt"), LLC: filepath.Join(dir, "llc"),
					LLVMAr: filepath.Join(dir, "llvm-ar"), Objcopy: filepath.Join(dir, "llvm-objcopy"),
				}}
			},
		},
		{
			name: "llvm_dir without llvm-ar or llvm-objcopy leaves them to PATH",
			has:  []string{"llvm-link", "opt", "llc"},
			want: func(dir string) tinybpf.Toolchain {
				return tinybpf.Toolchain{ToolOverrides: llvm.ToolOverrides{
					LLVMLink: filepath.Join(dir, "llvm-link"), Opt: filepath.Join(dir, "opt"), LLC: filepath.Join(dir, "llc"),
				}}
			},
		},
		{
			name: "llvm_dir gives the required tools it lacks, so the build fails naming it",
			has:  []string{},
			want: func(dir string) tinybpf.Toolchain {
				return tinybpf.Toolchain{ToolOverrides: llvm.ToolOverrides{
					LLVMLink: filepath.Join(dir, "llvm-link"), Opt: filepath.Join(dir, "opt"), LLC: filepath.Join(dir, "llc"),
				}}
			},
		},
		{
			name: "per-tool settings over llvm_dir, optional ones too",
			tc:   Toolchain{Opt: "/custom/opt", LLVMAr: "/custom/llvm-ar", Pahole: "/usr/local/bin/pahole", TinyGo: "/opt/tinygo"},
			has:  []string{"llvm-link", "opt", "llc"},
			want: func(dir string) tinybpf.Toolchain {
				return tinybpf.Toolchain{ToolOverrides: llvm.ToolOverrides{
					LLVMLink: filepath.Join(dir, "llvm-link"), Opt: "/custom/opt", LLC: filepath.Join(dir, "llc"),
					LLVMAr: "/custom/llvm-ar", Pahole: "/usr/local/bin/pahole",
				}, TinyGo: "/opt/tinygo"}
			},
		},
		{
			name: "nothing set, nothing given",
			want: func(string) tinybpf.Toolchain { return tinybpf.Toolchain{} },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc, dir := tt.tc, ""
			if tt.has != nil {
				dir = t.TempDir()
				for _, name := range tt.has {
					if err := os.WriteFile(filepath.Join(dir, name), nil, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				tc.LLVMDir = dir
			}
			if got, want := ResolveToolchain(tc), tt.want(dir); got != want {
				t.Errorf("ResolveToolchain = %+v, want %+v", got, want)
			}
		})
	}
}
