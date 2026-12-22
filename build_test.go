package tinybpf_test

import (
	"bytes"
	"cmp"
	"context"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/testutil"
	"github.com/kyleseneker/tinybpf/internal/transform/transformtest"
)

func TestBuild(t *testing.T) {
	tests := []struct {
		name      string
		cfg       func(t *testing.T) tinybpf.Config
		goarch    string
		wantErr   string
		wantStage diag.Stage // the stage of wantErr; StageConfig if ""
	}{
		{
			name: "programs and maps as cilium/ebpf loads them, without the exported function in .text",
			cfg: func(t *testing.T) tinybpf.Config {
				t.Helper()
				return tinybpf.Config{Inputs: []string{transformtest.KitchenSink(t)},
					Programs: testutil.KitchenSinkSections}
			},
		},
		{
			name: "an LLVM tool that is not there, found after the settings are checked",
			cfg: func(*testing.T) tinybpf.Config {
				return tinybpf.Config{Inputs: []string{"a.ll"}, Toolchain: tinybpf.Toolchain{LLC: "/nonexistent/llc"}}
			},
			wantErr: "finding llc: stat /nonexistent/llc: no such file or directory\nhint: install LLVM, or name the " +
				"tool with Config.Toolchain.LLC, or its directory with Config.Toolchain.LLVMDir",
			wantStage: diag.StageDiscover,
		},
		{
			name:    "neither Package nor Inputs",
			cfg:     func(*testing.T) tinybpf.Config { return tinybpf.Config{} },
			wantErr: "exactly one of Config.Package and Config.Inputs must be set",
		},
		{
			name: "both Package and Inputs",
			cfg: func(*testing.T) tinybpf.Config {
				return tinybpf.Config{Package: "./bpf", Inputs: []string{"a.ll"}}
			},
			wantErr: "exactly one of Config.Package and Config.Inputs must be set",
		},
		{
			name: "unsupported architecture",
			cfg:  func(*testing.T) tinybpf.Config { return tinybpf.Config{Package: "./bpf", Arch: "386"} },
			wantErr: "tinybpf builds objects for amd64 and arm64 kernels, not 386; Config.Arch, or GOARCH, names the " +
				"architecture of the kernels the object is for",
		},
		{
			name:   "unsupported GOARCH",
			cfg:    func(*testing.T) tinybpf.Config { return tinybpf.Config{Package: "./bpf"} },
			goarch: "arm",
			wantErr: "tinybpf builds objects for amd64 and arm64 kernels, not arm; Config.Arch, or GOARCH, names the " +
				"architecture of the kernels the object is for",
		},
		{
			name:    "the architecture of a package build only, and a CPU llc does not know",
			cfg:     func(*testing.T) tinybpf.Config { return tinybpf.Config{Inputs: []string{"a.ll"}, CPU: "v9"} },
			goarch:  "arm",
			wantErr: `Config.CPU "v9" is not a BPF CPU version; the versions are generic, probe, v1, v2, v3, v4`,
		},
		{
			name: "every setting that is wrong, at once",
			cfg: func(*testing.T) tinybpf.Config {
				return tinybpf.Config{Package: "./bpf", Arch: "amd64", CPU: "v5", OptProfile: "fast",
					ProgramType: "xdp", Programs: map[string]string{"p": "kprobe/x"}, Timeout: -time.Second, Jobs: -1}
			},
			wantErr: "5 problems:\n" +
				`  Config.CPU "v5" is not a BPF CPU version; the versions are generic, probe, v1, v2, v3, v4` + "\n" +
				`  section "kprobe/x" for program "p" is not of Config.ProgramType "xdp"` + "\n" +
				`  Config.OptProfile "fast" is not an optimization profile; the profiles are aggressive, ` +
				"conservative, default, verifier-safe\n" +
				"  Config.Timeout is -1s, which is negative\n" +
				"  Config.Jobs is -1, which is negative",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOARCH", tt.goarch)
			cfg := tt.cfg(t)
			cfg.Output = filepath.Join(t.TempDir(), "prog.bpf.o")
			cfg.Cache = new(false)
			result, err := tinybpf.Build(context.Background(), cfg)
			if tt.wantErr != "" {
				stage := cmp.Or(tt.wantStage, diag.StageConfig)
				if err == nil || err.Error() != tt.wantErr || !diag.IsStage(err, stage) {
					t.Fatalf("Build error =\n%v\nwant one of stage %s:\n%s", err, stage, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			spec, err := ebpf.LoadCollectionSpec(cfg.Output)
			if err != nil {
				t.Fatal(err)
			}
			wantPrograms := slices.Sorted(maps.Keys(spec.Programs))
			wantMaps := slices.DeleteFunc(slices.Sorted(maps.Keys(spec.Maps)), func(m string) bool {
				return strings.HasPrefix(m, ".") // a data section's
			})
			if !slices.Equal(result.Programs, wantPrograms) || !slices.Equal(result.Maps, wantMaps) {
				t.Errorf("Programs, Maps = %v, %v; want the object's, %v, %v", result.Programs, result.Maps,
					wantPrograms, wantMaps)
			}
		})
	}
}

func TestBuildTinyGoFailureHint(t *testing.T) {
	const flags = "tinygo build -gc=none -scheduler=none -panic=trap -opt=0 ./bpf"
	tests := []struct {
		name   string
		arch   string
		goarch string
		goos   string
		stderr string
		want   string
	}{
		{
			name:   "unsupported Go toolchain",
			arch:   "amd64",
			stderr: "requires go version 1.19 through 1.25, got go1.26",
			want:   "TinyGo refuses the Go on PATH; put a Go it accepts first on PATH",
		},
		{
			name:   "compile error",
			arch:   "amd64",
			stderr: "bpf/main.go:3:2: undefined: x",
			want:   "fix the Go errors above; tinybpf compiles the package with: GOOS=linux GOARCH=amd64 " + flags,
		},
		{
			name:   "goroutine",
			arch:   "amd64",
			stderr: "bpf/probe.go:19:2: attempted to start a goroutine without a scheduler",
			want:   "a BPF program has no scheduler, so it cannot start a goroutine",
		},
		{
			name:   "TinyGo failed without a Go error",
			arch:   "amd64",
			stderr: "error: could not find wasm-opt",
			want:   "ensure TinyGo is installed and the package compiles with: GOOS=linux GOARCH=amd64 " + flags,
		},
		{
			name:   "TinyGo compiles for Linux on the architecture",
			arch:   "arm64",
			goos:   "darwin",
			stderr: "target $GOOS/$GOARCH",
			want:   "target linux/arm64",
		},
		{
			name:   "architecture from GOARCH",
			goarch: "arm64",
			stderr: "error",
			want:   "with: GOOS=linux GOARCH=arm64 " + flags,
		},
		{
			name:   "Arch over GOARCH",
			arch:   "arm64",
			goarch: "amd64",
			stderr: "error",
			want:   "with: GOOS=linux GOARCH=arm64 " + flags,
		},
		{
			name:   "host architecture",
			stderr: "error",
			want:   "with: GOOS=linux GOARCH=" + runtime.GOARCH + " " + flags,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOARCH", tt.goarch)
			t.Setenv("GOOS", tt.goos)
			// TinyGo is named by name, as --tinygo tinygo does, which PATH resolves.
			dir := t.TempDir()
			testutil.MakeFakeTool(t, dir, "tinygo", "echo \""+tt.stderr+"\" >&2\nexit 1\n")
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			// Timeout and Stdout stay unset to exercise the defaults.
			_, err := tinybpf.Build(context.Background(), tinybpf.Config{
				Package:   "./bpf",
				Arch:      tt.arch,
				Output:    filepath.Join(t.TempDir(), "out.o"),
				Verbose:   true,
				Toolchain: tinybpf.Toolchain{TinyGo: "tinygo"},
			})
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q should contain %q", err.Error(), tt.want)
			}
		})
	}
}

// TestBuildExamples builds every example with its tinybpf.json, as `tinybpf build` does in its directory, for amd64
// and for arm64, each twice and without the cache, and checks that both builds write the same bytes and that each
// object holds what the example's manifest in testdata/examples records. It also builds each with the verifier-safe
// profile, the only one whose pipeline is tinybpf's own, not LLVM's. It needs TinyGo and LLVM, so it runs only with
// TINYBPF_EXAMPLES=1; UPDATE=1 rewrites the manifests.
func TestBuildExamples(t *testing.T) {
	if os.Getenv("TINYBPF_EXAMPLES") == "" {
		t.Skip("set TINYBPF_EXAMPLES=1 to build every example; it needs TinyGo and LLVM")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	configs, err := filepath.Glob(filepath.Join(root, "examples", "*", "tinybpf.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifests := testutil.Fixture("examples")
	found := make(map[string]bool)
	for _, path := range configs {
		dir := filepath.Dir(path)
		name := filepath.Base(dir)
		found[name+".manifest"] = true
		t.Run(name, func(t *testing.T) {
			testutil.Golden(t, filepath.Join(manifests, name+".manifest"), exampleManifest(t, dir))
			buildExample(t, dir, "amd64", "verifier-safe")
		})
	}
	entries, err := os.ReadDir(manifests)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !found[e.Name()] {
			t.Errorf("testdata/examples has %s, which is no example's manifest", e.Name())
		}
	}
}

// exampleManifest builds the example in dir for amd64 and for arm64, each twice, checks that the two builds wrote the
// same bytes and that the arm64 object holds what the amd64 one does, and returns the manifest of the amd64 one.
func exampleManifest(t *testing.T, dir string) string {
	t.Helper()
	var got string
	for _, arch := range []string{"amd64", "arm64"} {
		obj := buildExample(t, dir, arch, "")
		if again := buildExample(t, dir, arch, ""); !bytes.Equal(obj, again) {
			t.Errorf("two %s builds wrote different objects, of %d and %d bytes", arch, len(obj), len(again))
		}
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
		if err != nil {
			t.Fatal(err)
		}
		if m := testutil.Manifest(spec); got == "" {
			got = m
		} else if m != got {
			t.Errorf("the %s object differs from the amd64 one:\n%s", arch, testutil.LineDiff(got, m))
		}
	}
	return got
}

// buildExample builds the example in dir from its tinybpf.json for arch, with the optimization profile, or the
// default one if "", and without the cache, and returns its object.
func buildExample(t *testing.T, dir, arch, profile string) []byte {
	t.Helper()
	t.Chdir(dir)
	cfg, err := tinybpf.LoadConfig(tinybpf.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Package = "./bpf"
	cfg.Output = filepath.Join(t.TempDir(), "out.o")
	cfg.Cache = new(false)
	cfg.Arch, cfg.OptProfile = arch, profile
	if _, err := tinybpf.Build(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	obj, err := os.ReadFile(cfg.Output)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}
