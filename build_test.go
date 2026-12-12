package tinybpf_test

import (
	"bytes"
	"cmp"
	"context"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/pipeline/pipelinetest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestBuild(t *testing.T) {
	tests := []struct {
		name         string
		cfg          func(t *testing.T) tinybpf.Config
		goarch       string
		wantPrograms []string
		wantMaps     []string
		wantErr      string
		wantStage    diag.Stage // the stage of wantErr; StageConfig if ""
	}{
		{
			name: "programs and maps as cilium/ebpf loads them, without the exported function in .text",
			cfg: func(t *testing.T) tinybpf.Config {
				t.Helper()
				return tinybpf.Config{Inputs: []string{pipelinetest.KitchenSinkIR(t)},
					Programs: pipelinetest.KitchenSinkSections}
			},
			wantPrograms: []string{"countRunning", "handle_exec", "kprobe_open", "tail_target", "xdp_count"},
			wantMaps:     []string{"Hits", "counters", "events", "jumps", "perCPU", "sched", "stats"},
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
			if !slices.Equal(result.Programs, tt.wantPrograms) {
				t.Errorf("Programs = %v, want %v", result.Programs, tt.wantPrograms)
			}
			if !slices.Equal(result.Maps, tt.wantMaps) {
				t.Errorf("Maps = %v, want %v", result.Maps, tt.wantMaps)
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

// update rewrites the golden manifests TestBuildExamples compares the examples' objects with.
var update = flag.Bool("update", false, "rewrite testdata/examples/*.manifest from the examples' objects")

// TestBuildExamples builds every example with its tinybpf.json, as `tinybpf build` does in its directory, for amd64
// and for arm64, each twice and without the cache, and checks that both builds write the same bytes and that each
// object holds what the example's manifest in testdata/examples records. It needs TinyGo and LLVM, so it runs only
// with TINYBPF_EXAMPLES=1; -update rewrites the manifests.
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
	manifests := filepath.Join(root, "testdata", "examples")
	found := make(map[string]bool)
	for _, path := range configs {
		dir := filepath.Dir(path)
		name := filepath.Base(dir)
		found[name+".manifest"] = true
		t.Run(name, func(t *testing.T) {
			checkManifest(t, filepath.Join(manifests, name+".manifest"), exampleManifest(t, dir))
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
		obj := buildExample(t, dir, arch)
		if again := buildExample(t, dir, arch); !bytes.Equal(obj, again) {
			t.Errorf("two %s builds wrote different objects, of %d and %d bytes", arch, len(obj), len(again))
		}
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
		if err != nil {
			t.Fatal(err)
		}
		if m := manifest(spec); got == "" {
			got = m
		} else if m != got {
			t.Errorf("the %s object differs from the amd64 one:\n%s", arch, lineDiff(got, m))
		}
	}
	return got
}

// checkManifest checks that got is the manifest in the file golden, or with -update writes it there.
func checkManifest(t *testing.T, golden, got string) {
	t.Helper()
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v; make test-examples UPDATE=1 writes it", err)
	}
	if got != string(want) {
		t.Errorf("the object differs from %s, which make test-examples UPDATE=1 rewrites:\n%s", golden,
			lineDiff(string(want), got))
	}
}

// buildExample builds the example in dir from its tinybpf.json for arch, without the cache, and returns its object.
func buildExample(t *testing.T, dir, arch string) []byte {
	t.Helper()
	t.Chdir(dir)
	cfg, err := tinybpf.LoadConfig(tinybpf.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Package = "./bpf"
	cfg.Output = filepath.Join(t.TempDir(), "out.o")
	cfg.Cache = new(false)
	cfg.Arch = arch
	if _, err := tinybpf.Build(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	obj, err := os.ReadFile(cfg.Output)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

// reLocalID matches the BTF type ID in a CO-RE relocation's description, which any change to the object's types
// renumbers.
var reLocalID = regexp.MustCompile(`, local_id=\d+`)

// manifest describes what spec holds, as testdata/examples records it for each example: each program's section and
// type, the helpers, kfuncs, and functions it calls, the maps it uses, and its CO-RE relocations; each map's type,
// key and value with their BTF types, maximum entries, flags, pinning, inner map, and contents; and each variable's
// section, size, and type.
func manifest(spec *ebpf.CollectionSpec) string {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		writeProgramSpec(&b, name, spec.Programs[name])
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		fmt.Fprintf(&b, "map %s\n", name)
		writeMapSpec(&b, spec.Maps[name], "\t")
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Variables)) {
		v := spec.Variables[name]
		fmt.Fprintf(&b, "variable %s\n\tsection %s\n\tsize %d\n\ttype %v\n", name, v.SectionName, v.Size(), v.Type.Type)
	}
	return b.String()
}

// writeProgramSpec writes the lines of the manifest of p, the program name, to b.
func writeProgramSpec(b *strings.Builder, name string, p *ebpf.ProgramSpec) {
	fmt.Fprintf(b, "program %s\n\tsection %s\n\ttype %s\n", name, p.SectionName, p.Type)
	uses := map[string]map[string]bool{}
	add := func(kind, what string) {
		if uses[kind] == nil {
			uses[kind] = map[string]bool{}
		}
		uses[kind][what] = true
	}
	defined := map[string]bool{}
	for _, ins := range p.Instructions {
		if sym := ins.Symbol(); sym != "" {
			defined[sym] = true
		}
	}
	for _, ins := range p.Instructions {
		switch {
		case ins.IsBuiltinCall():
			add("helpers", asm.BuiltinFunc(ins.Constant).String())
		case ins.IsKfuncCall(), ins.IsFunctionCall() && !defined[ins.Reference()]:
			// A kfunc is a function the object calls but doesn't define; a loader finds it by the BTF finalize adds
			// from the building machine's kernel, which a macOS build has none of.
			add("kfuncs", ins.Reference())
		case ins.IsFunctionCall():
			add("calls", ins.Reference())
		case ins.IsLoadFromMap():
			add("maps", ins.Reference())
		}
		if cr := btf.CORERelocationMetadata(&ins); cr != nil {
			add("core", reLocalID.ReplaceAllString(cr.String(), ""))
		}
	}
	for _, kind := range []string{"helpers", "kfuncs", "calls", "maps"} {
		if len(uses[kind]) > 0 {
			fmt.Fprintf(b, "\t%s %s\n", kind, strings.Join(slices.Sorted(maps.Keys(uses[kind])), " "))
		}
	}
	for _, cr := range slices.Sorted(maps.Keys(uses["core"])) {
		fmt.Fprintf(b, "\tcore %s\n", cr)
	}
}

// writeMapSpec writes the lines of m's manifest to b, each after indent.
func writeMapSpec(b *strings.Builder, m *ebpf.MapSpec, indent string) {
	fmt.Fprintf(b, "%stype %s\n%skey %d%s\n%svalue %d%s\n%smax entries %d\n", indent, m.Type,
		indent, m.KeySize, btfTypeSuffix(m.Key), indent, m.ValueSize, btfTypeSuffix(m.Value), indent, m.MaxEntries)
	if m.Flags != 0 {
		fmt.Fprintf(b, "%sflags %#x\n", indent, m.Flags)
	}
	if m.Pinning != ebpf.PinNone {
		fmt.Fprintf(b, "%spinning %d\n", indent, m.Pinning)
	}
	for _, kv := range m.Contents {
		if data, ok := kv.Value.([]byte); ok {
			if !slices.ContainsFunc(data, func(c byte) bool { return c != 0 }) {
				continue
			}
			kv.Value = fmt.Sprintf("%q", data)
		}
		fmt.Fprintf(b, "%scontents %v %v\n", indent, kv.Key, kv.Value)
	}
	if m.InnerMap != nil {
		fmt.Fprintf(b, "%sinner map\n", indent)
		writeMapSpec(b, m.InnerMap, indent+"\t")
	}
}

// btfTypeSuffix returns typ after a space, or "" if there is no type.
func btfTypeSuffix(typ btf.Type) string {
	if typ == nil {
		return ""
	}
	return fmt.Sprintf(" %v", typ)
}

// lineDiff returns the lines of got that want lacks, after a +, and those of want that got lacks, after a -.
func lineDiff(want, got string) string {
	wantLines, gotLines := strings.Split(want, "\n"), strings.Split(got, "\n")
	var b strings.Builder
	for _, l := range wantLines {
		if !slices.Contains(gotLines, l) {
			fmt.Fprintf(&b, "-%s\n", l)
		}
	}
	for _, l := range gotLines {
		if !slices.Contains(wantLines, l) {
			fmt.Fprintf(&b, "+%s\n", l)
		}
	}
	return b.String()
}
