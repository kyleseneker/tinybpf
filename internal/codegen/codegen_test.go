package codegen

import (
	"bytes"
	"fmt"
	"go/format"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/internal/pipeline/pipelinetest"
)

func TestExportedName(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"kprobe_openat", "KprobeOpenat"},
		{"xdp_filter", "XdpFilter"},
		{"events", "Events"},
		{"blocked_ports", "BlockedPorts"},
		{"counters", "Counters"},
		{"raw_tracepoint_sched_process_exec", "RawTracepointSchedProcessExec"},
		{"lsm_file_open", "LsmFileOpen"},
		{"a_b_c", "ABC"},
		{"__leading_underscores", "LeadingUnderscores"},
		{"trailing__double", "TrailingDouble"},
		{"0init", "0init"},
		{"123_bad", "123Bad"},
		{"Already_upper", "AlreadyUpper"},
		{"_", "_"},
		{"__", "_"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got := ExportedName(tt.in)
			if got != tt.want {
				t.Errorf("ExportedName(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestGenerate(t *testing.T) {
	tests := []struct {
		name      string
		pkg       string
		obj       *Object
		object    func(t *testing.T) string // a BPF object whose Object, read by ReadObject, is obj
		types     []string                  // the types ReadObject reads object with
		embedPath string
		ident     string
		alongside string // the prefix of another loader of obj, in the package test runs in
		contains  []string
		absent    []string
		test      string // a test file of package pkg, run with the generated source and OBJECT set to object's path
		wantErr   string
	}{
		{
			name:      "loaders of different prefixes in one package",
			pkg:       "loader",
			object:    pipelinetest.KitchenSink,
			ident:     "Sink",
			alongside: "sink",
			contains: []string{
				"type SinkObjects struct {\n\tSinkPrograms\n\tSinkMaps\n\tSinkVariables\n}",
				"func LoadSink(objectPath string) (*SinkObjects, error)",
				"func LoadSinkWith(objectPath string, configure func(*SinkSpecs) error) (*SinkObjects, error)",
				"func LoadSinkWithOptions(objectPath string, configure func(*SinkSpecs) error, opts *ebpf.CollectionOptions)",
				"func _SinkConfigureSpec(spec *ebpf.CollectionSpec, configure func(*SinkSpecs) error) error",
				"func (o *SinkObjects) Close()",
			},
			absent: []string{"type Objects struct", "func Load("},
			test: `package loader

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

func TestConfigureSpecs(t *testing.T) {
	var _ func(string) (*SinkObjects, error) = LoadSink
	var _ func(string) (*sinkObjects, error) = loadSink
	for _, configure := range []func(*ebpf.CollectionSpec) error{
		func(spec *ebpf.CollectionSpec) error {
			return _SinkConfigureSpec(spec, func(s *SinkSpecs) error { s.XdpCount = nil; return nil })
		},
		func(spec *ebpf.CollectionSpec) error {
			return _sinkConfigureSpec(spec, func(s *sinkSpecs) error { s.XdpCount = nil; return nil })
		},
	} {
		spec, err := ebpf.LoadCollectionSpec(os.Getenv("OBJECT"))
		if err != nil {
			t.Fatal(err)
		}
		if err := configure(spec); err != nil {
			t.Fatal(err)
		}
		if spec.Programs["xdp_count"] != nil {
			t.Error("xdp_count is still a program")
		}
	}
}
`,
		},
		{
			name:   "the object's types, declared with its layout",
			pkg:    "loader",
			object: pipelinetest.KitchenSink,
			types:  []string{"xdp_md"},
			contains: []string{
				"\t\"structs\"\n",
				"type Stat struct {\n\t_    structs.HostLayout\n\tLock struct {\n",
				"type XdpMd struct {\n\t_       structs.HostLayout\n\tData    uint32\n\tDataEnd uint32\n}",
			},
			test: `package loader

import (
	"os"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

func TestTypes(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec(os.Getenv("OBJECT"))
	if err != nil {
		t.Fatal(err)
	}
	if size := unsafe.Sizeof(Stat{}); size != uintptr(spec.Maps["stats"].ValueSize) {
		t.Errorf("Stat is %d bytes, but stats's values are %d", size, spec.Maps["stats"].ValueSize)
	}
	if off := unsafe.Offsetof(Stat{}.Count); off != 8 {
		t.Errorf("Stat.Count is at %d, want 8, after the lock and its padding", off)
	}
	if size := unsafe.Sizeof(XdpMd{}); size != 8 {
		t.Errorf("XdpMd is %d bytes, want 8", size)
	}
}
`,
		},
		{
			name:      "an unexported prefix, embedded",
			pkg:       "loader",
			obj:       &Object{Programs: []string{"handler"}, Maps: []string{"events"}},
			embedPath: "probe.bpf.o",
			ident:     "probe",
			contains: []string{
				"var _probeBytes []byte",
				"type probeObjects struct",
				"type probeSpecs struct",
				"func loadProbe() (*probeObjects, error)",
				"return loadProbeWith(nil)",
				"bytes.NewReader(_probeBytes)",
				"func _probeConfigureSpec(",
			},
			absent: []string{"_bpfBytes"},
		},
		{
			name:      "an embedded object for arm64 builds only for arm64",
			pkg:       "loader",
			obj:       &Object{Programs: []string{"handler"}, Arch: "arm64"},
			embedPath: "probe.bpf.o",
			contains:  []string{"// Code generated by tinybpf; DO NOT EDIT.\n\n//go:build arm64\n\npackage loader\n"},
		},
		{
			name:     "a loader that takes the object's path builds for any architecture",
			pkg:      "loader",
			obj:      &Object{Programs: []string{"handler"}, Arch: "arm64"},
			contains: []string{"// Code generated by tinybpf; DO NOT EDIT.\n\npackage loader\n"},
			absent:   []string{"//go:build"},
		},
		{
			name:    "a prefix that is no Go identifier",
			pkg:     "loader",
			obj:     &Object{Programs: []string{"handler"}},
			ident:   "my-probe",
			wantErr: `identifier prefix "my-probe" is not a Go identifier`,
		},
		{
			name:    "a package name that is no Go identifier",
			pkg:     "my-loader",
			obj:     &Object{Programs: []string{"handler"}},
			wantErr: `package name "my-loader" is not a Go identifier`,
		},
		{
			name:      "an embed path with a line break",
			pkg:       "loader",
			obj:       &Object{Programs: []string{"handler"}},
			embedPath: "probe.o\nvar x int",
			wantErr:   "has a line break",
		},
		{
			name:   "a skipped program leaves the program array slots that held it empty",
			pkg:    "loader",
			object: pipelinetest.KitchenSink,
			test: `package loader

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

func TestConfigureSpec(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec(os.Getenv("OBJECT"))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Maps["jumps"].Contents) != 1 {
		t.Fatalf("jumps holds %v, want tail_target", spec.Maps["jumps"].Contents)
	}
	if err := configureSpec(spec, func(s *Specs) error { s.TailTarget = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if spec.Programs["tail_target"] != nil {
		t.Error("tail_target is still a program")
	}
	if c := spec.Maps["jumps"].Contents; len(c) != 0 {
		t.Errorf("jumps holds %v, want nothing", c)
	}
}
`,
		},
		{
			name: "specs and LoadWith (file path mode)",
			pkg:  "loader",
			obj: &Object{
				Programs:  []string{"execve_enter"},
				Maps:      []string{"events"},
				Variables: []string{"maxArgs", "targUID"},
			},
			contains: []string{
				"type Objects struct {\n\tPrograms\n\tMaps\n\tVariables\n}",
				"type Specs struct {\n\tProgramSpecs\n\tMapSpecs\n\tVariableSpecs\n}",
				`ExecveEnter *ebpf.ProgramSpec ` + "`" + `ebpf:"execve_enter"` + "`",
				`Events *ebpf.MapSpec ` + "`" + `ebpf:"events"` + "`",
				`MaxArgs *ebpf.VariableSpec ` + "`" + `ebpf:"maxArgs"` + "`",
				`TargUID *ebpf.VariableSpec ` + "`" + `ebpf:"targUID"` + "`",
				`MaxArgs *ebpf.Variable ` + "`" + `ebpf:"maxArgs"` + "`",
				`TargUID: coll.Variables["targUID"],`,
				"func Load(objectPath string) (*Objects, error)",
				"return LoadWith(objectPath, nil)",
				"func LoadWith(objectPath string, configure func(*Specs) error) (*Objects, error)",
				"return LoadWithOptions(objectPath, configure, nil)",
				"func LoadWithOptions(objectPath string, configure func(*Specs) error, opts *ebpf.CollectionOptions) (*Objects, error)",
				"opts = &ebpf.CollectionOptions{}",
				"coll, err := ebpf.NewCollectionWithOptions(spec, *opts)",
				"spec.Assign(&specs)",
				`"execve_enter": specs.ExecveEnter,`,
				"delete(spec.Programs, name)",
				`ExecveEnter: coll.DetachProgram("execve_enter"),`,
			},
		},
		{
			name: "specs and LoadWith in embed mode",
			pkg:  "loader",
			obj: &Object{
				Programs:  []string{"execve_enter"},
				Variables: []string{"targUID"},
			},
			embedPath: "prog.bpf.o",
			contains: []string{
				"func Load() (*Objects, error)",
				"return LoadWith(nil)",
				"func LoadWith(configure func(*Specs) error) (*Objects, error)",
				"return LoadWithOptions(configure, nil)",
				"func LoadWithOptions(configure func(*Specs) error, opts *ebpf.CollectionOptions) (*Objects, error)",
				"bytes.NewReader(_bpfBytes)",
			},
			absent: []string{"objectPath"},
		},
		{
			name: "objects without variables still get specs and LoadWith",
			pkg:  "loader",
			obj:  &Object{Programs: []string{"do_unlinkat"}},
			contains: []string{
				`DoUnlinkat *ebpf.ProgramSpec ` + "`" + `ebpf:"do_unlinkat"` + "`",
				"type VariableSpecs struct {\n}",
				"type Variables struct {\n}",
				"func LoadWith(objectPath string, configure func(*Specs) error) (*Objects, error)",
			},
		},
		{
			name: "name collision between program and variable",
			pkg:  "test",
			obj: &Object{
				Programs:  []string{"a_b"},
				Variables: []string{"a_b"},
			},
			wantErr: "name collision",
		},
		{
			name: "two programs and two maps (file path mode)",
			pkg:  "loader",
			obj: &Object{
				Programs: []string{"kprobe_openat", "xdp_filter"},
				Maps:     []string{"blocklist", "events"},
			},
			contains: []string{
				"package loader",
				"// Code generated by tinybpf; DO NOT EDIT.",
				"KprobeOpenat",
				`ebpf:"kprobe_openat"`,
				"XdpFilter",
				`ebpf:"xdp_filter"`,
				"Blocklist",
				`ebpf:"blocklist"`,
				"Events",
				`ebpf:"events"`,
				"func Load(objectPath string)",
				"rlimit.RemoveMemlock()",
				"coll, err := ebpf.NewCollectionWithOptions(spec, *opts)",
				`KprobeOpenat: coll.DetachProgram("kprobe_openat"),`,
				`Events:    coll.DetachMap("events"),`,
				"func (o *Objects) Close()",
				"func (p *Programs) Close()",
				"func (m *Maps) Close()",
				"type Objects struct",
				"type Programs struct",
				"type Maps struct",
			},
			absent: []string{"go:embed", "_bpfBytes"},
		},
		{
			name: "single program no maps",
			pkg:  "main",
			obj: &Object{
				Programs: []string{"handler"},
			},
			contains: []string{
				"package main",
				"type Maps struct",
				`Handler *ebpf.Program`,
			},
		},
		{
			name: "single program single map",
			pkg:  "loader",
			obj: &Object{
				Programs: []string{"trace_openat2"},
				Maps:     []string{"events"},
			},
			contains: []string{
				`TraceOpenat2 *ebpf.Program`,
				`Events *ebpf.Map`,
				"p.TraceOpenat2.Close()",
				"m.Events.Close()",
			},
		},
		{
			name:      "embed mode",
			pkg:       "loader",
			embedPath: "build/probe.bpf.o",
			obj: &Object{
				Programs: []string{"handler"},
				Maps:     []string{"events"},
			},
			contains: []string{
				"package loader",
				`//go:embed build/probe.bpf.o`,
				"var _bpfBytes []byte",
				`_ "embed"`,
				`"bytes"`,
				"func Load() (*Objects, error)",
				"LoadCollectionSpecFromReader",
				"bytes.NewReader(_bpfBytes)",
			},
			absent: []string{"func Load(objectPath string)"},
		},
		{
			name: "name collision between program and map",
			pkg:  "test",
			obj: &Object{
				Programs: []string{"a_b"},
				Maps:     []string{"a_b"},
			},
			wantErr: "name collision",
		},
		{
			name: "name collision between programs",
			pkg:  "test",
			obj: &Object{
				Programs: []string{"a_b", "a_b"},
			},
			wantErr: "name collision",
		},
		{
			name:    "a program that would be the Close method",
			pkg:     "test",
			obj:     &Object{Programs: []string{"close"}},
			wantErr: `program "close" gives the field Close, which is its struct's Close method`,
		},
		{
			name:    "a map that would be the Close method",
			pkg:     "test",
			obj:     &Object{Maps: []string{"close"}},
			wantErr: `map "close" gives the field Close`,
		},
		{
			name:     "a variable named close, whose struct has no Close method",
			pkg:      "test",
			obj:      &Object{Variables: []string{"close"}},
			contains: []string{"Close *ebpf.Variable `ebpf:\"close\"`"},
		},
		{
			name:    "a name whose field is no Go identifier",
			pkg:     "test",
			obj:     &Object{Maps: []string{"_1st"}},
			wantErr: `map "_1st" gives the field "1st", which is no exported Go identifier`,
		},
		{
			name:    "a name whose field is not exported",
			pkg:     "test",
			obj:     &Object{Variables: []string{"été"}},
			wantErr: "which is no exported Go identifier",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj, object := tt.obj, ""
			if tt.object != nil {
				object = tt.object(t)
				var err error
				if obj, err = ReadObject(object, tt.types); err != nil {
					t.Fatal(err)
				}
			}
			src, err := Generate(obj, Options{Package: tt.pkg, EmbedPath: tt.embedPath, Ident: tt.ident})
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
				t.Fatalf("Generate failed: %v", err)
			}
			text := string(src)
			for _, s := range tt.contains {
				if !strings.Contains(text, s) {
					t.Errorf("generated source missing %q", s)
				}
			}
			for _, s := range tt.absent {
				if strings.Contains(text, s) {
					t.Errorf("generated source should not contain %q", s)
				}
			}
			if tt.test != "" {
				files := map[string][]byte{"loader_bpf.go": src}
				if tt.alongside != "" {
					other, err := Generate(obj, Options{Package: tt.pkg, Ident: tt.alongside})
					if err != nil {
						t.Fatal(err)
					}
					files["alongside_bpf.go"] = other
				}
				runLoaderTest(t, files, tt.test, object)
			}
		})
	}
}

// reModule matches the module directive of a go.mod.
var reModule = regexp.MustCompile(`(?m)^module .*$`)

// runLoaderTest runs go test on loaders, generated loaders by file name, and test, a test file of their package, in a
// module of their own that requires what tinybpf does, with OBJECT set to object. It runs offline, from the module
// cache.
func runLoaderTest(t *testing.T, loaders map[string][]byte, test, object string) {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	gosum, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files := map[string][]byte{
		"go.mod":         reModule.ReplaceAll(gomod, []byte("module loadertest")),
		"go.sum":         gosum,
		"loader_test.go": []byte(test),
	}
	maps.Copy(files, loaders)
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(gobin, "test", "-count=1", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "OBJECT="+object)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go test of the generated loader: %v\n%s", err, out)
	}
}

// commentObject returns the path of a BPF object that llc builds with comments, the strings of its .comment section,
// and without one if there are none. It skips t without llc.
func commentObject(t *testing.T, comments ...string) string {
	t.Helper()
	llc, err := exec.LookPath("llc")
	if err != nil {
		t.Skip("missing llc")
	}
	var ir strings.Builder
	ir.WriteString("target triple = \"bpf\"\n")
	if len(comments) > 0 {
		ir.WriteString("module asm \".section .comment,\\22MS\\22,@progbits,1\"\n")
	}
	for _, c := range comments {
		fmt.Fprintf(&ir, "module asm \".asciz \\22%s\\22\"\n", c)
	}
	ir.WriteString("define i32 @prog(ptr %ctx) section \"xdp\" {\n  ret i32 2\n}\n")
	dir := t.TempDir()
	ll, obj := filepath.Join(dir, "prog.ll"), filepath.Join(dir, "prog.o")
	if err := os.WriteFile(ll, []byte(ir.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(llc, "-march=bpf", "-filetype=obj", "-o", obj, ll).CombinedOutput(); err != nil {
		t.Fatalf("llc: %v\n%s", err, out)
	}
	return obj
}

func TestObjectArch(t *testing.T) {
	tests := []struct {
		name     string
		comments []string
		path     string
		want     string
		wantErr  string
	}{
		{name: "amd64", comments: []string{"tinybpf arch=amd64"}, want: "amd64"},
		{name: "arm64, after another compiler's name", comments: []string{"clang version 22.1.0", "tinybpf arch=arm64"}, want: "arm64"},
		{name: "none, without a .comment section"},
		{name: "none, in another compiler's .comment section", comments: []string{"clang version 22.1.0"}},
		{name: "a value that is no GOARCH", comments: []string{"tinybpf arch=amd64 x"}, wantErr: `records architecture "amd64 x", which is no GOARCH`},
		{name: "no such file", path: "nosuch.o", wantErr: "nosuch.o"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path
			if path == "" {
				path = commentObject(t, tt.comments...)
			}
			got, err := objectArch(path)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("objectArch() error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("objectArch() = %q, want %q", got, tt.want)
			}
		})
	}
}

// kitchenSinkArch returns the GOARCH that TinyGo built the kitchen-sink fixture for, which make fixtures sets to amd64
// and compat to each lane's architecture, from its target triple.
func kitchenSinkArch(t *testing.T) string {
	t.Helper()
	ir, err := os.ReadFile(pipelinetest.KitchenSinkIR(t))
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case bytes.Contains(ir, []byte(`target triple = "x86_64-`)):
		return "amd64"
	case bytes.Contains(ir, []byte(`target triple = "aarch64-`)):
		return "arm64"
	}
	t.Fatal("the kitchen-sink fixture is for neither amd64 nor arm64")
	return ""
}

func TestReadObject(t *testing.T) {
	kitchenSink := &Object{
		Programs:  []string{"countRunning", "handle_exec", "kprobe_open", "tail_target", "xdp_count"},
		Maps:      []string{"Hits", "counters", "events", "jumps", "perCPU", "sched", "stats"},
		Variables: []string{"lastPid", "marker", "threshold", "weights"},
	}
	tests := []struct {
		name      string
		path      func(t *testing.T) string
		types     []string
		want      *Object
		wantArch  func(t *testing.T) string // the architecture the object records
		wantTypes []string
		wantErr   string
	}{
		{
			name:      "every feature of the bpf package, with an exported function in .text that is no program",
			path:      pipelinetest.KitchenSink,
			want:      kitchenSink,
			wantArch:  kitchenSinkArch,
			wantTypes: []string{"stat"},
		},
		{
			name:      "a type asked for, besides those of the maps and variables",
			path:      pipelinetest.KitchenSink,
			types:     []string{"xdp_md"},
			want:      kitchenSink,
			wantArch:  kitchenSinkArch,
			wantTypes: []string{"stat", "xdp_md"},
		},
		{
			name:    "a type the object lacks",
			path:    pipelinetest.KitchenSink,
			types:   []string{"nosuch"},
			wantErr: "type nosuch",
		},
		{
			name:    "a type Go has",
			path:    pipelinetest.KitchenSink,
			types:   []string{"uint32"},
			wantErr: "type uint32 is no struct, union, or enum",
		},
		{
			name: "no such file",
			path: func(t *testing.T) string {
				t.Helper()
				return filepath.Join(t.TempDir(), "does-not-exist.o")
			},
			wantErr: "read BPF object",
		},
		{
			name: "not an ELF",
			path: func(t *testing.T) string {
				t.Helper()
				p := filepath.Join(t.TempDir(), "bad.o")
				if err := os.WriteFile(p, []byte("not an elf"), 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			},
			wantErr: "read BPF object",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadObject(tt.path(t), tt.types)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ReadObject() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if names := typeNames(got.Types); !slices.Equal(names, tt.wantTypes) {
				t.Errorf("ReadObject() types = %v, want %v", names, tt.wantTypes)
			}
			got.Types = nil
			want := *tt.want
			if tt.wantArch != nil {
				want.Arch = tt.wantArch(t)
			}
			if !reflect.DeepEqual(*got, want) {
				t.Errorf("ReadObject() = %+v, want %+v", *got, want)
			}
		})
	}
}

// typeNames returns the names of types.
func typeNames(types []btf.Type) []string {
	var names []string
	for _, typ := range types {
		names = append(names, typ.TypeName())
	}
	return names
}

// The types of TestObjectOf's, TestAddType's, TestDeclaredType's, and TestTypeDeclarations's cases.
var (
	u32       = &btf.Int{Name: "uint32", Size: 4}
	statType  = &btf.Typedef{Name: "stat", Type: &btf.Struct{Size: 8, Members: []btf.Member{{Name: "count", Type: u32}}}}
	eventType = &btf.Struct{Name: "event", Size: 4, Members: []btf.Member{{Name: "pid", Type: u32}}}
	kindType  = &btf.Enum{Name: "kind", Size: 4, Values: []btf.EnumValue{{Name: "KIND_A", Value: 0}}}
	opsType   = &btf.Struct{Name: "sched_ext_ops", Size: 8, Members: []btf.Member{{Name: "running", Type: &btf.Pointer{}}}}
)

func TestObjectOf(t *testing.T) {
	tests := []struct {
		name    string
		spec    *ebpf.CollectionSpec
		want    *Object
		wantErr string
	}{
		{
			name: "the types of the maps' keys and values and of the variables, each once, without a struct_ops map's",
			spec: &ebpf.CollectionSpec{
				Programs: map[string]*ebpf.ProgramSpec{"handle": {}},
				Maps: map[string]*ebpf.MapSpec{
					"stats": {Type: ebpf.Hash, Key: u32, Value: statType},
					"byPid": {Type: ebpf.Hash, Key: &btf.Const{Type: statType}, Value: eventType},
					"ops":   {Type: ebpf.StructOpsMap, Value: opsType},
				},
				Variables: map[string]*ebpf.VariableSpec{
					"events": {Type: &btf.Var{Name: "events", Type: &btf.Array{Type: eventType, Nelems: 2}}},
					"kinds":  {Type: &btf.Var{Name: "kinds", Type: kindType}},
				},
			},
			want: &Object{
				Programs:  []string{"handle"},
				Maps:      []string{"byPid", "ops", "stats"},
				Variables: []string{"events", "kinds"},
				Types:     []btf.Type{eventType, kindType, statType},
			},
		},
		{
			name: "programs, maps, and variables, sorted, without the maps of data sections",
			spec: &ebpf.CollectionSpec{
				Programs:  map[string]*ebpf.ProgramSpec{"xdp_filter": {}, "kprobe_openat": {}},
				Maps:      map[string]*ebpf.MapSpec{"events": {}, "blocklist": {}, ".bss": {}, ".rodata": {}},
				Variables: map[string]*ebpf.VariableSpec{"targUID": {}, "maxArgs": {}},
			},
			want: &Object{
				Programs:  []string{"kprobe_openat", "xdp_filter"},
				Maps:      []string{"blocklist", "events"},
				Variables: []string{"maxArgs", "targUID"},
			},
		},
		{
			name: "struct_ops maps without programs",
			spec: &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"minimalSched": {Type: ebpf.StructOpsMap}}},
			want: &Object{Maps: []string{"minimalSched"}},
		},
		{
			name:    "maps without programs",
			spec:    &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"counts": {Type: ebpf.Hash}}},
			wantErr: "no BPF programs or struct_ops maps",
		},
		{
			name:    "empty",
			spec:    &ebpf.CollectionSpec{},
			wantErr: "no BPF programs or struct_ops maps",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := objectOf(tt.spec)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("objectOf() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("objectOf() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestAddType(t *testing.T) {
	tests := []struct {
		name  string
		types []btf.Type
		t     btf.Type
		want  []btf.Type
	}{
		{"a struct", nil, eventType, []btf.Type{eventType}},
		{"one of a name already added", []btf.Type{statType}, &btf.Typedef{Name: "stat", Type: eventType}, []btf.Type{statType}},
		{"an integer", []btf.Type{statType}, u32, []btf.Type{statType}},
		{"nothing", nil, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := addType(tt.types, tt.t); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("addType() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDeclaredType(t *testing.T) {
	tests := []struct {
		name string
		t    btf.Type
		want btf.Type
	}{
		{"a struct", eventType, eventType},
		{"a typedef of a struct, which names it", statType, statType},
		{"a const struct", &btf.Const{Type: eventType}, eventType},
		{"an array of enums", &btf.Array{Type: kindType, Nelems: 4}, kindType},
		{"an unnamed struct", &btf.Struct{Size: 4}, nil},
		{"an integer", u32, nil},
		{"a pointer", &btf.Pointer{Target: eventType}, nil},
		{"nothing", nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := declaredType(tt.t); got != tt.want {
				t.Errorf("declaredType() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestTypeDeclarations(t *testing.T) {
	tests := []struct {
		name             string
		types            []btf.Type
		stem             string
		embedded         bool
		want             []string
		wantNeedsStructs bool
		wantErr          string
	}{
		{
			name:  "an enum",
			types: []btf.Type{kindType},
			want:  []string{"type Kind uint32\n\nconst (\n\tKindKINDA Kind = 0\n)"},
		},
		{
			name:             "a struct, after the stem",
			types:            []btf.Type{eventType},
			stem:             "probe",
			want:             []string{"type probeEvent struct {\n\t_   structs.HostLayout\n\tPid uint32\n}"},
			wantNeedsStructs: true,
		},
		{
			name: "a struct with a Go struct's padding",
			types: []btf.Type{&btf.Struct{Name: "flow_id", Size: 4, Members: []btf.Member{
				{Name: "proto", Type: &btf.Int{Name: "uint8", Size: 1}},
				{Name: "_", Type: &btf.Array{Type: &btf.Int{Name: "uint8", Size: 1}, Nelems: 3}, Offset: 8},
			}}},
			want:             []string{"type FlowId struct {\n\t_     structs.HostLayout\n\tProto uint8\n\t_     [3]uint8\n}"},
			wantNeedsStructs: true,
		},
		{
			name:    "a name the loader has",
			types:   []btf.Type{&btf.Struct{Name: "objects", Size: 4}},
			wantErr: "type objects would be named Objects, as the loader's Objects is",
		},
		{
			name:    "two types of one name",
			types:   []btf.Type{eventType, &btf.Typedef{Name: "event_", Type: eventType}},
			wantErr: "type event_ would be named Event, as type event is",
		},
		{
			name:    "a type Go can't declare",
			types:   []btf.Type{opsType},
			wantErr: "declare type sched_ext_ops in Go",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, needsStructs, err := typeDeclarations(tt.types, names{tt.stem}, tt.embedded)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("typeDeclarations() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for i := range got {
				src, err := format.Source([]byte(got[i]))
				if err != nil {
					t.Fatalf("format %q: %v", got[i], err)
				}
				got[i] = string(src)
			}
			if !slices.Equal(got, tt.want) || needsStructs != tt.wantNeedsStructs {
				t.Errorf("typeDeclarations() = %q, %v, want %q, %v", got, needsStructs, tt.want, tt.wantNeedsStructs)
			}
		})
	}
}

func TestNamesAll(t *testing.T) {
	tests := []struct {
		stem     string
		embedded bool
		want     []string
	}{
		{"", false, []string{"Objects", "Programs", "Maps", "Variables", "Specs", "ProgramSpecs", "MapSpecs",
			"VariableSpecs", "Load", "LoadWith", "LoadWithOptions", "configureSpec"}},
		{"probe", true, []string{"probeObjects", "probePrograms", "probeMaps", "probeVariables", "probeSpecs",
			"probeProgramSpecs", "probeMapSpecs", "probeVariableSpecs", "loadProbe", "loadProbeWith",
			"loadProbeWithOptions", "_probeConfigureSpec", "_probeBytes"}},
	}
	for _, tt := range tests {
		t.Run(tt.stem, func(t *testing.T) {
			if got := (names{tt.stem}).all(tt.embedded); !slices.Equal(got, tt.want) {
				t.Errorf("names{%q}.all(%v) = %q, want %q", tt.stem, tt.embedded, got, tt.want)
			}
		})
	}
}

func TestFields(t *testing.T) {
	tests := []struct {
		names []string
		want  []field
	}{
		{[]string{"handle_exec", "Hits"}, []field{{"handle_exec", "HandleExec"}, {"Hits", "Hits"}}},
		{nil, []field{}},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.names, ","), func(t *testing.T) {
			if got := fields(tt.names); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("fields(%q) = %v, want %v", tt.names, got, tt.want)
			}
		})
	}
}

func TestNamesLoad(t *testing.T) {
	tests := []struct {
		stem string
		want string
	}{
		{"", "Load"},
		{"Probe", "LoadProbe"},
		{"probe", "loadProbe"},
		{"_probe", "load_probe"},
	}
	for _, tt := range tests {
		t.Run(tt.stem, func(t *testing.T) {
			if got := (names{tt.stem}).Load(); got != tt.want {
				t.Errorf("names{%q}.Load() = %q, want %q", tt.stem, got, tt.want)
			}
		})
	}
}

func TestNamesConfigureSpec(t *testing.T) {
	tests := []struct {
		stem string
		want string
	}{
		{"", "configureSpec"},
		{"Probe", "_ProbeConfigureSpec"},
		{"probe", "_probeConfigureSpec"},
	}
	for _, tt := range tests {
		t.Run(tt.stem, func(t *testing.T) {
			if got := (names{tt.stem}).ConfigureSpec(); got != tt.want {
				t.Errorf("names{%q}.ConfigureSpec() = %q, want %q", tt.stem, got, tt.want)
			}
		})
	}
}

func TestNamesBytes(t *testing.T) {
	tests := []struct {
		stem string
		want string
	}{
		{"", "_bpfBytes"},
		{"Probe", "_ProbeBytes"},
		{"probe", "_probeBytes"},
	}
	for _, tt := range tests {
		t.Run(tt.stem, func(t *testing.T) {
			if got := (names{tt.stem}).Bytes(); got != tt.want {
				t.Errorf("names{%q}.Bytes() = %q, want %q", tt.stem, got, tt.want)
			}
		})
	}
}

func TestUpperFirst(t *testing.T) {
	tests := []struct {
		s    string
		want string
	}{
		{"probe", "Probe"},
		{"Probe", "Probe"},
		{"_probe", "_probe"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			if got := upperFirst(tt.s); got != tt.want {
				t.Errorf("upperFirst(%q) = %q, want %q", tt.s, got, tt.want)
			}
		})
	}
}
