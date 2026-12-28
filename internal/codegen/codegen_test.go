package codegen

import (
	"go/format"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/internal/object"
	"github.com/kyleseneker/tinybpf/internal/pipeline/pipelinetest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
	"github.com/kyleseneker/tinybpf/internal/transform/transformtest"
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
		{"0init", "X0init"},
		{"_1", "X1"},
		{"_1st_word", "X1stWord"},
		{"word_1", "Word1"},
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
		obj       *object.Contents
		object    func(t *testing.T) string  // a BPF object whose contents are obj
		types     []string                   // the names of the types to declare besides the object's own
		wantArch  func(tb testing.TB) string // the architecture the loader builds for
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
			obj:       &object.Contents{Programs: []string{"handler"}, Maps: []string{"events"}},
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
			obj:       &object.Contents{Programs: []string{"handler"}, Arch: "arm64"},
			embedPath: "probe.bpf.o",
			contains:  []string{"// Code generated by tinybpf; DO NOT EDIT.\n\n//go:build arm64\n\npackage loader\n"},
		},
		{
			name:      "an embedded object builds for the architecture TinyGo built it for",
			pkg:       "loader",
			object:    pipelinetest.KitchenSink,
			embedPath: "sink.bpf.o",
			wantArch:  transformtest.KitchenSinkArch,
		},
		{
			name:     "a loader that takes the object's path builds for any architecture",
			pkg:      "loader",
			obj:      &object.Contents{Programs: []string{"handler"}, Arch: "arm64"},
			contains: []string{"// Code generated by tinybpf; DO NOT EDIT.\n\npackage loader\n"},
			absent:   []string{"//go:build"},
		},
		{
			name:    "a prefix that is no Go identifier",
			pkg:     "loader",
			obj:     &object.Contents{Programs: []string{"handler"}},
			ident:   "my-probe",
			wantErr: `identifier prefix "my-probe" is not a Go identifier`,
		},
		{
			name:    "a package name that is no Go identifier",
			pkg:     "my-loader",
			obj:     &object.Contents{Programs: []string{"handler"}},
			wantErr: `package name "my-loader" is not a Go identifier`,
		},
		{
			name:    "the blank identifier as the package name",
			pkg:     "_",
			obj:     &object.Contents{Programs: []string{"handler"}},
			wantErr: `package name "_" is not a Go identifier that a package can have`,
		},
		{
			name:      "an embed path that Go can't embed",
			pkg:       "loader",
			obj:       &object.Contents{Programs: []string{"handler"}},
			embedPath: "probe.o\nvar x int",
			wantErr:   "go:embed can't embed the object, so rename it: malformed file path",
		},
		{
			name:      "an embed path with a space and a pattern's characters",
			pkg:       "loader",
			obj:       &object.Contents{Programs: []string{"handler"}},
			embedPath: "object files/probe[1].bpf.o",
			test: `package loader

import "testing"

func TestEmbed(t *testing.T) {
	if string(_bpfBytes) != "object" {
		t.Errorf("the loader embeds %q", _bpfBytes)
	}
}
`,
		},
		{
			name: "programs, maps, and variables named for the loader's own types",
			pkg:  "loader",
			obj: &object.Contents{
				Programs:  []string{"program_specs", "probe_program_specs", "programs", "objects"},
				Maps:      []string{"map_specs", "maps", "specs"},
				Variables: []string{"variable_specs", "variables"},
			},
			alongside: "Probe",
			test: `package loader

import (
	"testing"

	"github.com/cilium/ebpf"
)

func TestConfigureSpec(t *testing.T) {
	program, m, v := &ebpf.ProgramSpec{}, &ebpf.MapSpec{}, &ebpf.VariableSpec{}
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{
			"program_specs": program, "probe_program_specs": program, "programs": program, "objects": program,
		},
		Maps:      map[string]*ebpf.MapSpec{"map_specs": m, "maps": m, "specs": m},
		Variables: map[string]*ebpf.VariableSpec{"variable_specs": v, "variables": v},
	}
	if err := configureSpec(spec, func(s *Specs) error {
		s.ProgramSpecs.ProgramSpecs = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if spec.Programs["program_specs"] != nil || spec.Programs["probe_program_specs"] == nil {
		t.Errorf("programs = %v, want all but program_specs", spec.Programs)
	}
}
`,
		},
		{
			name: "an object that is not the one the loader was generated from",
			pkg:  "loader",
			obj:  &object.Contents{Programs: []string{"probe"}, Maps: []string{"events"}},
			test: `package loader

import (
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func TestConfigureSpec(t *testing.T) {
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"probe": {}}, Maps: map[string]*ebpf.MapSpec{}}
	if err := configureSpec(spec, nil); err == nil || !strings.Contains(err.Error(), "missing map \"events\"") {
		t.Errorf("configureSpec() = %v without the map, want an error that names it", err)
	}
	spec.Maps["events"] = &ebpf.MapSpec{}
	if err := configureSpec(spec, nil); err != nil {
		t.Errorf("configureSpec() = %v with the map", err)
	}
}
`,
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
			obj: &object.Contents{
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
				`"execve_enter": specs.ProgramSpecs.ExecveEnter,`,
				"delete(spec.Programs, name)",
				`ExecveEnter: coll.DetachProgram("execve_enter"),`,
			},
		},
		{
			name: "specs and LoadWith in embed mode",
			pkg:  "loader",
			obj: &object.Contents{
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
			obj:  &object.Contents{Programs: []string{"do_unlinkat"}},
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
			obj: &object.Contents{
				Programs:  []string{"a_b"},
				Variables: []string{"a_b"},
			},
			wantErr: "name collision",
		},
		{
			name: "two programs and two maps (file path mode)",
			pkg:  "loader",
			obj: &object.Contents{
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
			obj: &object.Contents{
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
			obj: &object.Contents{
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
			obj: &object.Contents{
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
			obj: &object.Contents{
				Programs: []string{"a_b"},
				Maps:     []string{"a_b"},
			},
			wantErr: "name collision",
		},
		{
			name: "name collision between programs",
			pkg:  "test",
			obj: &object.Contents{
				Programs: []string{"a_b", "a_b"},
			},
			wantErr: "name collision",
		},
		{
			name:    "a program that would be the Close method",
			pkg:     "test",
			obj:     &object.Contents{Programs: []string{"close"}},
			wantErr: `program "close" gives the field Close, which is its struct's Close method`,
		},
		{
			name:    "a map that would be the Close method",
			pkg:     "test",
			obj:     &object.Contents{Maps: []string{"close"}},
			wantErr: `map "close" gives the field Close`,
		},
		{
			name:     "a variable named close, whose struct has no Close method",
			pkg:      "test",
			obj:      &object.Contents{Variables: []string{"close"}},
			contains: []string{"Close *ebpf.Variable `ebpf:\"close\"`"},
		},
		{
			name:    "a name whose field is no Go identifier",
			pkg:     "test",
			obj:     &object.Contents{Maps: []string{"events.v2"}},
			wantErr: `map "events.v2" gives the field "Events.v2", which is no exported Go identifier`,
		},
		{
			name:    "a name whose field is not exported",
			pkg:     "test",
			obj:     &object.Contents{Variables: []string{"été"}},
			wantErr: "which is no exported Go identifier",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, path, types := tt.obj, "", []btf.Type(nil)
			if tt.object != nil {
				path = tt.object(t)
				c = readContents(t, path)
				var err error
				if types, err = Types(c, tt.types); err != nil {
					t.Fatal(err)
				}
			}
			src, err := Generate(c, Options{Package: tt.pkg, EmbedPath: tt.embedPath, Types: types, Ident: tt.ident})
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
			contains := tt.contains
			if tt.wantArch != nil {
				contains = append(slices.Clone(contains), "\n//go:build "+tt.wantArch(t)+"\n")
			}
			checkSource(t, string(src), contains, tt.absent)
			if tt.test != "" {
				files := map[string][]byte{"loader_bpf.go": src}
				if tt.alongside != "" {
					other, err := Generate(c, Options{Package: tt.pkg, Types: types, Ident: tt.alongside})
					if err != nil {
						t.Fatal(err)
					}
					files["alongside_bpf.go"] = other
				}
				if tt.embedPath != "" {
					files[tt.embedPath] = []byte("object")
				}
				runLoaderTest(t, files, tt.test, path)
			}
		})
	}
}

// checkSource fails t unless src, a generated loader's source, contains each of contains and none of absent.
func checkSource(t *testing.T, src string, contains, absent []string) {
	t.Helper()
	for _, s := range contains {
		if !strings.Contains(src, s) {
			t.Errorf("generated source missing %q", s)
		}
	}
	for _, s := range absent {
		if strings.Contains(src, s) {
			t.Errorf("generated source should not contain %q", s)
		}
	}
}

// reModule matches the module directive of a go.mod.
var reModule = regexp.MustCompile(`(?m)^module .*$`)

// runLoaderTest runs go test on loaders, generated loaders by file name, and test, a test file of their package, in a
// module of their own that requires what tinybpf does, with OBJECT set to object. It runs offline, from the module
// cache.
func runLoaderTest(t *testing.T, loaders map[string][]byte, test, object string) {
	t.Helper()
	gomod, err := os.ReadFile(filepath.Join(testutil.Root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	gosum, err := os.ReadFile(filepath.Join(testutil.Root, "go.sum"))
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
		testutil.WriteFile(t, dir, name, data)
	}
	cmd := exec.Command("go", "test", "-count=1", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "OBJECT="+object)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go test of the generated loader: %v\n%s", err, out)
	}
}

// readContents returns the contents of the object at path, as Validate reads them.
func readContents(t *testing.T, path string) *object.Contents {
	t.Helper()
	f, err := object.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := object.Validate(f, f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTypes(t *testing.T) {
	synthetic := func(*testing.T) *object.Contents {
		return &object.Contents{
			Spec: &ebpf.CollectionSpec{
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
			Maps:      []string{"byPid", "ops", "stats"},
			Variables: []string{"events", "kinds"},
		}
	}
	kitchenSink := func(t *testing.T) *object.Contents { t.Helper(); return readContents(t, pipelinetest.KitchenSink(t)) }
	tests := []struct {
		name     string
		contents func(t *testing.T) *object.Contents
		names    []string
		want     []string
		wantErr  string
	}{
		{
			name:     "the types of the maps' keys and values and of the variables, each once, without a struct_ops map's",
			contents: synthetic,
			want:     []string{"event", "kind", "stat"},
		},
		{name: "every feature of the bpf package", contents: kitchenSink, want: []string{"job", "stat", "tick"}},
		{
			name:     "a type asked for, besides those of the maps and variables",
			contents: kitchenSink,
			names:    []string{"xdp_md"},
			want:     []string{"job", "stat", "tick", "xdp_md"},
		},
		{
			name:     "a type of an object without BTF",
			contents: func(*testing.T) *object.Contents { return &object.Contents{Spec: &ebpf.CollectionSpec{}} },
			names:    []string{"event"},
			wantErr:  "type event: the object has no BTF",
		},
		{
			name: "two types of one name",
			contents: func(*testing.T) *object.Contents {
				other := &btf.Typedef{Name: "stat", Type: eventType}
				return &object.Contents{
					Spec: &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
						"stats": {Type: ebpf.Array, Key: u32, Value: statType}, "others": {Type: ebpf.Array, Key: u32, Value: other},
					}},
					Maps: []string{"others", "stats"},
				}
			},
			wantErr: "two types named stat differ, and the loader can declare only one",
		},
		{name: "a type the object lacks", contents: kitchenSink, names: []string{"nosuch"}, wantErr: "type nosuch"},
		{
			name:     "a type Go has",
			contents: kitchenSink,
			names:    []string{"uint32"},
			wantErr:  "type uint32 is no struct, union, or enum",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Types(tt.contents(t), tt.names)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Types() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(typeNames(got), tt.want) {
				t.Errorf("Types() = %v, %v; want %v", typeNames(got), err, tt.want)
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

// The types of TestTypes's, TestAddType's, TestDeclaredType's, and TestTypeDeclarations's cases.
var (
	u32       = &btf.Int{Name: "uint32", Size: 4}
	statType  = &btf.Typedef{Name: "stat", Type: &btf.Struct{Size: 8, Members: []btf.Member{{Name: "count", Type: u32}}}}
	eventType = &btf.Struct{Name: "event", Size: 4, Members: []btf.Member{{Name: "pid", Type: u32}}}
	kindType  = &btf.Enum{Name: "kind", Size: 4, Values: []btf.EnumValue{{Name: "KIND_A", Value: 0}}}
	opsType   = &btf.Struct{Name: "sched_ext_ops", Size: 8, Members: []btf.Member{{Name: "running", Type: &btf.Pointer{}}}}
)

func TestAddType(t *testing.T) {
	tests := []struct {
		name    string
		types   []btf.Type
		t       btf.Type
		want    []btf.Type
		wantErr string
	}{
		{name: "a struct", t: eventType, want: []btf.Type{eventType}},
		{name: "one already added", types: []btf.Type{statType}, t: &btf.Const{Type: statType}, want: []btf.Type{statType}},
		{
			name:    "another of its name",
			types:   []btf.Type{eventType, statType},
			t:       &btf.Typedef{Name: "stat", Type: eventType},
			wantErr: "two types named stat differ",
		},
		{name: "an integer", types: []btf.Type{statType}, t: u32, want: []btf.Type{statType}},
		{name: "nothing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := addType(tt.types, tt.t)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("addType() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("addType() = %v, %v, want %v", got, err, tt.want)
			}
		})
	}
}

func TestSameDeclaration(t *testing.T) {
	stat := func(members ...btf.Member) btf.Type {
		return &btf.Typedef{Name: "stat", Type: &btf.Struct{Size: 8, Members: members}}
	}
	count := btf.Member{Name: "count", Type: u32}
	tests := []struct {
		name string
		a, b btf.Type
		want bool
	}{
		{"one type", statType, statType, true},
		{"one type, read twice", statType, stat(count), true},
		{"a pointer to other types", stat(btf.Member{Name: "p", Type: &btf.Pointer{Target: u32}}),
			stat(btf.Member{Name: "p", Type: &btf.Pointer{Target: eventType}}), true},
		{"another field's name", statType, stat(btf.Member{Name: "total", Type: u32}), false},
		{"another field", statType, stat(count, btf.Member{Name: "last", Type: u32, Offset: 32}), false},
		{"a struct and an enum", eventType, kindType, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sameDeclaration(tt.a, tt.b); got != tt.want {
				t.Errorf("sameDeclaration() = %v, want %v", got, tt.want)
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

func TestEmbedPattern(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		want    string
		wantErr string
	}{
		{name: "no object to embed"},
		{name: "a plain path", path: "build/my-probe_1.bpf.o", want: "build/my-probe_1.bpf.o"},
		{name: "a hidden file", path: ".probe.o", want: ".probe.o"},
		{name: "letters of any script", path: "caf\u00e9.o", want: "caf\u00e9.o"},
		{name: "a space", path: "object files/probe.o", want: `"object files/probe.o"`},
		{name: "brackets", path: "probe[1].o", want: "probe[[]1].o"},
		{name: "a quote", path: "it's.o", wantErr: `rename it: malformed file path "it's.o": invalid char '\''`},
		{name: "a wildcard", path: "probe*.o", wantErr: "invalid char '*'"},
		{name: "a line break", path: "probe.o\nvar x int", wantErr: "invalid char '\\n'"},
		{name: "a name Windows reserves", path: "build/aux.o", wantErr: "disallowed as path element component on Windows"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := embedPattern(tt.path)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("embedPattern(%q) error = %v, want %q", tt.path, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Errorf("embedPattern(%q) = %q, %v; want %q", tt.path, got, err, tt.want)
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
			name: "a struct with kernel pointers, in an array, a struct, and a union of it too",
			types: []btf.Type{&btf.Struct{Name: "args", Size: 40, Members: []btf.Member{
				{Name: "sk", Type: &btf.Typedef{Name: "sock_t", Type: &btf.Pointer{Target: eventType}}},
				{Name: "bufs", Type: &btf.Array{Type: &btf.Pointer{Target: &btf.Void{}}, Nelems: 2}, Offset: 64},
				{Name: "vec", Type: &btf.Struct{Size: 8, Members: []btf.Member{{Name: "base", Type: &btf.Pointer{}}}}, Offset: 192},
				{Name: "u", Type: &btf.Union{Size: 8, Members: []btf.Member{{Name: "p", Type: &btf.Pointer{}}}}, Offset: 256},
			}}},
			want: []string{"type Args struct {\n\t_    structs.HostLayout\n\tSk   uint64\n\tBufs [2]uint64\n" +
				"\tVec  struct {\n\t\t_    structs.HostLayout\n\t\tBase uint64\n\t}\n" +
				"\tU struct {\n\t\t_ structs.HostLayout\n\t\tP uint64\n\t}\n}"},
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
			name: "two members of one name",
			types: []btf.Type{&btf.Struct{Name: "flow", Size: 8, Members: []btf.Member{
				{Name: "src_ip", Type: u32}, {Name: "srcIp", Type: u32, Offset: 32},
			}}},
			wantErr: "type flow: its members src_ip and srcIp would both be named SrcIp",
		},
		{
			name: "two members of one name, in an array of a struct's structs",
			types: []btf.Type{&btf.Struct{Name: "flows", Size: 8, Members: []btf.Member{
				{Name: "ends", Type: &btf.Array{Nelems: 1, Type: &btf.Struct{Size: 8, Members: []btf.Member{
					{Name: "ip", Type: u32}, {Name: "Ip", Type: u32, Offset: 32},
				}}}},
			}}},
			wantErr: "type flows: its members ip and Ip would both be named Ip",
		},
		{
			name: "two members of one name in a union, of which Go declares the first",
			types: []btf.Type{&btf.Struct{Name: "word", Size: 4, Members: []btf.Member{
				{Name: "u", Type: &btf.Union{Size: 4, Members: []btf.Member{{Name: "ip", Type: u32}, {Name: "Ip", Type: u32}}}},
			}}},
			want: []string{"type Word struct {\n\t_ structs.HostLayout\n\tU struct {\n\t\t_  structs.HostLayout\n" +
				"\t\tIp uint32\n\t}\n}"},
			wantNeedsStructs: true,
		},
		{
			name:             "a struct with a member that starts with an underscore and a digit",
			types:            []btf.Type{&btf.Struct{Name: "pair", Size: 4, Members: []btf.Member{{Name: "_1", Type: u32}}}},
			want:             []string{"type Pair struct {\n\t_  structs.HostLayout\n\tX1 uint32\n}"},
			wantNeedsStructs: true,
		},
		{
			name: "a type Go can't declare",
			types: []btf.Type{&btf.Struct{Name: "event", Size: 4, Members: []btf.Member{
				{Type: &btf.Struct{Size: 4, Members: []btf.Member{{Name: "pid", Type: u32}}}},
			}}},
			wantErr: "declare type event in Go",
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
