package codegen

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj, object := tt.obj, ""
			if tt.object != nil {
				object = tt.object(t)
				var err error
				if obj, err = ReadObject(object); err != nil {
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

func TestReadObject(t *testing.T) {
	tests := []struct {
		name    string
		path    func(t *testing.T) string
		want    *Object
		wantErr string
	}{
		{
			name: "every feature of the bpf package, with an exported function in .text that is no program",
			path: pipelinetest.KitchenSink,
			want: &Object{
				Programs:  []string{"countRunning", "handle_exec", "kprobe_open", "tail_target", "xdp_count"},
				Maps:      []string{"Hits", "counters", "events", "jumps", "perCPU", "sched", "stats"},
				Variables: []string{"lastPid", "threshold", "weights"},
			},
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
			got, err := ReadObject(tt.path(t))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ReadObject() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ReadObject() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestObjectOf(t *testing.T) {
	tests := []struct {
		name    string
		spec    *ebpf.CollectionSpec
		want    *Object
		wantErr string
	}{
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
