package testutil

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
)

func TestMakeFakeTool(t *testing.T) {
	tests := []struct {
		name   string
		tool   string
		script string
	}{
		{
			name:   "creates executable file",
			tool:   "my-tool",
			script: "echo hello",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := MakeFakeTool(t, dir, tt.tool, tt.script)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode()&0o111 == 0 {
				t.Fatal("expected executable permissions")
			}
		})
	}
}

func TestRoot(t *testing.T) {
	gomod, err := os.ReadFile(filepath.Join(Root, "go.mod"))
	if err != nil || !strings.Contains(string(gomod), "module github.com/kyleseneker/tinybpf\n") {
		t.Errorf("Root = %q, whose go.mod is %v; want tinybpf's", Root, err)
	}
}

func TestFindRoot(t *testing.T) {
	tests := []struct {
		name  string
		gomod string // where the tree has a go.mod, or ""
		wd    string // the working directory
		want  string // the root found, or "" for none
	}{
		{name: "go.mod in the working directory", gomod: "m", wd: "m", want: "m"},
		{name: "go.mod above it", gomod: "m", wd: "m/internal/pkg", want: "m"},
		{name: "the nearest go.mod", gomod: "m/examples/e", wd: "m/examples/e/cmd", want: "m/examples/e"},
		{name: "no go.mod", wd: "m/pkg"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Resolve the temporary directory's links, as Getwd does.
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if tt.gomod != "" {
				WriteFile(t, filepath.Join(dir, tt.gomod), "go.mod", "module m\n")
			}
			if err := os.MkdirAll(filepath.Join(dir, tt.wd), 0o750); err != nil {
				t.Fatal(err)
			}
			t.Chdir(filepath.Join(dir, tt.wd))
			want := ""
			if tt.want != "" {
				want = filepath.Join(dir, tt.want)
			}
			if got := findRoot(); got != want {
				t.Errorf("findRoot() = %q, want %q", got, want)
			}
		})
	}
}

func TestFixture(t *testing.T) {
	tests := []struct {
		name  string
		isDir bool
	}{
		{"minimal.ll", false},
		{"examples", true},
		{"examples/minimal.manifest", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, err := os.Stat(Fixture(tt.name))
			if err != nil || info.IsDir() != tt.isDir {
				t.Errorf("Fixture(%q) = %s, %v; want a directory: %v", tt.name, Fixture(tt.name), err, tt.isDir)
			}
		})
	}
}

func TestReadFixture(t *testing.T) {
	tests := []struct {
		name string
		want string // a substring of the fixture
	}{
		// make fixtures builds the IR for amd64, and compat for each lane's architecture.
		{"tinygo_kitchensink.ll", "-unknown-linux"},
		{"tinygo_kitchensink.ll", `filename: "kitchensink.go"`},
		{"tinygo_probe.ll", `filename: "probe.go"`},
		{"tinygo_core.ll", "handle_exec"},
		{"minimal.ll", `section "xdp"`},
		{"examples/minimal.manifest", "program handle_tp"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ReadFixture(t, tt.name); !strings.Contains(got, tt.want) {
				t.Errorf("ReadFixture(%q) holds %d bytes; want %q in them", tt.name, len(got), tt.want)
			}
		})
	}
}

func TestWriteFile(t *testing.T) {
	tests := []struct {
		name string
		file string
		data string
	}{
		{"a file", "f.ll", "ir"},
		{"a file in a new directory", "a/b/tinybpf.json", "{}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := WriteFile(t, dir, tt.file, tt.data)
			if got, err := os.ReadFile(filepath.Join(dir, tt.file)); err != nil || string(got) != tt.data ||
				path != filepath.Join(dir, tt.file) {
				t.Errorf("WriteFile = %s, holding %q, %v; want %s holding %q", path, got, err, tt.file, tt.data)
			}
		})
	}
}

func TestFakeToolDir(t *testing.T) {
	tests := []struct {
		name      string
		wantTools []string
	}{
		{
			name:      "contains all required tools",
			wantTools: []string{"llvm-link", "opt", "llc"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := FakeToolDir(t)
			for _, name := range tt.wantTools {
				if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
					t.Fatalf("expected %s to exist: %v", name, err)
				}
			}
			out := filepath.Join(t.TempDir(), "prog.o")
			if b, err := exec.Command(filepath.Join(dir, "llc"), "-march=bpf", "-o", out, "in.ll").CombinedOutput(); err != nil {
				t.Fatalf("llc: %v\n%s", err, b)
			}
			got, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, ELF{}.Bytes()) {
				t.Errorf("llc wrote %d bytes, want ELF{}'s %d", len(got), len(ELF{}.Bytes()))
			}
		})
	}
}

func TestFakeLLVMArgs(t *testing.T) {
	tests := []struct {
		name    string
		dir     string
		wantLen int
	}{
		{
			name:    "returns 6 args",
			dir:     "/some/dir",
			wantLen: 6,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := FakeLLVMArgs(tt.dir)
			if len(args) != tt.wantLen {
				t.Fatalf("expected %d args, got %d", tt.wantLen, len(args))
			}
		})
	}
}

func TestSampleIR(t *testing.T) {
	tests := []struct {
		name string
		fn   string
	}{
		{
			name: "returns non-empty IR",
			fn:   "my_func",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ir := SampleIR(tt.fn)
			if len(ir) == 0 {
				t.Fatal("expected non-empty IR")
			}
		})
	}
}

func TestAddressVariableIR(t *testing.T) {
	tests := []struct {
		dwarfVersion int
	}{
		{4},
		{5},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.dwarfVersion), func(t *testing.T) {
			obj := llvmtest.Object(t, AddressVariableIR(tt.dwarfVersion))
			spec, err := ebpf.LoadCollectionSpec(obj)
			if err != nil {
				t.Fatal(err)
			}
			if spec.Programs["prog"] == nil || spec.Variables["target"] == nil {
				t.Fatalf("programs %v, variables %v, want prog and target", spec.Programs, spec.Variables)
			}
			f, err := elf.Open(obj)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			info, err := f.Section(".debug_info").Data()
			if err != nil {
				t.Fatal(err)
			}
			if got := int(binary.LittleEndian.Uint16(info[4:6])); got != tt.dwarfVersion {
				t.Fatalf(".debug_info version = %d, want %d", got, tt.dwarfVersion)
			}
		})
	}
}

func TestKfuncIR(t *testing.T) {
	tests := []struct {
		source string
	}{
		{"/src/bpf"},
	}
	for _, tt := range tests {
		t.Run(tt.source, func(t *testing.T) {
			obj := llvmtest.Object(t, KfuncIR(tt.source))
			spec, err := ebpf.LoadCollectionSpec(obj)
			if err != nil {
				t.Fatal(err)
			}
			var fn *btf.Func
			if err := spec.Types.TypeByName("bpf_task_release", &fn); err != nil || fn.Linkage != btf.ExternFunc {
				t.Errorf("BTF of bpf_task_release = %v, %v; want an extern FUNC", fn, err)
			}
			p := spec.Programs["main_prog"]
			if p == nil || p.Type != ebpf.XDP {
				t.Fatalf("main_prog = %+v, want an XDP program", p)
			}
			var refs []string
			for _, ins := range p.Instructions {
				if ins.Reference() != "" {
					refs = append(refs, ins.Reference())
				}
			}
			if !slices.Equal(refs, []string{"bpf_task_release"}) {
				t.Errorf("references = %v, want the kfunc bpf_task_release", refs)
			}
			if line, ok := p.Instructions[0].Source().(*btf.Line); !ok || line.FileName() != tt.source+"/prog.go" {
				t.Errorf("line of the first instruction = %v, want one in %s/prog.go", p.Instructions[0].Source(), tt.source)
			}
		})
	}
}

func TestBTF(t *testing.T) {
	tests := []struct {
		name  string
		types []btf.Type
	}{
		{"an int", []btf.Type{&btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := BTF(t, tt.types...)
			if binary.LittleEndian.Uint16(raw) != 0xeb9f {
				t.Errorf("magic = %#x, want little-endian 0xeb9f", raw[:2])
			}
		})
	}
}

func TestBTFSpec(t *testing.T) {
	tests := []struct {
		name  string
		types []btf.Type
	}{
		{"int", []btf.Type{&btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := BTFSpec(t, tt.types...).AnyTypeByName(tt.name); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestEmbeddedBitcodeIR(t *testing.T) {
	tests := []struct {
		name string
		bc   []byte
	}{
		{"bitcode", []byte("BC\xc0\xde\x01")},
		{"one byte", []byte{0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := elf.Open(llvmtest.Object(t, EmbeddedBitcodeIR(tt.bc)))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			s := f.Section(".llvmbc")
			if s == nil {
				t.Fatal("no .llvmbc section")
			}
			if got, err := s.Data(); err != nil || !bytes.Equal(got, tt.bc) {
				t.Fatalf(".llvmbc = %q, %v; want %q", got, err, tt.bc)
			}
		})
	}
}

func TestCreateMode(t *testing.T) {
	tests := []struct {
		name  string
		umask int
		want  os.FileMode
	}{
		{"umask 022", 0o022, 0o644},
		{"umask 077", 0o077, 0o600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := syscall.Umask(tt.umask)
			defer syscall.Umask(old)
			if got := CreateMode(t); got != tt.want {
				t.Fatalf("CreateMode = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBadPath(t *testing.T) {
	tests := []struct {
		name  string
		child string
	}{
		{
			name:  "returns non-existent path",
			child: "child",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := BadPath(tt.child)
			if _, err := os.Stat(p); err == nil {
				t.Fatalf("expected BadPath(%q) to not exist", p)
			}
		})
	}
}

func TestOctalEscapes(t *testing.T) {
	tests := []struct {
		data []byte
		want string
	}{
		{[]byte{0x7f, 'E', 0, '%', '\\', '\''}, `\177\105\000\045\134\047`},
		{nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := octalEscapes(tt.data); got != tt.want {
				t.Errorf("octalEscapes(%q) = %q, want %q", tt.data, got, tt.want)
			}
		})
	}
}

func TestELFBytes(t *testing.T) {
	tests := []struct {
		name string
		elf  ELF
		want string // the header, sections, and symbols, and the program cilium/ebpf reads
	}{
		{
			name: "a minimal BPF object",
			want: "ELFCLASS64 EM_BPF ET_REL | xdp, .strtab, .symtab, .shstrtab | " +
				"test_sym STT_FUNC STB_GLOBAL in 1, 8 bytes | XDP test_sym",
		},
		{
			name: "x86",
			elf:  ELF{Machine: elf.EM_X86_64},
			want: "ELFCLASS64 EM_X86_64 ET_REL | xdp, .strtab, .symtab, .shstrtab | " +
				"test_sym STT_FUNC STB_GLOBAL in 1, 8 bytes | no program",
		},
		{
			name: "no program",
			elf:  ELF{NoProgram: true},
			want: "ELFCLASS64 EM_BPF ET_REL | .strtab, .symtab, .shstrtab | " +
				"test_sym STT_FUNC STB_GLOBAL in 0, 0 bytes | no program",
		},
		{
			name: "only the null symbol",
			elf:  ELF{Symbols: NullSym},
			want: "ELFCLASS64 EM_BPF ET_REL | xdp, .strtab, .symtab, .shstrtab | no symbols | no program",
		},
		{
			name: "no symbol table",
			elf:  ELF{Symbols: NoSymtab},
			want: "ELFCLASS64 EM_BPF ET_REL | xdp, .shstrtab | no symbols | no program",
		},
		{
			name: "BTF",
			elf:  ELF{BTF: BTF(t, &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed})},
			want: "ELFCLASS64 EM_BPF ET_REL | xdp, .BTF, .strtab, .symtab, .shstrtab | " +
				"test_sym STT_FUNC STB_GLOBAL in 1, 8 bytes | XDP test_sym",
		},
		{
			name: "a second BTF",
			elf:  ELF{BTF: BTF(t, &btf.Int{Name: "int", Size: 4}), SecondBTF: BTF(t, &btf.Int{Name: "long", Size: 8})},
			want: "ELFCLASS64 EM_BPF ET_REL | xdp, .BTF, .BTF, .strtab, .symtab, .shstrtab | " +
				"test_sym STT_FUNC STB_GLOBAL in 1, 8 bytes | XDP test_sym",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := tt.elf.Bytes()
			f, err := elf.NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			var sections, symbols []string
			for _, s := range f.Sections[1:] {
				sections = append(sections, s.Name)
			}
			syms, _ := f.Symbols()
			for _, s := range syms {
				symbols = append(symbols, fmt.Sprintf("%s %v %v in %d, %d bytes", s.Name, elf.ST_TYPE(s.Info),
					elf.ST_BIND(s.Info), s.Section, s.Size))
			}
			if len(symbols) == 0 {
				symbols = []string{"no symbols"}
			}
			program := "no program"
			if spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(data)); err == nil {
				for name, p := range spec.Programs {
					program = fmt.Sprintf("%v %s", p.Type, name)
				}
			}
			got := fmt.Sprintf("%v %v %v | %s | %s | %s", f.Class, f.Machine, f.Type, strings.Join(sections, ", "),
				strings.Join(symbols, ", "), program)
			if got != tt.want {
				t.Errorf("ELF%+v.Bytes() =\n%s\nwant\n%s", tt.elf, got, tt.want)
			}
		})
	}
}
