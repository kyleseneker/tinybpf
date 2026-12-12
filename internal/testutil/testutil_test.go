package testutil

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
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
			if !bytes.Equal(got, MinimalBPFELF()) {
				t.Errorf("llc wrote %d bytes, want MinimalBPFELF's %d", len(got), len(MinimalBPFELF()))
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
			spec, err := ebpf.LoadCollectionSpec(llvmtest.Object(t, KfuncIR(tt.source)))
			if err != nil {
				t.Fatal(err)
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

func TestKfuncKernel(t *testing.T) {
	spec := KfuncKernel(t)
	tests := []struct {
		kfunc string
	}{
		{"bpf_task_from_pid"},
		{"bpf_task_release"},
	}
	for _, tt := range tests {
		t.Run(tt.kfunc, func(t *testing.T) {
			var fn *btf.Func
			if err := spec.TypeByName(tt.kfunc, &fn); err != nil {
				t.Fatal(err)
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

func TestMinimalBPFELF(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(MinimalBPFELF()))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		program string
		want    ebpf.ProgramType
	}{
		{"test_sym", ebpf.XDP},
	}
	for _, tt := range tests {
		t.Run(tt.program, func(t *testing.T) {
			p := spec.Programs[tt.program]
			if p == nil {
				t.Fatalf("no program %s in %v", tt.program, spec.Programs)
			}
			if p.Type != tt.want {
				t.Errorf("program %s has type %v, want %v", tt.program, p.Type, tt.want)
			}
		})
	}
}
