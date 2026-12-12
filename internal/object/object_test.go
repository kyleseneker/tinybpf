package object

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// writeObject writes data to a file in a new directory and returns its path.
func writeObject(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "prog.o")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRead(t *testing.T) {
	tests := []struct {
		name    string
		path    func(t *testing.T) string
		wantErr string
	}{
		{
			name: "BPF object",
			path: func(t *testing.T) string { t.Helper(); return writeObject(t, testutil.MinimalBPFELF()) },
		},
		{
			name:    "no ELF object",
			path:    func(t *testing.T) string { t.Helper(); return writeObject(t, []byte("not an ELF object")) },
			wantErr: "prog.o as an ELF object: bad magic number",
		},
		{
			name:    "missing file",
			path:    func(*testing.T) string { return testutil.BadPath("input.o") },
			wantErr: "input.o as an ELF object",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Read(tt.path(t))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Read error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !bytes.Equal(f.Bytes(), testutil.MinimalBPFELF()) {
				t.Fatalf("Read = %v; want the object's bytes", err)
			}
		})
	}
}

func TestFileHasBTF(t *testing.T) {
	tests := []struct {
		name   string
		object func(t *testing.T) []byte
		want   bool
	}{
		{
			name:   "llc's BTF",
			object: func(t *testing.T) []byte { t.Helper(); return readFile(t, debugObject(t)) },
			want:   true,
		},
		{
			name:   "no .BTF section",
			object: func(*testing.T) []byte { return testutil.MinimalBPFELF() },
		},
		{
			name: "a .BTF section cilium/ebpf cannot read",
			object: func(t *testing.T) []byte {
				t.Helper()
				f, err := Read(debugObject(t))
				if err != nil {
					t.Fatal(err)
				}
				g, err := f.Rewrite(nil, map[string][]byte{".BTF": []byte("no BTF")})
				if err != nil {
					t.Fatal(err)
				}
				return g.Bytes()
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Parse(tt.object(t))
			if err != nil {
				t.Fatal(err)
			}
			if got := f.HasBTF(); got != tt.want {
				t.Errorf("HasBTF() = %v, want %v", got, tt.want)
			}
		})
	}
}

// readFile returns the contents of the file at path.
func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFileBitcode(t *testing.T) {
	tests := []struct {
		name    string
		object  func(t *testing.T) []byte
		want    []byte
		wantErr string
	}{
		{
			name: "bitcode in .llvmbc",
			object: func(t *testing.T) []byte {
				t.Helper()
				return readFile(t, llvmtest.Object(t, testutil.EmbeddedBitcodeIR([]byte("BC\xc0\xde\x35"))))
			},
			want: []byte("BC\xc0\xde\x35"),
		},
		{
			name: "an empty .llvmbc",
			object: func(t *testing.T) []byte {
				t.Helper()
				return readFile(t, llvmtest.Object(t, testutil.EmbeddedBitcodeIR(nil)))
			},
			wantErr: "it has no LLVM bitcode in a .llvmbc section",
		},
		{
			name:    "no .llvmbc",
			object:  func(*testing.T) []byte { return testutil.MinimalBPFELF() },
			wantErr: "it has no LLVM bitcode in a .llvmbc section",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Parse(tt.object(t))
			if err != nil {
				t.Fatal(err)
			}
			got, err := f.Bitcode()
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Bitcode error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Fatalf("Bitcode = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestFileKfuncs(t *testing.T) {
	tests := []struct {
		name   string
		object func(t *testing.T) []byte
		want   []string
	}{
		{
			name:   "a call to a kfunc",
			object: func(t *testing.T) []byte { t.Helper(); return readFile(t, debugObject(t)) },
			want:   []string{"bpf_task_release"},
		},
		{
			name:   "testutil's object",
			object: func(*testing.T) []byte { return testutil.MinimalBPFELF() },
		},
		{
			name: "the fake llc's object",
			object: func(t *testing.T) []byte {
				t.Helper()
				dir := t.TempDir()
				llc := testutil.MakeFakeTool(t, dir, "llc", testutil.LLCELFScript)
				obj := filepath.Join(dir, "prog.o")
				if out, err := exec.Command(llc, "-o", obj).CombinedOutput(); err != nil {
					t.Fatalf("fake llc: %v\n%s", err, out)
				}
				return readFile(t, obj)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Parse(tt.object(t))
			if err != nil {
				t.Fatal(err)
			}
			got, err := f.Kfuncs()
			if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("Kfuncs() = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestReadRelocations(t *testing.T) {
	entry := func(order binary.AppendByteOrder, off uint64, sym, typ uint32, addend bool) []byte {
		b := order.AppendUint64(nil, off)
		b = order.AppendUint64(b, uint64(sym)<<32|uint64(typ))
		if addend {
			b = order.AppendUint64(b, 0)
		}
		return b
	}
	le, be := binary.LittleEndian, binary.BigEndian
	tests := []struct {
		name    string
		data    []byte
		typ     elf.SectionType
		order   binary.ByteOrder
		want    []relocation
		wantErr string
	}{
		{"REL", append(entry(le, 8, 3, 1, false), entry(le, 16, 4, 2, false)...), elf.SHT_REL, le,
			[]relocation{{off: 8, sym: 3, typ: 1}, {off: 16, sym: 4, typ: 2}}, ""},
		{"RELA", entry(le, 8, 3, 1, true), elf.SHT_RELA, le, []relocation{{off: 8, sym: 3, typ: 1}}, ""},
		{"big-endian", entry(be, 8, 3, 1, false), elf.SHT_REL, be, []relocation{{off: 8, sym: 3, typ: 1}}, ""},
		{"truncated", entry(le, 8, 3, 1, false)[:12], elf.SHT_REL, le, nil, "truncated entry"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readRelocations(tt.data, tt.typ, tt.order)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("readRelocations error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("readRelocations = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}
