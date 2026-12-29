package object

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// debugObject builds testutil.KfuncIR, with its source, with llc into an object with DWARF, BTF, and line information,
// and returns its path.
func debugObject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	source := "func main_prog(ctx unsafe.Pointer) int32 {\n\tbpf.TaskRelease(nil)\n\treturn 2\n}\n"
	testutil.WriteFile(t, dir, "prog.go", source)
	return llvmtest.Object(t, testutil.KfuncIR(dir))
}

// elfLayout returns the names of an object's sections and of its symbols, a section symbol by its section's name.
func elfLayout(t *testing.T, obj string) (sections, symbols []string) {
	t.Helper()
	f, err := elf.Open(obj)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, s := range f.Sections {
		sections = append(sections, s.Name)
	}
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range syms {
		name := s.Name
		if elf.ST_TYPE(s.Info) == elf.STT_SECTION {
			name = "section " + f.Sections[s.Section].Name
		}
		symbols = append(symbols, name)
	}
	return sections, symbols
}

// elfReferences returns what the sections of an object refer to by index, by name: the section that each links to, the one
// that relocations apply to or the number of local symbols, and the symbol of each relocation.
func elfReferences(t *testing.T, obj string) []string {
	t.Helper()
	f, err := Read(obj)
	if err != nil {
		t.Fatal(err)
	}
	sections, symbols := elfLayout(t, obj)
	var references []string
	for _, s := range f.elf.Sections {
		if !isRelocation(s.Type) {
			references = append(references, fmt.Sprintf("%s: %s, %d", s.Name, sections[s.Link], s.Info))
			continue
		}
		references = append(references, fmt.Sprintf("%s: %s, %s", s.Name, sections[s.Link], sections[s.Info]))
		data, err := s.Data()
		if err != nil {
			t.Fatal(err)
		}
		relocations, err := readRelocations(data, s.Type, f.elf.ByteOrder)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range relocations {
			references = append(references, fmt.Sprintf("%s+%d: %s", s.Name, r.off, symbols[r.sym-1])) // without the first, which is none
		}
	}
	return references
}

// sourceLines returns the source lines of main_prog's instructions, as cilium/ebpf reads them from line information.
func sourceLines(t *testing.T, obj string) string {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("cilium/ebpf cannot load the object: %v", err)
	}
	var lines []string
	for _, ins := range spec.Programs["main_prog"].Instructions {
		if l, ok := ins.Source().(*btf.Line); ok {
			lines = append(lines, strings.TrimSpace(l.Line()))
		}
	}
	return strings.Join(lines, "|")
}

// objcopy returns the path of the object llvm-objcopy makes of obj with args.
func objcopy(t *testing.T, obj string, args []string) string {
	t.Helper()
	ref := obj + ".objcopy"
	if out, err := exec.Command(llvmtest.Tool(t, "llvm-objcopy"), append(slices.Clone(args), obj, ref)...).CombinedOutput(); err != nil {
		t.Fatalf("llvm-objcopy: %v\n%s", err, out)
	}
	return ref
}

// checkSame checks that the object at obj has the sections and symbols of the one at ref, and refers to them as it does.
func checkSame(t *testing.T, obj, ref string) {
	t.Helper()
	sections, symbols := elfLayout(t, obj)
	refSections, refSymbols := elfLayout(t, ref)
	if !slices.Equal(sections, refSections) || !slices.Equal(symbols, refSymbols) {
		t.Fatalf("sections %q, symbols %q; llvm-objcopy's are %q, %q", sections, symbols, refSections, refSymbols)
	}
	if got, want := elfReferences(t, obj), elfReferences(t, ref); !slices.Equal(got, want) {
		t.Errorf("sections refer to\n%s\nllvm-objcopy's to\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// setSectionType changes the type of the section named name in the ELF64 object data.
func setSectionType(t *testing.T, data []byte, name string, typ elf.SectionType) {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range f.Sections {
		if s.Name == name {
			binary.LittleEndian.PutUint32(data[binary.LittleEndian.Uint64(data[0x28:])+uint64(i)*elf64SectionSize+4:],
				uint32(typ))
			return
		}
	}
	t.Fatalf("object has no section %s", name)
}

// without returns names without those drop reports, or those of the relocation sections of one.
func without(names []string, drop func(name string) bool) []string {
	return slices.DeleteFunc(slices.Clone(names), func(s string) bool {
		return drop != nil && (drop(strings.TrimPrefix(s, "section ")) || drop(strings.TrimPrefix(s, ".rel")))
	})
}

// corruptFile changes the object at obj with corrupt.
func corruptFile(t *testing.T, obj string, corrupt func(t *testing.T, data []byte)) {
	t.Helper()
	data, err := os.ReadFile(obj)
	if err != nil {
		t.Fatal(err)
	}
	corrupt(t, data)
	if err := os.WriteFile(obj, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkRewritten checks that the object at obj, which Rewrite rewrote with drop, has the sections and symbols
// it had, before, but those drop removes, the source lines of debugObject's program, and its kfunc's BTF.
func checkRewritten(t *testing.T, obj string, drop func(name string) bool, beforeSections, beforeSymbols []string) {
	t.Helper()
	sections, symbols := elfLayout(t, obj)
	if want := without(beforeSections, drop); !slices.Equal(sections, want) {
		t.Errorf("sections = %q, want %q", sections, want)
	}
	if want := without(beforeSymbols, drop); !slices.Equal(symbols, want) {
		t.Errorf("symbols = %q, want %q", symbols, want)
	}
	if got := sourceLines(t, obj); !strings.Contains(got, "bpf.TaskRelease(nil)") || !strings.Contains(got, "return 2") {
		t.Errorf("line information = %q, want the source lines", got)
	}
	if got := ksyms(t, obj); !slices.Equal(got, []string{"bpf_task_release"}) {
		t.Errorf(".ksyms = %q, want the kfunc bpf_task_release", got)
	}
}

// ksyms returns the names of what the BTF of the object at obj lists in its .ksyms section.
func ksyms(t *testing.T, obj string) []string {
	t.Helper()
	spec, err := btf.LoadSpec(obj)
	if err != nil {
		t.Fatal(err)
	}
	var ds *btf.Datasec
	if err := spec.TypeByName(".ksyms", &ds); err != nil {
		t.Fatalf("no .ksyms section in the BTF: %v", err)
	}
	var names []string
	for _, v := range ds.Vars {
		names = append(names, v.Type.TypeName())
	}
	return names
}

// rewriteFile rewrites the object at obj with Rewrite, and writes the result over it.
func rewriteFile(t *testing.T, obj string, drop func(name string) bool) error {
	t.Helper()
	f, err := Read(obj)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.Rewrite(drop)
	if err != nil {
		return err
	}
	if err := os.WriteFile(obj, got.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return nil
}

func TestFileRewrite(t *testing.T) {
	tests := []struct {
		name    string
		corrupt func(t *testing.T, data []byte) // changes the object before the rewrite
		drop    func(name string) bool
		objcopy []string // the llvm-objcopy arguments whose sections and symbols the rewrite's must be, or nil
		wantErr string
	}{
		{
			name:    "nothing to drop, as llvm-objcopy copies it",
			objcopy: []string{},
		},
		{
			name:    "DWARF, with its relocations and symbols, as llvm-objcopy --remove-section drops it",
			drop:    IsDWARF,
			objcopy: []string{"--wildcard", "--remove-section=.debug_*"},
		},
		{
			name: "the string table a symbol table links to",
			drop: func(name string) bool {
				return name == ".strtab"
			},
			wantErr: "links to .strtab, which is removed",
		},
		{
			name: "an executable",
			corrupt: func(_ *testing.T, data []byte) {
				binary.LittleEndian.PutUint16(data[16:], uint16(elf.ET_EXEC))
			},
			wantErr: "not an ELF64 relocatable object",
		},
		{
			name: "a section group, whose members' indexes rewriting would change",
			corrupt: func(t *testing.T, data []byte) {
				t.Helper()
				setSectionType(t, data, ".BTF.ext", elf.SHT_GROUP)
			},
			drop:    IsDWARF,
			wantErr: "section .BTF.ext is a group",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj := debugObject(t)
			beforeSections, beforeSymbols := elfLayout(t, obj)
			ref := ""
			if tt.objcopy != nil {
				ref = objcopy(t, obj, tt.objcopy)
			}
			if tt.corrupt != nil {
				corruptFile(t, obj, tt.corrupt)
			}
			err := rewriteFile(t, obj, tt.drop)
			if tt.wantErr != "" || err != nil {
				if tt.wantErr == "" || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Rewrite error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			checkRewritten(t, obj, tt.drop, beforeSections, beforeSymbols)
			if ref != "" {
				checkSame(t, obj, ref)
			}
		})
	}
}
