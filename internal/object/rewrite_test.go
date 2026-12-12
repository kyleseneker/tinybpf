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

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// lineInfoIR is a program with debug information whose source, SOURCE, llc puts in its line information, and which
// calls a kfunc.
const lineInfoIR = `declare void @bpf_task_release(ptr)

define i32 @main_prog(ptr %ctx) section "xdp" !dbg !5 {
  call void @bpf_task_release(ptr null), !dbg !9
  ret i32 2, !dbg !10
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!3, !4}
!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, producer: "test", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "prog.go", directory: "SOURCE")
!3 = !{i32 7, !"Dwarf Version", i32 5}
!4 = !{i32 2, !"Debug Info Version", i32 3}
!5 = distinct !DISubprogram(name: "main_prog", scope: !1, file: !1, line: 1, type: !6, spFlags: DISPFlagDefinition, unit: !0)
!6 = !DISubroutineType(types: !7)
!7 = !{!8, !11}
!8 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!9 = !DILocation(line: 2, column: 1, scope: !5)
!10 = !DILocation(line: 3, column: 1, scope: !5)
!11 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
`

// debugObject builds lineInfoIR with llc into an object with DWARF, BTF, and line information, and returns its path.
func debugObject(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	source := "func main_prog(ctx unsafe.Pointer) int32 {\n\tbpf.TaskRelease(nil)\n\treturn 2\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "prog.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	return testutil.LLCObject(t, strings.ReplaceAll(lineInfoIR, "SOURCE", dir))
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

// objcopyLayout returns the names of the sections and symbols of the object llvm-objcopy makes of obj with args.
func objcopyLayout(t *testing.T, obj string, args []string) (sections, symbols []string) {
	t.Helper()
	objcopy, err := exec.LookPath("llvm-objcopy")
	if err != nil {
		t.Skip("llvm-objcopy not on PATH")
	}
	ref := obj + ".objcopy"
	if out, err := exec.Command(objcopy, append(slices.Clone(args), obj, ref)...).CombinedOutput(); err != nil {
		t.Fatalf("llvm-objcopy: %v\n%s", err, out)
	}
	return elfLayout(t, ref)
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
// it had, before, but those drop removes, and the source lines of debugObject's program.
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
}

// kfuncBTF returns the object at obj's .BTF section with bpf_task_release's BTF appended, as Rewrite replaces it.
func kfuncBTF(t *testing.T, obj string) map[string][]byte {
	t.Helper()
	f, err := Read(obj)
	if err != nil {
		t.Fatal(err)
	}
	newBTF, _, err := f.KfuncBTF(kfuncKernel(t), []string{"bpf_task_release"})
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{".BTF": newBTF}
}

// rewriteFile rewrites the object at obj with Rewrite, writes the result over it, and returns it.
func rewriteFile(t *testing.T, obj string, drop func(name string) bool, replace map[string][]byte) (*File, error) {
	t.Helper()
	f, err := Read(obj)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.Rewrite(drop, replace)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(obj, got.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return got, nil
}

func TestFileRewrite(t *testing.T) {
	tests := []struct {
		name      string
		corrupt   func(t *testing.T, data []byte) // changes the object before the rewrite
		drop      func(name string) bool
		replace   func(t *testing.T, obj string) map[string][]byte
		objcopy   []string // the llvm-objcopy arguments whose sections and symbols the rewrite's must be
		wantKsyms bool
		wantErr   string
	}{
		{
			name: "nothing to drop or replace",
		},
		{
			name:    "DWARF, with its relocations and symbols, as llvm-objcopy --remove-section drops it",
			drop:    IsDWARF,
			objcopy: []string{"--wildcard", "--remove-section=.debug_*"},
		},
		{
			name:      "a section's contents",
			replace:   kfuncBTF,
			wantKsyms: true,
		},
		{
			name:      "DWARF dropped and a section replaced",
			drop:      IsDWARF,
			replace:   kfuncBTF,
			wantKsyms: true,
		},
		{
			name: "the string table a symbol table links to",
			drop: func(name string) bool {
				return name == ".strtab"
			},
			wantErr: "links to .strtab, which is removed",
		},
		{
			name: "a section that isn't there",
			replace: func(*testing.T, string) map[string][]byte {
				return map[string][]byte{".BTF.missing": {1}}
			},
			wantErr: "object has no section .BTF.missing",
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
			var refSections, refSymbols []string
			if tt.objcopy != nil {
				refSections, refSymbols = objcopyLayout(t, obj, tt.objcopy)
			}
			if tt.corrupt != nil {
				corruptFile(t, obj, tt.corrupt)
			}
			var replace map[string][]byte
			if tt.replace != nil {
				replace = tt.replace(t, obj)
			}
			got, err := rewriteFile(t, obj, tt.drop, replace)
			if tt.wantErr != "" || err != nil {
				if tt.wantErr == "" || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Rewrite error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			checkRewritten(t, obj, tt.drop, beforeSections, beforeSymbols)
			if tt.wantKsyms {
				raw, err := got.section(".BTF")
				if err != nil {
					t.Fatal(err)
				}
				requireExternKsyms(t, raw, []string{"bpf_task_release"})
			}
			if tt.objcopy != nil {
				if sections, symbols := elfLayout(t, obj); !slices.Equal(sections, refSections) || !slices.Equal(symbols, refSymbols) {
					t.Errorf("sections %q, symbols %q; llvm-objcopy's are %q, %q", sections, symbols, refSections, refSymbols)
				}
			}
		})
	}
}
