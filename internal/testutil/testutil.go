// Package testutil provides shared, portable test helpers for internal packages.
package testutil

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// CopyToolScript is a shell script that copies its input to its output, ignoring LLVM flags.
const CopyToolScript = `
out=""; in=""
for arg in "$@"; do case "$arg" in -o) n=1;; -passes=*|-S|-march=*|-mcpu=*|-filetype=*) ;; *) if [ "${n:-}" = 1 ]; then out="$arg"; n=0; else in="$arg"; fi;; esac; done
[ -n "$in" ] && [ -n "$out" ] && cp "$in" "$out"; exit 0`

// LLCELFScript is a shell script that writes ELF{}'s object to its -o path.
var LLCELFScript = `
out=""
for arg in "$@"; do case "$arg" in -o) n=1;; *) [ "${n:-}" = 1 ] && { out="$arg"; n=0; };; esac; done
printf '` + octalEscapes(ELF{}.Bytes()) + `' > "$out"
exit 0`

// octalEscapes returns data as printf's octal escapes, one per byte.
func octalEscapes(data []byte) string {
	var b strings.Builder
	for _, c := range data {
		fmt.Fprintf(&b, "\\%03o", c)
	}
	return b.String()
}

// MakeFakeTool creates an executable shell script in dir and returns its path.
func MakeFakeTool(t *testing.T, dir, name, script string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil { //nolint:gosec // test executables need 0755
		t.Fatal(err)
	}
	return path
}

// Root is the repository's root: the nearest directory with a go.mod at or above the one go test runs a package's
// tests in. It is found as they start, before a test changes directory, and wherever the test binary was built.
var Root = findRoot()

// findRoot returns the nearest directory with a go.mod at or above the working directory, or "" if there is none.
func findRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// Fixture returns the path of name in the repository's testdata directory, which holds the tests' fixtures: the IR
// TinyGo makes of the Go there, which make fixtures rebuilds, and the manifests of the objects the tests build.
func Fixture(name string) string {
	return filepath.Join(Root, "testdata", name)
}

// ReadFixture returns what the fixture name in testdata holds.
func ReadFixture(tb testing.TB, name string) string {
	tb.Helper()
	data, err := os.ReadFile(Fixture(name))
	if err != nil {
		tb.Fatal(err)
	}
	return string(data)
}

// KitchenSinkSections are the sections of the programs of the kitchen-sink fixture, tinygo_kitchensink.ll, real
// TinyGo output that uses every feature of the bpf package. Its other functions aren't programs: struct_ops gives
// countRunning its section, and double, which handle_exec calls, is exported without being one.
var KitchenSinkSections = map[string]string{
	"handle_exec": "tracepoint/sched/sched_process_exec",
	"tail_target": "tracepoint/sched/sched_process_exec",
	"kprobe_open": "kprobe/do_sys_openat2",
	"xdp_count":   "xdp",
}

// WriteFile writes data to the file name in dir, making the directories name needs, and returns its path.
func WriteFile[D string | []byte](tb testing.TB, dir, name string, data D) string {
	tb.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		tb.Fatal(err)
	}
	return path
}

// FakeToolDir creates a temp directory populated with fake llvm-link, opt, and llc.
func FakeToolDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tools")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	MakeFakeTool(t, dir, "llvm-link", CopyToolScript)
	MakeFakeTool(t, dir, "opt", CopyToolScript)
	MakeFakeTool(t, dir, "llc", LLCELFScript)
	return dir
}

// FakeLLVMArgs returns CLI flag arguments pointing at fake tools in dir.
func FakeLLVMArgs(dir string) []string {
	return []string{
		"--llvm-link", filepath.Join(dir, "llvm-link"),
		"--opt", filepath.Join(dir, "opt"),
		"--llc", filepath.Join(dir, "llc"),
	}
}

// SampleIR returns minimal LLVM IR with a single BPF-compatible function.
func SampleIR(funcName string) string {
	return fmt.Sprintf(`target datalayout = "e-m:o-p270:32:32"
target triple = "arm64-apple-macosx11.0.0"

define i32 @%s(ptr %%ctx) {
entry:
  ret i32 0
}
`, funcName)
}

// AddressVariableIR returns IR with a program in section xdp that reads target, a variable in .data that holds an
// address, as a Go string does, declared at line 12 of prog.go in debug information of DWARF version dwarfVersion.
func AddressVariableIR(dwarfVersion int) string {
	return fmt.Sprintf(`@s = internal constant [4 x i8] c"bash", align 1
@target = global { ptr, i64 } { ptr @s, i64 4 }, section ".data", align 8, !dbg !5

define i32 @prog(ptr %%ctx) section "xdp" {
  %%v = load i32, ptr @target, align 4
  ret i32 %%v
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!3, !4}
!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, producer: "t", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, globals: !2)
!1 = !DIFile(filename: "prog.go", directory: "/src/bpf")
!2 = !{!5}
!3 = !{i32 7, !"Dwarf Version", i32 %d}
!4 = !{i32 2, !"Debug Info Version", i32 3}
!5 = !DIGlobalVariableExpression(var: !6, expr: !DIExpression())
!6 = distinct !DIGlobalVariable(name: "target", scope: !0, file: !1, line: 12, type: !7, isLocal: false, isDefinition: true)
!7 = !DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)
`, dwarfVersion)
}

// KfuncIR returns IR of a program, main_prog in section xdp, that calls the kfunc bpf_task_release, with debug
// information that puts it at lines 1 to 3 of prog.go in the directory source.
func KfuncIR(source string) string {
	return `declare void @bpf_task_release(ptr)

define i32 @main_prog(ptr %ctx) section "xdp" !dbg !5 {
  call void @bpf_task_release(ptr null), !dbg !9
  ret i32 2, !dbg !10
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!3, !4}
!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, producer: "test", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "prog.go", directory: "` + source + `")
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
}

// KfuncKernel returns a kernel's BTF with two task kfuncs, bpf_task_from_pid and bpf_task_release, whose
// task_struct refers to an mm_struct.
func KfuncKernel(tb testing.TB) *btf.Spec {
	tb.Helper()
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	mm := &btf.Struct{Name: "mm_struct", Size: 4, Members: []btf.Member{{Name: "users", Type: i32}}}
	task := &btf.Struct{Name: "task_struct", Size: 16, Members: []btf.Member{
		{Name: "pid", Type: i32}, {Name: "mm", Type: &btf.Pointer{Target: mm}, Offset: 64}}}
	return BTFSpec(tb,
		&btf.Func{Name: "bpf_task_from_pid", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
			Return: &btf.Pointer{Target: task}, Params: []btf.FuncParam{{Name: "pid", Type: i32}},
		}},
		&btf.Func{Name: "bpf_task_release", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
			Return: &btf.Void{}, Params: []btf.FuncParam{{Name: "p", Type: &btf.Pointer{Target: task}}},
		}},
	)
}

// BTF returns the little-endian .BTF section that encodes types.
func BTF(tb testing.TB, types ...btf.Type) []byte {
	tb.Helper()
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		tb.Fatal(err)
	}
	raw, err := b.Marshal(nil, &btf.MarshalOptions{Order: binary.LittleEndian})
	if err != nil {
		tb.Fatal(err)
	}
	return raw
}

// BTFSpec returns the spec of the .BTF section that encodes types.
func BTFSpec(tb testing.TB, types ...btf.Type) *btf.Spec {
	tb.Helper()
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(BTF(tb, types...)))
	if err != nil {
		tb.Fatal(err)
	}
	return spec
}

// EmbeddedBitcodeIR returns IR that puts bc in a .llvmbc section, as clang -fembed-bitcode does.
func EmbeddedBitcodeIR(bc []byte) string {
	var hex strings.Builder
	for _, c := range bc {
		fmt.Fprintf(&hex, "\\%02X", c)
	}
	return fmt.Sprintf(`@llvm.embedded.module = private constant [%d x i8] c"%s", section ".llvmbc", align 1
@llvm.compiler.used = appending global [1 x ptr] [ptr @llvm.embedded.module], section "llvm.metadata"
`, len(bc), hex.String())
}

// CreateMode returns the mode os.Create gives a new file, which is 0666 less the umask.
func CreateMode(t *testing.T) os.FileMode {
	t.Helper()
	path := filepath.Join(t.TempDir(), "f")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

// BadPath returns a path that is guaranteed not to exist on any platform.
func BadPath(segments ...string) string {
	parts := append([]string{os.DevNull, "impossible"}, segments...)
	return filepath.Join(parts...)
}

// ELF describes a little-endian relocatable ELF object, which Bytes writes. Its zero value is a minimal BPF object: a
// program of one exit instruction in section xdp, which the global function test_sym is.
type ELF struct {
	Class     elf.Class   // ELFCLASS64 when zero; another only marks the header, whose layout stays ELF64's
	Machine   elf.Machine // EM_BPF when zero
	NoProgram bool        // leaves out the program and its section, which leaves test_sym undefined
	Symbols   Symbols     // what .symtab holds
	BTF       []byte      // a .BTF section's contents; none when nil
}

// Symbols is what an ELF's .symtab holds.
type Symbols int

const (
	TestSym  Symbols = iota // test_sym, after the null symbol
	NullSym                 // only the null symbol
	NoSymtab                // no .symtab, and no .strtab
)

// elfSection is a section ELF.Bytes writes.
type elfSection struct {
	name    string
	typ     elf.SectionType
	flags   elf.SectionFlag
	data    []byte
	link    uint32
	info    uint32
	entsize uint64
}

// Bytes returns the object e describes.
func (e ELF) Bytes() []byte {
	sections, last := []elfSection{{}}, uint16(0)
	add := func(s elfSection) uint16 {
		sections, last = append(sections, s), last+1
		return last
	}
	exit := []byte{0x95, 0, 0, 0, 0, 0, 0, 0}
	var prog uint16
	if !e.NoProgram {
		prog = add(elfSection{name: "xdp", typ: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, data: exit})
	}
	if e.BTF != nil {
		add(elfSection{name: ".BTF", typ: elf.SHT_PROGBITS, data: e.BTF})
	}
	if e.Symbols != NoSymtab {
		names, syms := []byte{0}, make([]byte, elf.Sym64Size)
		if e.Symbols == TestSym {
			sym := make([]byte, elf.Sym64Size)
			binary.LittleEndian.PutUint32(sym[0:4], 1) // test_sym, after .strtab's leading NUL
			sym[4] = elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)
			binary.LittleEndian.PutUint16(sym[6:8], prog)
			if prog != 0 {
				binary.LittleEndian.PutUint64(sym[16:24], uint64(len(exit)))
			}
			names, syms = append(names, "test_sym\x00"...), append(syms, sym...)
		}
		strtab := add(elfSection{name: ".strtab", typ: elf.SHT_STRTAB, data: names})
		add(elfSection{name: ".symtab", typ: elf.SHT_SYMTAB, data: syms, link: uint32(strtab), info: 1,
			entsize: elf.Sym64Size})
	}
	shstrndx := add(elfSection{name: ".shstrtab", typ: elf.SHT_STRTAB})
	shstrtab, nameOffs := []byte{0}, make([]uint32, len(sections))
	for i := 1; i < len(sections); i++ {
		nameOffs[i] = uint32(len(shstrtab)) //nolint:gosec // a test object's section names are short
		shstrtab = append(append(shstrtab, sections[i].name...), 0)
	}
	sections[shstrndx].data = shstrtab

	class, machine := e.Class, e.Machine
	if class == 0 {
		class = elf.ELFCLASS64
	}
	if machine == 0 {
		machine = elf.EM_BPF
	}
	out := make([]byte, 64)
	copy(out, elf.ELFMAG)
	out[elf.EI_CLASS], out[elf.EI_DATA], out[elf.EI_VERSION] = byte(class), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(out[16:18], uint16(elf.ET_REL))
	binary.LittleEndian.PutUint16(out[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(out[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(out[52:54], 64)       // e_ehsize
	binary.LittleEndian.PutUint16(out[58:60], 64)       // e_shentsize
	binary.LittleEndian.PutUint16(out[60:62], last+1)   // e_shnum
	binary.LittleEndian.PutUint16(out[62:64], shstrndx) // e_shstrndx
	offs := make([]uint64, len(sections))
	for i, s := range sections[1:] {
		for len(out)%8 != 0 {
			out = append(out, 0)
		}
		offs[i+1] = uint64(len(out))
		out = append(out, s.data...)
	}
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	binary.LittleEndian.PutUint64(out[40:48], uint64(len(out))) // e_shoff
	for i, s := range sections {
		sh := make([]byte, 64)
		binary.LittleEndian.PutUint32(sh[0:4], nameOffs[i])
		binary.LittleEndian.PutUint32(sh[4:8], uint32(s.typ))
		binary.LittleEndian.PutUint64(sh[8:16], uint64(s.flags))
		binary.LittleEndian.PutUint64(sh[24:32], offs[i])
		binary.LittleEndian.PutUint64(sh[32:40], uint64(len(s.data)))
		binary.LittleEndian.PutUint32(sh[40:44], s.link)
		binary.LittleEndian.PutUint32(sh[44:48], s.info)
		binary.LittleEndian.PutUint64(sh[48:56], 8) // sh_addralign
		binary.LittleEndian.PutUint64(sh[56:64], s.entsize)
		out = append(out, sh...)
	}
	return out
}
