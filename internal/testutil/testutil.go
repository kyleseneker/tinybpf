// Package testutil provides shared, portable test helpers for internal packages.
package testutil

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// CopyToolScript is a shell script that copies its input to its output, ignoring LLVM flags.
const CopyToolScript = `
out=""; in=""
for arg in "$@"; do case "$arg" in -o) n=1;; -passes=*|-S|-march=*|-mcpu=*|-filetype=*) ;; *) if [ "${n:-}" = 1 ]; then out="$arg"; n=0; else in="$arg"; fi;; esac; done
[ -n "$in" ] && [ -n "$out" ] && cp "$in" "$out"; exit 0`

// LLCELFScript is a shell script that writes MinimalBPFELF's object to its -o path.
var LLCELFScript = `
out=""
for arg in "$@"; do case "$arg" in -o) n=1;; *) [ "${n:-}" = 1 ] && { out="$arg"; n=0; };; esac; done
printf '` + octalEscapes(MinimalBPFELF()) + `' > "$out"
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

// LLCObject compiles ir to a BPF object with llc, or skips the test without llc, and returns the object's path. It
// passes llc llcArgs, or -march=bpf -mcpu=v3 without them.
func LLCObject(t *testing.T, ir string, llcArgs ...string) string {
	t.Helper()
	llc, err := exec.LookPath("llc")
	if err != nil {
		t.Skip("llc not on PATH")
	}
	dir := t.TempDir()
	ll := filepath.Join(dir, "prog.ll")
	if err := os.WriteFile(ll, []byte(ir), 0o600); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "prog.o")
	if len(llcArgs) == 0 {
		llcArgs = []string{"-march=bpf", "-mcpu=v3"}
	}
	args := slices.Concat(llcArgs, []string{"-filetype=obj", "-o", obj, ll})
	if out, err := exec.Command(llc, args...).CombinedOutput(); err != nil {
		t.Fatalf("llc: %v\n%s", err, out)
	}
	return obj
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

// MinimalBPFELF returns the bytes of a minimal well-formed BPF ELF object suitable for tests.
func MinimalBPFELF() []byte {
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	hdr[4] = 2                                      // ELFCLASS64
	hdr[5] = 1                                      // ELFDATA2LSB
	hdr[6] = 1                                      // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[16:18], 1)    // ET_REL
	binary.LittleEndian.PutUint16(hdr[18:20], 0xF7) // EM_BPF
	binary.LittleEndian.PutUint32(hdr[20:24], 1)    // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[52:54], 64)   // e_ehsize
	binary.LittleEndian.PutUint16(hdr[58:60], 64)   // e_shentsize

	// The program's section, xdp, is padded to the length of .text, keeping the other names' offsets.
	strtab := []byte("\x00xdp\x00\x00\x00.symtab\x00.strtab\x00.shstrtab\x00")
	for len(strtab)%8 != 0 {
		strtab = append(strtab, 0)
	}

	code := []byte{0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00} // BPF exit

	symStrtab := []byte("\x00test_sym\x00")
	for len(symStrtab)%8 != 0 {
		symStrtab = append(symStrtab, 0)
	}
	nullSym := make([]byte, 24)
	realSym := make([]byte, 24)
	binary.LittleEndian.PutUint32(realSym[0:4], 1)
	realSym[4] = 0x12                                                // STT_FUNC | STB_GLOBAL
	binary.LittleEndian.PutUint16(realSym[6:8], 1)                   // st_shndx = xdp (defined, not an extern)
	binary.LittleEndian.PutUint64(realSym[16:24], uint64(len(code))) // st_size

	off := uint64(64)
	codeOff := off
	off += uint64(len(code))
	symStrtabOff := off
	off += uint64(len(symStrtab))
	symtabOff := off
	off += uint64(len(nullSym) + len(realSym))
	shstrtabOff := off
	off += uint64(len(strtab))
	shOff := off

	makeSH := func(nameOff uint32, shType uint32, flags uint64, shOffset, size uint64, link, info uint32, entsize uint64) []byte {
		sh := make([]byte, 64)
		binary.LittleEndian.PutUint32(sh[0:4], nameOff)
		binary.LittleEndian.PutUint32(sh[4:8], shType)
		binary.LittleEndian.PutUint64(sh[8:16], flags)
		binary.LittleEndian.PutUint64(sh[24:32], shOffset)
		binary.LittleEndian.PutUint64(sh[32:40], size)
		binary.LittleEndian.PutUint32(sh[40:44], link)
		binary.LittleEndian.PutUint32(sh[44:48], info)
		binary.LittleEndian.PutUint64(sh[48:56], 8)
		binary.LittleEndian.PutUint64(sh[56:64], entsize)
		return sh
	}

	var sections []byte
	sections = append(sections, makeSH(0, 0, 0, 0, 0, 0, 0, 0)...)                                           // null
	sections = append(sections, makeSH(1, 1, 6, codeOff, uint64(len(code)), 0, 0, 0)...)                     // xdp
	sections = append(sections, makeSH(7, 3, 0, symStrtabOff, uint64(len(symStrtab)), 0, 0, 0)...)           // .strtab
	sections = append(sections, makeSH(15, 2, 0, symtabOff, uint64(len(nullSym)+len(realSym)), 2, 1, 24)...) // .symtab
	sections = append(sections, makeSH(23, 3, 0, shstrtabOff, uint64(len(strtab)), 0, 0, 0)...)              // .shstrtab

	binary.LittleEndian.PutUint64(hdr[40:48], shOff)
	binary.LittleEndian.PutUint16(hdr[60:62], 5) // e_shnum
	binary.LittleEndian.PutUint16(hdr[62:64], 4) // e_shstrndx

	var out []byte
	out = append(out, hdr...)
	out = append(out, code...)
	out = append(out, symStrtab...)
	out = append(out, nullSym...)
	out = append(out, realSym...)
	out = append(out, strtab...)
	out = append(out, sections...)
	return out
}
