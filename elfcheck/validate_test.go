package elfcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

const (
	elfClass32 = 1
	elfClass64 = 2

	machBPF = 0x00F7
	machX86 = 0x003E
)

type symMode int

const (
	symNone  symMode = iota // no .symtab section at all
	symEmpty                // .symtab with only the null entry (0 real symbols)
	symOne                  // .symtab with one real symbol
)

type elfBuilder struct {
	hdr            []byte
	strtab         []byte
	sectionData    []byte
	sectionHeaders []byte
	shnum          uint16
	offset         uint64
}

func newELFBuilder(class byte, machine uint16) *elfBuilder {
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	hdr[4] = class
	hdr[5] = 1
	hdr[6] = 1
	binary.LittleEndian.PutUint16(hdr[16:18], 1)
	binary.LittleEndian.PutUint16(hdr[18:20], machine)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	binary.LittleEndian.PutUint16(hdr[52:54], 64)
	binary.LittleEndian.PutUint16(hdr[58:60], 64)
	return &elfBuilder{hdr: hdr, strtab: []byte{0}, offset: 64}
}

func (b *elfBuilder) addStrtabEntry(name string) int {
	off := len(b.strtab)
	b.strtab = append(b.strtab, name...)
	b.strtab = append(b.strtab, 0)
	return off
}

func (b *elfBuilder) padStrtab() {
	for len(b.strtab)%8 != 0 {
		b.strtab = append(b.strtab, 0)
	}
}

func (b *elfBuilder) appendData(data []byte) uint64 {
	off := b.offset + uint64(len(b.sectionData))
	b.sectionData = append(b.sectionData, data...)
	return off
}

func (b *elfBuilder) padData() {
	for len(b.sectionData)%8 != 0 {
		b.sectionData = append(b.sectionData, 0)
	}
}

func (b *elfBuilder) appendSH(nameOff int, shType uint32, flags uint64, shOffset, size uint64, link, info uint32, entsize uint64) {
	sh := make([]byte, 64)
	binary.LittleEndian.PutUint32(sh[0:4], uint32(nameOff))
	binary.LittleEndian.PutUint32(sh[4:8], shType)
	binary.LittleEndian.PutUint64(sh[8:16], flags)
	binary.LittleEndian.PutUint64(sh[24:32], shOffset)
	binary.LittleEndian.PutUint64(sh[32:40], size)
	binary.LittleEndian.PutUint32(sh[40:44], link)
	binary.LittleEndian.PutUint32(sh[44:48], info)
	binary.LittleEndian.PutUint64(sh[48:56], 8)
	binary.LittleEndian.PutUint64(sh[56:64], entsize)
	b.sectionHeaders = append(b.sectionHeaders, sh...)
	b.shnum++
}

func (b *elfBuilder) addSymtab(sym symMode, symtabNameOff, symstrtabNameOff int) {
	if sym == symNone {
		return
	}

	symStrtabData := []byte{0}
	if sym == symOne {
		symStrtabData = append(symStrtabData, "test_sym\x00"...)
	}
	for len(symStrtabData)%8 != 0 {
		symStrtabData = append(symStrtabData, 0)
	}
	symStrtabOff := b.appendData(symStrtabData)

	symtabOff := b.offset + uint64(len(b.sectionData))
	nullSym := make([]byte, 24)
	b.sectionData = append(b.sectionData, nullSym...)
	symtabSize := uint64(24)
	if sym == symOne {
		realSym := make([]byte, 24)
		binary.LittleEndian.PutUint32(realSym[0:4], 1)
		realSym[4] = 0x12
		b.sectionData = append(b.sectionData, realSym...)
		symtabSize = 48
	}

	symStrtabSHIdx := b.shnum
	b.appendSH(symstrtabNameOff, 3, 0, symStrtabOff, uint64(len(symStrtabData)), 0, 0, 0)

	info := uint32(1)
	if sym == symEmpty {
		info = 0
	}
	b.appendSH(symtabNameOff, 2, 0, symtabOff, symtabSize, uint32(symStrtabSHIdx), info, 24)
}

func (b *elfBuilder) finalize(shstrtabNameOff int) []byte {
	shstrtabOff := b.appendData(b.strtab)
	shstrtabIdx := b.shnum
	b.appendSH(shstrtabNameOff, 3, 0, shstrtabOff, uint64(len(b.strtab)), 0, 0, 0)

	shoff := b.offset + uint64(len(b.sectionData))
	binary.LittleEndian.PutUint64(b.hdr[40:48], shoff)
	binary.LittleEndian.PutUint16(b.hdr[60:62], b.shnum)
	binary.LittleEndian.PutUint16(b.hdr[62:64], shstrtabIdx)

	var out []byte
	out = append(out, b.hdr...)
	out = append(out, b.sectionData...)
	out = append(out, b.sectionHeaders...)
	return out
}

func buildELF(class byte, machine uint16, addCode bool, sym symMode) []byte {
	b := newELFBuilder(class, machine)

	codeNameOff := 0
	if addCode {
		codeNameOff = b.addStrtabEntry(".text")
	}
	symtabNameOff, symstrtabNameOff := 0, 0
	if sym != symNone {
		symtabNameOff = b.addStrtabEntry(".symtab")
		symstrtabNameOff = b.addStrtabEntry(".strtab")
	}
	shstrtabNameOff := b.addStrtabEntry(".shstrtab")
	b.padStrtab()

	b.appendSH(0, 0, 0, 0, 0, 0, 0, 0) // null section

	if addCode {
		codeData := []byte{0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		codeOff := b.appendData(codeData)
		b.padData()
		b.appendSH(codeNameOff, 1, 6, codeOff, uint64(len(codeData)), 0, 0, 0)
	}

	b.addSymtab(sym, symtabNameOff, symstrtabNameOff)
	return b.finalize(shstrtabNameOff)
}

// buildELFWithSection builds a BPF ELF whose only content section is name, with flags and size bytes.
func buildELFWithSection(name string, flags uint64, size int) []byte {
	b := newELFBuilder(elfClass64, machBPF)
	nameOff := b.addStrtabEntry(name)
	symtabNameOff := b.addStrtabEntry(".symtab")
	symstrtabNameOff := b.addStrtabEntry(".strtab")
	shstrtabNameOff := b.addStrtabEntry(".shstrtab")
	b.padStrtab()

	b.appendSH(0, 0, 0, 0, 0, 0, 0, 0) // null section
	dataOff := b.appendData(make([]byte, size))
	b.padData()
	b.appendSH(nameOff, 1, flags, dataOff, uint64(size), 0, 0, 0)

	b.addSymtab(symOne, symtabNameOff, symstrtabNameOff)
	return b.finalize(shstrtabNameOff)
}

func buildELFWithMaps(class byte, machine uint16, addCode bool, sym symMode, mapsExec bool) []byte {
	b := newELFBuilder(class, machine)

	codeNameOff := 0
	if addCode {
		codeNameOff = b.addStrtabEntry(".text")
	}
	mapsNameOff := b.addStrtabEntry(".maps")
	symtabNameOff, symstrtabNameOff := 0, 0
	if sym != symNone {
		symtabNameOff = b.addStrtabEntry(".symtab")
		symstrtabNameOff = b.addStrtabEntry(".strtab")
	}
	shstrtabNameOff := b.addStrtabEntry(".shstrtab")
	b.padStrtab()

	b.appendSH(0, 0, 0, 0, 0, 0, 0, 0) // null section

	if addCode {
		codeData := []byte{0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		codeOff := b.appendData(codeData)
		b.padData()
		b.appendSH(codeNameOff, 1, 6, codeOff, uint64(len(codeData)), 0, 0, 0)
	}

	mapsData := make([]byte, 40)
	mapsDataOff := b.appendData(mapsData)
	mapsFlags := uint64(3)
	if mapsExec {
		mapsFlags |= 4
	}
	b.appendSH(mapsNameOff, 1, mapsFlags, mapsDataOff, uint64(len(mapsData)), 0, 0, 0)

	b.addSymtab(sym, symtabNameOff, symstrtabNameOff)
	return b.finalize(shstrtabNameOff)
}

func buildELFWithBTF(btf []byte) []byte {
	b := newELFBuilder(elfClass64, machBPF)
	codeNameOff := b.addStrtabEntry(".text")
	btfNameOff := b.addStrtabEntry(".BTF")
	symtabNameOff := b.addStrtabEntry(".symtab")
	symstrtabNameOff := b.addStrtabEntry(".strtab")
	shstrtabNameOff := b.addStrtabEntry(".shstrtab")
	b.padStrtab()

	b.appendSH(0, 0, 0, 0, 0, 0, 0, 0) // null section
	codeData := []byte{0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	codeOff := b.appendData(codeData)
	b.padData()
	b.appendSH(codeNameOff, 1, 6, codeOff, uint64(len(codeData)), 0, 0, 0)
	btfOff := b.appendData(btf)
	b.padData()
	b.appendSH(btfNameOff, 1, 0, btfOff, uint64(len(btf)), 0, 0, 0)

	b.addSymtab(symOne, symtabNameOff, symstrtabNameOff)
	return b.finalize(shstrtabNameOff)
}

func writeELF(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func validBPFObject(t *testing.T) string {
	t.Helper()
	return writeELF(t, "valid.o", buildELF(elfClass64, machBPF, true, symOne))
}

func validBPFObjectWithMaps(t *testing.T) string {
	t.Helper()
	return writeELF(t, "goodmaps.o", buildELFWithMaps(elfClass64, machBPF, true, symOne, false))
}

// llcObject compiles ir, with a program in section xdp that reads the variable target, to a BPF object with llc, or
// skips the test without llc.
func llcObject(t *testing.T, ir string) string {
	t.Helper()
	llc, err := exec.LookPath("llc")
	if err != nil {
		t.Skip("llc not on PATH")
	}
	dir := t.TempDir()
	ll := filepath.Join(dir, "prog.ll")
	prog := "define i32 @prog(ptr %ctx) section \"xdp\" {\n  %v = load i32, ptr @target, align 4\n  ret i32 %v\n}\n"
	if err := os.WriteFile(ll, []byte(ir+"\n"+prog), 0o600); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "prog.o")
	if out, err := exec.Command(llc, "-march=bpf", "-filetype=obj", "-o", obj, ll).CombinedOutput(); err != nil {
		t.Fatalf("llc: %v\n%s", err, out)
	}
	return obj
}

// targetDebugInfo is debug information declaring @target at line 12 of prog.go, in DWARF version %d.
const targetDebugInfo = `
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
`

func nonELFFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "not-elf.o")
	if err := os.WriteFile(p, []byte("not an elf"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name     string
		path     func(t *testing.T) string
		wantErr  string // substring in error message; empty = expect success
		wantHint string // substring in diag.Error.Hint
	}{
		{
			name: "valid BPF ELF",
			path: validBPFObject,
		},
		{
			name:    "non-ELF file",
			path:    nonELFFile,
			wantErr: "as an ELF object",
		},
		{
			name: "wrong class (32-bit)",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "class32.o", buildELF(elfClass32, machBPF, true, symOne))
			},
			wantErr:  "ELFCLASS64",
			wantHint: "use llc with BPF target",
		},
		{
			name: "wrong machine (x86_64)",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "x86.o", buildELF(elfClass64, machX86, true, symOne))
			},
			wantErr:  "EM_BPF",
			wantHint: "-march=bpf",
		},
		{
			name: "missing code section",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "nocode.o", buildELF(elfClass64, machBPF, false, symOne))
			},
			wantErr:  "executable program section",
			wantHint: "BPF program function section",
		},
		{
			name: "empty code section",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "emptycode.o", buildELFWithSection(".text", 6, 0))
			},
			wantErr:  "executable program section",
			wantHint: "bpf.StructOps variable",
		},
		{
			name: "struct_ops map without programs",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "structops.o", buildELFWithSection(".struct_ops.link", 3, 128))
			},
		},
		{
			name: "empty struct_ops section",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "emptystructops.o", buildELFWithSection(".struct_ops.link", 3, 0))
			},
			wantErr: "executable program section",
		},
		{
			name: "empty symbol table",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "emptysym.o", buildELF(elfClass64, machBPF, true, symEmpty))
			},
			wantErr:  "no symbols",
			wantHint: "global function symbol",
		},
		{
			name: "executable maps section",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "execmaps.o", buildELFWithMaps(elfClass64, machBPF, true, symOne, true))
			},
			wantErr:  ".maps section has executable flag",
			wantHint: "data sections, not executable code",
		},
		{
			name: "valid with non-exec maps section",
			path: validBPFObjectWithMaps,
		},
		{
			name: "valid BTF",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "btf.o", buildELFWithBTF(buildBTF(
					btfTestType{name: "task_struct", kind: btfKindStruct, members: []string{"pid"}},
					btfTestType{name: "events", kind: btfKindVar},
					btfTestType{name: ".maps", kind: btfKindDatasec, members: []string{""}},
				)))
			},
		},
		{
			name: "BTF name the kernel rejects",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "badbtf.o", buildELFWithBTF(buildBTF(btfTestType{name: "main$string", kind: btfKindVar})))
			},
			wantErr:  `VAR has name "main$string"`,
			wantHint: "tinybpf bug",
		},
		{
			name: "missing file",
			path: func(t *testing.T) string {
				t.Helper()
				return testutil.BadPath("input.o")
			},
			wantErr: "input.o as an ELF object",
		},
		{
			name: "variable holding an address",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@s = internal constant [4 x i8] c\"bash\", align 1\n"+
					"@target = global { ptr, i64 } { ptr @s, i64 4 }, section \".data\", align 8\n")
			},
			wantErr: "variable target holds an address, as a Go string, slice, or pointer does, which loaders do not relocate",
		},
		{
			name: "variable holding an address, with its line from DWARF 4",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@s = internal constant [4 x i8] c\"bash\", align 1\n"+
					"@target = global { ptr, i64 } { ptr @s, i64 4 }, section \".data\", align 8, !dbg !5\n"+
					fmt.Sprintf(targetDebugInfo, 4))
			},
			wantErr: "which loaders do not relocate (prog.go:12)",
		},
		{
			name: "variable holding an address, with its line from DWARF 5",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@s = internal constant [4 x i8] c\"bash\", align 1\n"+
					"@target = global { ptr, i64 } { ptr @s, i64 4 }, section \".data\", align 8, !dbg !5\n"+
					fmt.Sprintf(targetDebugInfo, 5))
			},
			wantErr: "which loaders do not relocate (prog.go:12)",
		},
		{
			name: "read-only variable holding an address",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@s = internal constant [4 x i8] c\"bash\", align 1\n"+
					"@target = constant { ptr, i64 } { ptr @s, i64 4 }, section \".rodata\", align 8\n")
			},
			wantErr: "variable target holds an address",
		},
		{
			// opt turns a constant table of strings a program indexes into offsets from the table, which llc resolves.
			name: "relative lookup table",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@s = internal unnamed_addr constant [2 x i8] c\"ab\", align 1\n"+
					"@target = internal unnamed_addr constant [1 x i32] [i32 trunc (i64 sub (i64 ptrtoint (ptr @s to i64), "+
					"i64 ptrtoint (ptr @target to i64)) to i32)], align 4\n")
			},
		},
		{
			name: "program array",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@target = global i32 0, section \".data\", align 4\n"+
					"@jmp = global [2 x ptr] [ptr null, ptr @prog], section \".maps\", align 8\n")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.path(t))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected success, got: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tt.wantErr)
			}
			if !diag.IsStage(err, diag.StageValidate) {
				t.Fatalf("expected stage %q, got different stage in: %v", diag.StageValidate, err)
			}
			var derr *diag.Error
			if errors.As(err, &derr) && tt.wantHint != "" {
				if !strings.Contains(derr.Hint, tt.wantHint) {
					t.Fatalf("hint %q does not contain %q", derr.Hint, tt.wantHint)
				}
			}
		})
	}
}

func TestIsDataSection(t *testing.T) {
	tests := []struct {
		sec  string
		want bool
	}{
		{".data", true},
		{".bss", true},
		{".rodata", true},
		{".data.counters", true},
		{".rodata.str1.1", true},
		{".rodata.cst4", true},
		{".maps", false},
		{".struct_ops.link", false},
		{".BTF", false},
		{"xdp", false},
		{".bss.extra", false},
	}
	for _, tt := range tests {
		t.Run(tt.sec, func(t *testing.T) {
			if got := isDataSection(tt.sec); got != tt.want {
				t.Errorf("isDataSection(%q) = %v, want %v", tt.sec, got, tt.want)
			}
		})
	}
}
