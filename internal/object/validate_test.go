package object

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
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

// llcObject compiles ir, with a program in section xdp that reads the variable target, to a BPF object with llc, or
// skips the test without llc.
func llcObject(t *testing.T, ir string) string {
	t.Helper()
	prog := "define i32 @prog(ptr %ctx) section \"xdp\" {\n  %v = load i32, ptr @target, align 4\n  ret i32 %v\n}\n"
	return llvmtest.Object(t, ir+"\n"+prog)
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name       string
		path       func(t *testing.T) string
		stripDWARF bool   // validates the object Rewrite makes of it without its DWARF
		wantErr    string // substring in error message; empty = expect success
		wantNot    string // a substring the error lacks
		wantHint   string // substring in diag.Error.Hint
	}{
		{
			name: "valid BPF ELF",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@target = global i32 0, section \".data\", align 4\n")
			},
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
			wantErr:  "the object holds no programs or struct_ops maps",
			wantHint: "BPF program function section",
		},
		{
			name: "empty symbol table",
			path: func(t *testing.T) string {
				t.Helper()
				return writeELF(t, "emptysym.o", buildELF(elfClass64, machBPF, true, symEmpty))
			},
			wantErr:  "loaders can't read the object",
			wantHint: "cilium/ebpf",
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
				return llvmtest.Object(t, testutil.AddressVariableIR(4))
			},
			wantErr: "which loaders do not relocate (prog.go:12)",
		},
		{
			name: "variable holding an address, with its line from DWARF 5",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, testutil.AddressVariableIR(5))
			},
			wantErr: "which loaders do not relocate (prog.go:12)",
		},
		{
			name: "variable holding an address, with its line from the DWARF of the object it was rewritten from",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, testutil.AddressVariableIR(5))
			},
			stripDWARF: true,
			wantErr:    "which loaders do not relocate (prog.go:12)",
		},
		{
			name: "variable and the compiler's data holding addresses: the variable the debug information declares alone",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, testutil.AddressVariableIR(5)+
					"@\"main$alloc\" = internal global [1 x ptr] [ptr @s], section \".data\", align 8\n")
			},
			wantErr: "variable target holds an address",
			wantNot: "main$alloc",
		},
		{
			name: "the compiler's data alone holding addresses",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@s = internal constant [4 x i8] c\"bash\", align 1\n"+
					"@target = global i32 0, section \".data\", align 4\n"+
					"@\"main$alloc\" = internal global [1 x ptr] [ptr @s], section \".data\", align 8\n")
			},
			wantErr: "variable main$alloc holds an address",
		},
		{
			name: "variable holding an address, in a big-endian object",
			path: func(t *testing.T) string {
				t.Helper()
				// target follows another variable: a relocation at offset 0 reads the same in either byte order.
				ir := "@s = internal constant [4 x i8] c\"bash\", align 1\n" +
					"@before = global i64 1, section \".data\", align 8\n" +
					"@target = global { ptr, i64 } { ptr @s, i64 4 }, section \".data\", align 8\n" +
					"define i32 @prog(ptr %ctx) section \"xdp\" {\n  %v = load i32, ptr @target, align 4\n  ret i32 %v\n}\n"
				return llvmtest.Object(t, ir, "-march=bpfeb")
			},
			wantErr: "variable target holds an address",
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
			name: "program in a section of no program type",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, "define i32 @sleep(ptr %ctx) section \"tp.s/sched/sched_switch\" {\n  ret i32 0\n}\n")
			},
			wantErr:  "program sleep is in section tp.s/sched/sched_switch, which names no program type that loaders know",
			wantHint: "tracepoint/<category>/<event>",
		},
		{
			// A program array's relocations are no variable's, but loaders read a .maps section by its BTF.
			name: "program array without BTF",
			path: func(t *testing.T) string {
				t.Helper()
				return llcObject(t, "@target = global i32 0, section \".data\", align 4\n"+
					"@jmp = global [2 x ptr] [ptr null, ptr @prog], section \".maps\", align 8\n")
			},
			wantErr:  "load BTF maps: missing BTF",
			wantHint: "cilium/ebpf",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			debug, err := Read(tt.path(t))
			if err != nil {
				t.Fatal(err)
			}
			f := debug
			if tt.stripDWARF {
				if f, err = debug.Rewrite(IsDWARF, nil); err != nil {
					t.Fatal(err)
				}
			}
			spec, err := Validate(f, debug)
			if tt.wantErr == "" {
				if err != nil || spec == nil {
					t.Fatalf("Validate = %v, %v; want a spec", spec, err)
				}
				return
			}
			checkValidateErr(t, err, tt.wantErr, tt.wantNot, tt.wantHint)
		})
	}
}

// checkValidateErr fails t unless err is an error of the validate stage that contains want and not wantNot, with a
// hint that contains wantHint.
func checkValidateErr(t *testing.T, err error, want, wantNot, wantHint string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), want) || wantNot != "" && strings.Contains(err.Error(), wantNot) {
		t.Fatalf("error %q does not contain %q, or contains %q", err, want, wantNot)
	}
	if !diag.IsStage(err, diag.StageValidate) {
		t.Fatalf("expected stage %q, got different stage in: %v", diag.StageValidate, err)
	}
	var derr *diag.Error
	if errors.As(err, &derr) && !strings.Contains(derr.Hint, wantHint) {
		t.Fatalf("hint %q does not contain %q", derr.Hint, wantHint)
	}
}

func TestValidateSpec(t *testing.T) {
	tests := []struct {
		name    string
		spec    *ebpf.CollectionSpec
		wantErr bool
	}{
		{"program", &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"handle": {Type: ebpf.XDP}}}, false},
		{"program of no type", &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
			"handle": {Type: ebpf.XDP}, "sleep": {SectionName: "tp.s/sched/sched_switch"}}}, true},
		{"struct_ops map without programs",
			&ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"ops": {Type: ebpf.StructOpsMap}}}, false},
		{"maps without programs", &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"counts": {Type: ebpf.Hash}}}, true},
		{"nothing", &ebpf.CollectionSpec{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSpec(tt.spec)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateSpec() = %v, want error %v", err, tt.wantErr)
			}
			if err != nil && !diag.IsStage(err, diag.StageValidate) {
				t.Errorf("validateSpec() = %v, want stage %q", err, diag.StageValidate)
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
			if got := IsDataSection(tt.sec); got != tt.want {
				t.Errorf("IsDataSection(%q) = %v, want %v", tt.sec, got, tt.want)
			}
		})
	}
}
