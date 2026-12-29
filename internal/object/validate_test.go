package object

import (
	"debug/elf"
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// llcObject compiles ir, with a program in section xdp that reads the variable target, to a BPF object with llc, or
// skips the test without llc.
func llcObject(t *testing.T, ir string) string {
	t.Helper()
	prog := "define i32 @prog(ptr %ctx) section \"xdp\" {\n  %v = load i32, ptr @target, align 4\n  ret i32 %v\n}\n"
	return llvmtest.Object(t, ir+"\n"+prog)
}

// callsIR has a program in section xdp whose calls are those of body, at line 9 of prog.go, and functions it can call.
func callsIR(body string) string {
	return `declare i64 @missing()
@chosen = global i32 0, section ".data", align 4

define i32 @prog(ptr %ctx) section "xdp" !dbg !4 {
entry:
  %n = load i32, ptr @chosen, align 4, !dbg !5
  %c = icmp eq i32 %n, 0, !dbg !5
` + body + `  ret i32 0, !dbg !6
}

define internal i64 @one(i32 %i, ptr %data) noinline section ".text" !dbg !7 {
entry:
  ret i64 1, !dbg !8
}

define internal i64 @two(i32 %i, ptr %data) noinline section ".text" !dbg !9 {
entry:
  ret i64 0, !dbg !10
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}
!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, emissionKind: FullDebug)
!1 = !DIFile(filename: "prog.go", directory: "/src")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DISubroutineType(types: !{null})
!4 = distinct !DISubprogram(name: "prog", scope: !1, file: !1, line: 7, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!5 = !DILocation(line: 9, column: 2, scope: !4)
!6 = !DILocation(line: 10, column: 2, scope: !4)
!7 = distinct !DISubprogram(name: "one", scope: !1, file: !1, line: 13, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!8 = !DILocation(line: 14, column: 2, scope: !7)
!9 = distinct !DISubprogram(name: "two", scope: !1, file: !1, line: 17, type: !3, unit: !0, spFlags: DISPFlagDefinition)
!10 = !DILocation(line: 18, column: 2, scope: !9)
`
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
				return testutil.WriteFile(t, t.TempDir(), "class32.o", testutil.ELF{Class: elf.ELFCLASS32}.Bytes())
			},
			wantErr:  "ELFCLASS64",
			wantHint: "use llc with BPF target",
		},
		{
			name: "wrong machine (x86_64)",
			path: func(t *testing.T) string {
				t.Helper()
				return testutil.WriteFile(t, t.TempDir(), "x86.o", testutil.ELF{Machine: elf.EM_X86_64}.Bytes())
			},
			wantErr:  "EM_BPF",
			wantHint: "-march=bpf",
		},
		{
			name: "wrong type (executable)",
			path: func(t *testing.T) string {
				t.Helper()
				return testutil.WriteFile(t, t.TempDir(), "exec.o", testutil.ELF{Type: elf.ET_EXEC}.Bytes())
			},
			wantErr:  "expected a relocatable object, ET_REL, got ET_EXEC",
			wantHint: "the object llc writes",
		},
		{
			name: "missing code section",
			path: func(t *testing.T) string {
				t.Helper()
				return testutil.WriteFile(t, t.TempDir(), "nocode.o", testutil.ELF{NoProgram: true}.Bytes())
			},
			wantErr:  "the object holds no programs or struct_ops maps",
			wantHint: "BPF program function section",
		},
		{
			name: "empty symbol table",
			path: func(t *testing.T) string {
				t.Helper()
				return testutil.WriteFile(t, t.TempDir(), "emptysym.o", testutil.ELF{Symbols: testutil.NullSym}.Bytes())
			},
			wantErr:  "loaders can't read the object",
			wantHint: "cilium/ebpf",
		},
		{
			name: "BTF name the kernel rejects",
			path: func(t *testing.T) string {
				t.Helper()
				return testutil.WriteFile(t, t.TempDir(), "badbtf.o",
					testutil.ELF{BTF: buildBTF(btfTestType{name: "main$string", kind: btfKindVar})}.Bytes())
			},
			wantErr:  `VAR has name "main$string"`,
			wantHint: "tinybpf bug",
		},
		{
			name: "second .BTF, whose names the kernel rejects",
			path: func(t *testing.T) string {
				t.Helper()
				return testutil.WriteFile(t, t.TempDir(), "twobtf.o", testutil.ELF{
					BTF:       buildBTF(btfTestType{name: "x", kind: btfKindVar}),
					SecondBTF: buildBTF(btfTestType{name: "main$string", kind: btfKindVar}),
				}.Bytes())
			},
			wantErr: "the object has 2 .BTF sections",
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
			name: "call through a value that is one function or another",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, callsIR("  %f = select i1 %c, ptr @one, ptr @two, !dbg !5\n"+
					"  %r = call i64 %f(i32 0, ptr null), !dbg !5\n"))
			},
			wantErr:  "program prog calls a function that it chooses at run time (prog.go:9)",
			wantHint: "cases of a switch",
		},
		{
			name: "call through a value, without debug information",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, "@f = global ptr null, section \".data\", align 8\n"+
					"define i32 @prog(ptr %ctx) section \"xdp\" {\n  %v = load ptr, ptr @f, align 8\n"+
					"  %r = call i32 %v(ptr %ctx)\n  ret i32 %r\n}\n")
			},
			wantErr: "program prog calls a function that it chooses at run time",
			wantNot: "(",
		},
		{
			name: "call of a function that the object does not define",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, callsIR("  %r = call i64 @missing(), !dbg !5\n"))
			},
			wantErr:  "program prog uses function missing, which the object does not define (prog.go:9)",
			wantHint: "__ksym",
		},
		{
			name: "calls of a function by its name, and of helpers, one of them given a function",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, callsIR("  %a = call i64 @one(i32 0, ptr null), !dbg !5\n"+
					"  %b = call i64 inttoptr (i64 5 to ptr)(), !dbg !5\n"+
					"  %d = call i64 inttoptr (i64 181 to ptr)(i32 4, ptr @two, ptr null, i64 0), !dbg !5\n"))
			},
		},
		{
			name: "call of a kfunc",
			path: func(t *testing.T) string {
				t.Helper()
				return llvmtest.Object(t, testutil.KfuncIR("/src"))
			},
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
				if f, err = debug.Rewrite(IsDWARF); err != nil {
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
		{"program", &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"handle": {Type: ebpf.XDP, SectionName: "xdp"}}}, false},
		{"program of no type", &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
			"handle": {Type: ebpf.XDP, SectionName: "xdp"}, "sleep": {SectionName: "tp.s/sched/sched_switch"}}}, true},
		{"program of a section that loaders take for another", &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
			"handle": {Type: ebpf.XDP, SectionName: "xdp/devmp"}}}, true},
		{"optional program", &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{
			"handle": {Type: ebpf.XDP, SectionName: "?xdp"}}}, false},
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
