package transform

import (
	"runtime"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// argumentsIR is the program do_unlinkat, in SECTION and with PARAMS, as extract-programs leaves it for arm64, and a
// function that is no program. Its debug information gives it the parameters' TYPES and VARS.
const argumentsIR = `module asm ".section .comment,\22MS\22,@progbits,1"
module asm ".asciz \22tinybpf arch=arm64\22"

define range(i32 0, 9) i32 @do_unlinkat(PARAMS) #0 section "SECTION" !dbg !1 {
entry:
  #dbg_value(i32 %dfd, !6, !DIExpression(), !9)
  ret i32 0
}

define internal i32 @main.helper(ptr %p, i32 %n) section ".text" {
entry:
  ret i32 0
}

attributes #0 = { nounwind memory(none) }

!1 = distinct !DISubprogram(name: "main.do_unlinkat", scope: !5, file: !5, line: 7, type: !2, retainedNodes: !{VARS})
!2 = !DISubroutineType(types: !{!10, TYPES})
!3 = !DILocalVariable(name: "ctx", arg: 1, scope: !1, file: !5, type: !12)
!5 = !DIFile(filename: "probe.go", directory: "/src")
!6 = !DILocalVariable(name: "dfd", arg: 2, scope: !1, file: !5, type: !10)
!7 = !DILocalVariable(name: "name", arg: 3, scope: !1, file: !5, type: !17)
!8 = !DILocalVariable(name: "dfd", arg: 1, scope: !1, file: !5, type: !10)
!9 = !DILocation(line: 7, scope: !1)
!18 = !DILocalVariable(name: "s", arg: 2, scope: !1, file: !5, type: !13)
`

// parseArguments returns the module of argumentsIR with its placeholders replaced.
func parseArguments(t *testing.T, section, params, types, vars string) *ir.Module {
	t.Helper()
	m, err := ir.Parse(strings.NewReplacer("SECTION", section, "PARAMS", params, "TYPES", types, "VARS", vars).
		Replace(argumentsIR) + globalFuncTypes)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestProgramArgumentsModule(t *testing.T) {
	const helper = `define internal i32 @main.helper(ptr %p, i32 %n) section ".text" {`
	tests := []struct {
		name    string
		section string
		params  string
		types   string
		vars    string
		want    []string
		wantErr string
	}{
		{
			name: "program with arguments", section: "fentry/do_unlinkat", params: "ptr readnone %ctx, i32 %dfd, ptr %name",
			types: "!12, !10, !17", vars: "!3, !6, !7",
			want: []string{
				`define i32 @do_unlinkat(ptr %ctx) nounwind section "fentry/do_unlinkat" !dbg !1 {`,
				"%dfd = trunc i64 %tinybpf.arg1 to i32", "%name = load ptr, ptr %tinybpf.arg2.addr, align 8", helper,
			},
		},
		{
			name: "program with only its context", section: "fentry/do_unlinkat", params: "ptr readnone %ctx", types: "!12",
			vars: "!3",
			want: []string{`define range(i32 0, 9) i32 @do_unlinkat(ptr readnone %ctx) #0 section "fentry/do_unlinkat" !dbg !1 {`, helper},
		},
		{
			name: "freplace program", section: "freplace/open", params: "i32 %dfd, ptr %name", types: "!10, !17", vars: "!8, !7",
			want: []string{`define range(i32 0, 9) i32 @do_unlinkat(i32 %dfd, ptr %name) #0 section "freplace/open" !dbg !1 {`, helper},
		},
		{
			name: "arguments the type has none of", section: "xdp", params: "ptr %ctx, i32 %dfd", types: "!12, !10", vars: "!3, !6",
			wantErr: "program do_unlinkat: it declares 2 parameters, and a program in section xdp has only its context (probe.go:7)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseArguments(t, tt.section, tt.params, tt.types, tt.vars)
			err := programArgumentsModule(m)
			if tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("programArgumentsModule error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			requireText(t, ir.Serialize(m), tt.want, nil)
		})
	}
}

func TestLowerArguments(t *testing.T) {
	const prototype = "!DISubroutineType(types: !{!10, !12})"
	tests := []struct {
		name    string
		section string
		params  string
		types   string
		vars    string
		called  bool
		noDebug bool
		noArch  bool
		want    []string // the first instructions, then text of the debug information
		wantErr string
	}{
		{
			name: "slots", section: "tp_btf/x", params: "ptr %ctx, i32 %dfd, ptr %name", types: "!12, !10, !17", vars: "!3, !6, !7",
			want: []string{
				`entry:
  %tinybpf.arg1.addr = getelementptr i8, ptr %ctx, i64 0, !dbg !9
  %tinybpf.arg1 = load i64, ptr %tinybpf.arg1.addr, align 8, !dbg !9
  %dfd = trunc i64 %tinybpf.arg1 to i32, !dbg !9
  %tinybpf.arg2.addr = getelementptr i8, ptr %ctx, i64 8, !dbg !9
  %name = load ptr, ptr %tinybpf.arg2.addr, align 8, !dbg !9
    #dbg_value(i32 %dfd, !6, !DIExpression(), !9)
`,
				prototype,
				`!3 = !DILocalVariable(name: "ctx", arg: 1, scope: !1, file: !5, type: !12)`,
				`!6 = !DILocalVariable(name: "dfd", scope: !1, file: !5, type: !10)`,
				`!7 = !DILocalVariable(name: "name", scope: !1, file: !5, type: !17)`,
			},
		},
		{
			name: "registers", section: "uprobe", params: "ptr %ctx, i32 %dfd, ptr %name", types: "!12, !10, !17", vars: "!3, !6, !7",
			want: []string{"%tinybpf.arg1.addr = getelementptr i8, ptr %ctx, i64 0, ", "%tinybpf.arg2.addr = getelementptr i8, ptr %ctx, i64 8, "},
		},
		{
			name: "system call", section: "ksyscall/unlinkat", params: "ptr %ctx, i32 %dfd, ptr %name", types: "!12, !10, !17",
			vars: "!3, !6, !7",
			want: []string{
				`entry:
  %tinybpf.regs.addr = getelementptr i8, ptr %ctx, i64 0, !dbg !9
  %tinybpf.regs = load ptr, ptr %tinybpf.regs.addr, align 8, !dbg !9
  %tinybpf.arg1.addr = getelementptr i8, ptr %tinybpf.regs, i64 272, !dbg !9
`,
				"%tinybpf.arg2.addr = getelementptr i8, ptr %tinybpf.regs, i64 8, ", prototype,
			},
		},
		{
			name: "no debug information", section: "lsm/x", params: "ptr %ctx, i64 %dfd", noDebug: true,
			want: []string{"%dfd = load i64, ptr %tinybpf.arg1.addr, align 8\n"},
		},
		{
			name: "only its context", section: "lsm/x", params: "ptr %ctx", types: "!12", vars: "!3",
			want: []string{"entry:\n    #dbg_value("},
		},
		{
			name: "first parameter that is no context", section: "lsm/x", params: "i32 %dfd, ptr %name", types: "!10, !17",
			vars: "!8, !7", wantErr: "its first parameter, dfd int32, is not its context",
		},
		{
			name: "argument that is a struct", section: "lsm/x", params: "ptr %ctx, i32 %s.N", types: "!12, !13", vars: "!3, !18",
			wantErr: "its parameter s is a stat, not an integer or a pointer",
		},
		{
			name: "more arguments than its type has", section: "uretprobe", params: "ptr %ctx, i32 %dfd, ptr %name",
			types: "!12, !10, !17", vars: "!3, !6, !7", wantErr: "has one, the function's result",
		},
		{
			name: "function that calls it", section: "lsm/x", params: "ptr %ctx, i32 %dfd", types: "!12, !10", vars: "!3, !6", called: true,
			wantErr: "a function calls it, and only the kernel can call a program that declares arguments",
		},
		{
			name: "no architecture", section: "ksyscall/unlinkat", params: "ptr %ctx, i32 %dfd", types: "!12, !10", vars: "!3, !6",
			noArch: true, wantErr: "the IR names neither amd64 nor arm64",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseArguments(t, tt.section, tt.params, tt.types, tt.vars)
			fn := m.Functions[0]
			if tt.noDebug {
				fn.Metadata = nil
			}
			if tt.noArch {
				m.Entries = m.Entries[2:]
			}
			var users map[*ir.Function]bool
			if tt.called {
				users = map[*ir.Function]bool{m.Functions[1]: true}
			}
			err := lowerArguments(m, fn, users)
			if tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("lowerArguments error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			requireText(t, ir.Serialize(m), tt.want, nil)
		})
	}
}

func TestArgumentReaderFollow(t *testing.T) {
	r := argumentReader{base: "%ctx"}
	r.follow(112)
	if r.base != "%tinybpf.regs" || !r.kernel {
		t.Errorf("reads through %s, in kernel memory %v, want %%tinybpf.regs, true", r.base, r.kernel)
	}
	requireInstructions(t, r.insts, []string{
		"%tinybpf.regs.addr = getelementptr i8, ptr %ctx, i64 112",
		"%tinybpf.regs = load ptr, ptr %tinybpf.regs.addr, align 8",
	})
}

func TestArgumentReaderRead(t *testing.T) {
	const addr = "%tinybpf.arg2.addr = getelementptr i8, ptr %base, i64 24, !dbg !7"
	tests := []struct {
		name   string
		param  string
		kernel bool
		want   []string
	}{
		{"pointer", "ptr nocapture %p", false, []string{addr, "%p = load ptr, ptr %tinybpf.arg2.addr, align 8, !dbg !7"}},
		{"64-bit integer", "i64 %n", false, []string{addr, "%n = load i64, ptr %tinybpf.arg2.addr, align 8, !dbg !7"}},
		{"narrower integer", "i16 %n", false, []string{
			addr, "%tinybpf.arg2 = load i64, ptr %tinybpf.arg2.addr, align 8, !dbg !7",
			"%n = trunc i64 %tinybpf.arg2 to i16, !dbg !7",
		}},
		{"bool from kernel memory", "i1 %ok", true, []string{
			addr, "%tinybpf.arg2.slot = alloca i64, align 8, !dbg !7",
			"%tinybpf.arg2.err = call i64 inttoptr (i64 113 to ptr)(ptr %tinybpf.arg2.slot, i32 8, ptr %tinybpf.arg2.addr), !dbg !7",
			"%tinybpf.arg2 = load i64, ptr %tinybpf.arg2.slot, align 8, !dbg !7",
			"%ok = trunc i64 %tinybpf.arg2 to i1, !dbg !7",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := argumentReader{base: "%base", kernel: tt.kernel, dbg: ", !dbg !7"}
			r.read(ir.ParseOperand(tt.param), 2, 24)
			requireInstructions(t, r.insts, tt.want)
		})
	}
}

// requireInstructions fails unless insts are those of want.
func requireInstructions(t *testing.T, insts []*ir.Instruction, want []string) {
	t.Helper()
	var got []string
	for _, inst := range insts {
		got = append(got, inst.String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("instructions:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestArgumentOffsets(t *testing.T) {
	tests := []struct {
		name    string
		section string
		arch    string
		n       int
		want    []int
		wantErr string
	}{
		{name: "slots, on any architecture", section: "fexit/x", n: 3, want: []int{0, 8, 16}},
		{name: "struct_ops slots", section: "struct_ops/running", n: 1, want: []int{0}},
		{name: "as many slots as the kernel has", section: "fentry/x", n: 12, want: []int{0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88}},
		{name: "more slots than the kernel has", section: "fentry/x", arch: "arm64", n: 13,
			wantErr: "it declares 13 arguments, and a program in section fentry/x, built for arm64, can read 12"},
		{name: "amd64 registers", section: "kprobe/x", arch: "amd64", n: 6, want: []int{112, 104, 96, 88, 72, 64}},
		{name: "arm64 registers", section: "uprobe/x", arch: "arm64", n: 8, want: []int{0, 8, 16, 24, 32, 40, 48, 56}},
		{name: "more than amd64 passes in registers", section: "kprobe/x", arch: "amd64", n: 7,
			wantErr: "it declares 7 arguments, and a program in section kprobe/x, built for amd64, can read 6"},
		{name: "amd64 system call", section: "ksyscall/x", arch: "amd64", n: 6, want: []int{112, 104, 96, 56, 72, 64}},
		{name: "arm64 system call", section: "ksyscall/x", arch: "arm64", n: 2, want: []int{272, 8}},
		{name: "amd64 result", section: "kretprobe/x", arch: "amd64", n: 1, want: []int{80}},
		{name: "arm64 result", section: "kretsyscall/x", arch: "arm64", n: 1, want: []int{0}},
		{name: "more than a result", section: "kretprobe/x", arch: "arm64", n: 2,
			wantErr: "it declares 2 arguments, and a program in section kretprobe/x has one, the function's result"},
		{name: "no arguments", section: "tp/syscalls/sys_enter_execve", arch: "arm64", n: 1,
			wantErr: "it declares 2 parameters, and a program in section tp/syscalls/sys_enter_execve has only its context"},
		{name: "registers of no architecture", section: "kprobe/x", n: 1,
			wantErr: "the IR names neither amd64 nor arm64 as the architecture whose registers hold its arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := argumentOffsets(tt.section, tt.arch, tt.n)
			gotErr := ""
			if err != nil {
				gotErr = err.Error()
			}
			if !slices.Equal(got, tt.want) || gotErr != tt.wantErr {
				t.Errorf("argumentOffsets(%q, %q, %d) = %v, %q, want %v, %q", tt.section, tt.arch, tt.n, got, gotErr, tt.want,
					tt.wantErr)
			}
		})
	}
}

// TestArchRegisters checks the registers of the architecture the test runs on against bpf.PtRegs, whose accessors read
// the same ones.
func TestArchRegisters(t *testing.T) {
	var regs bpf.PtRegs
	words := unsafe.Slice((*uint64)(unsafe.Pointer(&regs)), unsafe.Sizeof(regs)/8)
	for i := range words {
		words[i] = uint64(8 * i)
	}
	want := archRegisters[runtime.GOARCH]
	args := []int{int(regs.Parm1()), int(regs.Parm2()), int(regs.Parm3()), int(regs.Parm4()), int(regs.Parm5())}
	if !slices.Equal(args, want.args[:5]) {
		t.Errorf("the arguments are at %v, want PtRegs' %v", want.args[:5], args)
	}
	if got := int(regs.Ret()); got != want.result {
		t.Errorf("the result is at %d, want PtRegs' %d", want.result, got)
	}
}

func TestCheckContextParam(t *testing.T) {
	tests := []struct {
		name    string
		section string
		typ     string // the first parameter's type, in Go, or "" for none
		wantErr string
	}{
		{name: "no parameter", section: "fentry/x"},
		{name: "unsafe.Pointer", section: "fentry/x", typ: "unsafe.Pointer"},
		{name: "struct of the program's own", section: "fentry/x", typ: "*main.unlinkatArgs"},
		{name: "bpfCore struct that is an argument", section: "tp_btf/sched_switch", typ: "*main.bpfCoreTaskStruct",
			wantErr: "its first parameter, p *bpfCoreTaskStruct, is not its context"},
		{name: "bpfCore struct that is a struct_ops argument", section: "struct_ops/running", typ: "*main.bpfCoreTaskStruct",
			wantErr: "its first parameter, p *bpfCoreTaskStruct, is not its context"},
		{name: "integer", section: "kprobe/x", typ: "int32", wantErr: "its first parameter, p int32, is not its context"},
		{name: "context's bpfCore struct", section: "xdp", typ: "*main.bpfCoreXdpMd"},
		{name: "flavor of it", section: "xdp", typ: "*main.bpfCoreXdpMd___new"},
		{name: "another type's context", section: "tc", typ: "*main.bpfCoreXdpMd",
			wantErr: "its first parameter, p *bpfCoreXdpMd, is not its context"},
		{name: "context of the bpf package", section: "xdp.frags", typ: "*" + bpfPackage + ".XDPMd"},
		{name: "another type's context of the bpf package", section: "tc", typ: "*" + bpfPackage + ".XDPMd",
			wantErr: "its first parameter, p *bpf.XDPMd, is not its context"},
		{name: "raw tracepoint's", section: "raw_tp/x", typ: "*main.bpfCoreBpfRawTracepointArgs"},
		{name: "kprobe's registers", section: "kretprobe/x", typ: "*main.bpfCorePtRegs"},
		{name: "kprobe's registers, as arm64 user space sees them", section: "uprobe", typ: "*main.bpfCoreUserPtRegs"},
		{name: "registers of a program without them", section: "fentry/x", typ: "*main.bpfCorePtRegs",
			wantErr: "its first parameter, p *bpfCorePtRegs, is not its context"},
		{name: "iterator's", section: "iter/bpf_map_elem", typ: "*main.bpfCoreBpfIter__bpfMapElem"},
		{name: "another iterator's", section: "iter.s/task", typ: "*main.bpfCoreBpfIter__taskFile",
			wantErr: "its first parameter, p *bpfCoreBpfIter__taskFile, is not its context"},
		{name: "another type's context for a tracepoint", section: "tp/sched/sched_process_exec", typ: "*" + bpfPackage + ".XDPMd",
			wantErr: "its first parameter, p *bpf.XDPMd, is not its context"},
		{name: "registers for a tracepoint", section: "tp/sched/sched_process_exec", typ: "*main.bpfCorePtRegs",
			wantErr: "its first parameter, p *bpfCorePtRegs, is not its context"},
		{name: "tracepoint's record", section: "tp/sched/sched_process_exec", typ: "*main.bpfCoreTraceEventRawSchedProcessExec"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := `!1 = distinct !DISubprogram(name: "main.f", type: !2, retainedNodes: !{!3})
!2 = !DISubroutineType(types: !{null})
!3 = !DILocalVariable(name: "p", arg: 1, scope: !1, type: !4)
`
			if tt.typ != "" {
				src = strings.Replace(src, "{null}", "{null, !4}", 1)
			}
			if pointee, ok := strings.CutPrefix(tt.typ, "*"); ok {
				src += `!4 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "` + tt.typ + `", baseType: !5, size: 64)
!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "` + pointee + `", baseType: !6)
!6 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, elements: !{})
`
			} else if tt.typ == "unsafe.Pointer" {
				src += `!4 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: null, size: 64)` + "\n"
			} else {
				src += `!4 = !DIBasicType(name: "` + tt.typ + `", size: 32, encoding: DW_ATE_signed)` + "\n"
			}
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if err := checkContextParam(m, m.Meta("!1"), tt.section); err != nil {
				got = err.Error()
			}
			if got != tt.wantErr {
				t.Errorf("checkContextParam error = %q, want %q", got, tt.wantErr)
			}
		})
	}
}

func TestIsContext(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"xdp_md", true},
		{"__sk_buff", true},
		{"pt_regs", true},
		{"trace_event_raw_sched_switch", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isContext(tt.name); got != tt.want {
				t.Errorf("isContext(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestDescribeOnlyContext(t *testing.T) {
	m := parseArguments(t, "fentry/x", "ptr %ctx, i32 %dfd", "!12, !10", "!3, !6")
	describeOnlyContext(m, m.Meta("!1"))
	requireText(t, ir.Serialize(m), []string{
		"type: !24, retainedNodes: !{!3, !6})", "!24 = !DISubroutineType(types: !{!10, !12})",
		`!3 = !DILocalVariable(name: "ctx", arg: 1, scope: !1, file: !5, type: !12)`,
		`!6 = !DILocalVariable(name: "dfd", scope: !1, file: !5, type: !10)`,
	}, nil)
}
