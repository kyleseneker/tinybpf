package transform

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/progtype"
)

// programArgumentsHint is the hint for a program whose parameters are not its context and its arguments.
const programArgumentsHint = "a program's first parameter is its context, an unsafe.Pointer or a pointer to the " +
	"context's struct; a program on a function, a BTF or raw tracepoint, or an LSM hook, and an iterator or struct_ops " +
	"program, can declare the arguments after it, each an integer or a pointer; read anything else from the context"

// maxSlots is how many arguments the kernel lets a program read from its context: its MAX_BPF_FUNC_ARGS.
const maxSlots = 12

// callRegisters holds the offsets, in an architecture's struct pt_regs, of the registers of a call.
type callRegisters struct {
	args    []int // a C function's arguments
	result  int   // its result
	syscall []int // a system call's arguments
}

// archRegisters holds the registers of each GOARCH, as libbpf's bpf_tracing.h names them.
var archRegisters = map[string]callRegisters{
	"amd64": {args: []int{112, 104, 96, 88, 72, 64}, result: 80, syscall: []int{112, 104, 96, 56, 72, 64}},
	"arm64": {args: []int{0, 8, 16, 24, 32, 40, 48, 56}, result: 0, syscall: []int{272, 8, 16, 24, 32, 40}},
}

// programArgumentsModule makes each program that declares arguments after its context, as C's BPF_PROG, BPF_KPROBE,
// BPF_KRETPROBE, and BPF_KSYSCALL do, one that takes only its context, as the kernel calls it, and reads the arguments
// from it first. It leaves an freplace program's parameters, which are those of the function it replaces. It fails for
// a program whose first parameter is not its context, for arguments its type has none of, and for one that is no
// integer or pointer.
func programArgumentsModule(m *ir.Module) error {
	users := functionUsers(m)
	var errs []error
	for _, fn := range m.Functions {
		if !isProgram(fn) || progtype.ArgumentsOf(fn.Section) == progtype.Parameters {
			continue
		}
		if err := lowerArguments(m, fn, users[fn.Name]); err != nil {
			errs = append(errs, fmt.Errorf("program %s: %w%s", fn.Name, err, goLine(funcLoc(m, fn))))
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, programArgumentsHint)
}

// lowerArguments makes fn, a program of m that the functions users refer to, read the arguments it declares from its
// context.
func lowerArguments(m *ir.Module, fn *ir.Function, users map[*ir.Function]bool) error {
	sp := subprogram(m, fn)
	if sp != nil {
		if err := checkContextParam(m, sp, fn.Section); err != nil {
			return err
		}
	}
	params := fn.ParamList()
	if len(params) < 2 {
		return nil
	}
	if len(users) > 0 {
		return errors.New("a function calls it, and only the kernel can call a program that declares arguments")
	}
	r := argumentReader{base: ir.ParseOperand(params[0]).Value}
	if sp != nil {
		if err := checkScalarParams(m, sp); err != nil {
			return err
		}
		describeOnlyContext(m, sp)
		r.dbg = ", !dbg " + m.AddMetadata(fmt.Sprintf("!DILocation(line: %s, scope: %s)", sp.Fields["line"], sp.Ref()))
	}
	arch := moduleArch(m)
	offsets, err := argumentOffsets(fn.Section, arch, len(params)-1)
	if err != nil {
		return err
	}
	if progtype.ArgumentsOf(fn.Section) == progtype.SyscallRegisters {
		r.follow(archRegisters[arch].args[0])
	}
	for i, off := range offsets {
		r.read(ir.ParseOperand(params[i+1]), i+1, off)
	}
	entry := fn.Blocks[0]
	entry.Instructions = append(r.insts, entry.Instructions...)
	fn.Params = params[0]
	forgetInferred(fn, noInlineAttrRefs(m))
	return nil
}

// argumentReader writes the instructions that read a program's arguments.
type argumentReader struct {
	base   string // the pointer it reads them through, such as the program's context
	kernel bool   // base points to kernel memory, which a program reads with bpf_probe_read_kernel
	dbg    string // the instructions' debug location, as an attachment
	insts  []*ir.Instruction
}

// emit appends the instruction that format and args make.
func (r *argumentReader) emit(format string, args ...any) {
	r.insts = append(r.insts, ir.ParseInstruction("  "+fmt.Sprintf(format, args...)+r.dbg))
}

// follow makes r read through the kernel pointer at off from its base.
func (r *argumentReader) follow(off int) {
	const regs = "%tinybpf.regs"
	r.emit("%s.addr = getelementptr i8, ptr %s, i64 %d", regs, r.base, off)
	r.emit("%s = load ptr, ptr %s.addr, align 8", regs, regs)
	r.base, r.kernel = regs, true
}

// read reads param, a program's argument number n, from the 8 bytes at off from r's base, of which a narrower integer
// is the lowest: the kernel may leave anything in the others.
func (r *argumentReader) read(param ir.Operand, n, off int) {
	name := fmt.Sprintf("%%tinybpf.arg%d", n)
	addr := name + ".addr"
	r.emit("%s = getelementptr i8, ptr %s, i64 %d", addr, r.base, off)
	if r.kernel {
		slot := name + ".slot"
		r.emit("%s = alloca i64, align 8", slot)
		r.emit("%s.err = call i64 %s(ptr %s, i32 8, ptr %s)", name,
			helperCallee(helperIDs[helperKey("bpfProbeReadKernel")]), slot, addr)
		addr = slot
	}
	if param.Type == "ptr" || param.Type == "i64" {
		r.emit("%s = load %s, ptr %s, align 8", param.Value, param.Type, addr)
		return
	}
	r.emit("%s = load i64, ptr %s, align 8", name, addr)
	r.emit("%s = trunc i64 %s to %s", param.Value, name, param.Type)
}

// argumentOffsets returns the offset of each of the n arguments that a program in section, for a kernel of
// architecture arch, declares: in its context, or, for a system call's, in the registers its context's first argument
// points to. It fails for more arguments than the program has.
func argumentOffsets(section, arch string, n int) ([]int, error) {
	kind := progtype.ArgumentsOf(section)
	regs, ok := archRegisters[arch]
	if !ok && (kind == progtype.Registers || kind == progtype.SyscallRegisters || kind == progtype.Result) {
		return nil, errors.New("the IR names neither amd64 nor arm64 as the architecture whose registers hold its arguments")
	}
	var offsets []int
	switch kind {
	case progtype.Slots:
		for i := range maxSlots {
			offsets = append(offsets, 8*i)
		}
	case progtype.Registers:
		offsets = regs.args
	case progtype.SyscallRegisters:
		offsets = regs.syscall
	case progtype.Result:
		offsets = []int{regs.result}
		if n > 1 {
			return nil, fmt.Errorf("it declares %d arguments, and a program in section %s has one, the function's result",
				n, section)
		}
	default:
		return nil, fmt.Errorf("it declares %d parameters, and a program in section %s has only its context", n+1, section)
	}
	if n > len(offsets) {
		return nil, fmt.Errorf("it declares %d arguments, and a program in section %s, built for %s, can read %d", n,
			section, arch, len(offsets))
	}
	return offsets[:n], nil
}

// registerStructs are the names of the structs a kprobe's context is known by, beside its type's: the kernel's, and
// arm64's of the registers user space sees.
var registerStructs = []string{"pt_regs", "user_pt_regs"}

// checkContextParam returns an error if the first parameter of a program in section, whose DISubprogram is sp, is not
// its context: if it is no pointer, or points to a kernel struct, as kernelStructName knows it, that is not the context's.
func checkContextParam(m *ir.Module, sp *ir.MetadataNode, section string) error {
	types := prototype(m, sp)
	if len(types) < 2 {
		return nil
	}
	name := sourceName(m.Meta(types[1]).Fields["name"])
	if typ := resolveTypedefs(m, m.Meta(types[1])); typ.Fields["tag"] == "DW_TAG_pointer_type" {
		pointee := m.Meta(typ.Fields["baseType"])
		if pointee == nil || kernelStructName(pointee.Fields["name"]) == "" {
			return nil
		}
		context := progtype.ContextOf(section)
		isRegisters := context == progtype.Types["kprobe"].Context
		kernel, _, _ := strings.Cut(kernelStructName(pointee.Fields["name"]), "___") // without a flavor
		if kernel == context || isRegisters && slices.Contains(registerStructs, kernel) {
			return nil
		}
		// A tracepoint's context is its record, a struct of the kernel's of any name but another type's context's.
		if context == "" && progtype.ArgumentsOf(section) == progtype.NoArguments && !isContext(kernel) {
			return nil
		}
		name = "*" + sourceName(pointee.Fields["name"])
	}
	return fmt.Errorf("its first parameter, %s %s, is not its context", paramVariables(m, sp)[1].Fields["name"],
		strings.TrimSpace(name))
}

// isContext reports whether the kernel's struct of the given name is the context of a program type.
func isContext(name string) bool {
	return name != "" && slices.ContainsFunc(slices.Collect(maps.Values(progtype.Types)), func(t progtype.Type) bool {
		return t.Context == name
	}) || slices.Contains(registerStructs, name)
}

// describeOnlyContext gives the function of m whose DISubprogram is sp the prototype of a program that takes only its
// context, its first parameter, and makes its others local variables.
func describeOnlyContext(m *ir.Module, sp *ir.MetadataNode) {
	sp.SetValue("type", m.AddMetadata(fmt.Sprintf("!DISubroutineType(types: !{%s})",
		strings.Join(prototype(m, sp)[:2], ", "))))
	for arg, v := range paramVariables(m, sp) {
		if arg > 1 {
			v.DeleteField("arg")
		}
	}
}
