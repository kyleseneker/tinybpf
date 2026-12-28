package transform

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// fieldInfoKinds are the bpf package's CO-RE field checks, by name, with the kind of llvm.bpf.preserve.field.info each
// is, as clang's bpf_core_field_offset, bpf_core_field_size, and bpf_core_field_exists are.
var fieldInfoKinds = map[string]int{"CoreFieldOffset": 0, "CoreFieldSize": 1, "CoreFieldExists": 2}

// bitfieldInfoKinds are the kinds of llvm.bpf.preserve.field.info a bit field's read takes, named, in the order of
// coreReadBitfield's parameters: the field's offset and size in bytes, its signedness, and the shifts that move its
// bits to the top of a 64-bit word and then to the bottom, as libbpf's BPF_CORE_READ_BITFIELD_PROBED takes them.
var bitfieldInfoKinds = []struct {
	name string
	kind int
}{{"offset", 0}, {"size", 1}, {"signed", 3}, {"lshift", 4}, {"rshift", 5}}

// rewriteCoreFieldInfoModule replaces each call to a CO-RE field check, such as bpf.CoreFieldExists, with
// llvm.bpf.preserve.field.info on its argument, as clang does, and each bpf.CoreReadBitfield with a read at the
// field's relocated position. It returns an error for each function the program declares as a CO-RE check, since the
// checks are the bpf package's.
func rewriteCoreFieldInfoModule(m *ir.Module) error {
	var errs []error
	for _, fn := range m.Functions {
		reads := 0
		for _, block := range fn.Blocks {
			insts := make([]*ir.Instruction, 0, len(block.Instructions))
			for _, inst := range block.Instructions {
				infos, err := rewriteFieldInfoCall(m, fn, inst, reads)
				if err != nil {
					errs = append(errs, err)
				}
				if infos != nil {
					reads++
				}
				insts = append(append(insts, infos...), inst)
			}
			block.Instructions = insts
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, "")
}

// rewriteFieldInfoCall rewrites inst, an instruction of fn, a function of m, if it calls one of the bpf package's
// CO-RE field functions, and returns the instructions to put before it: for the n-th call of fn that takes more than one
// relocation, those. A program's own CO-RE check, or a call whose argument is no field's address, fails.
func rewriteFieldInfoCall(m *ir.Module, fn *ir.Function, inst *ir.Instruction, n int) ([]*ir.Instruction, error) {
	kind, goName := declOf(inst.CalleeName())
	if kind != coreDecl {
		return nil, nil
	}
	if strings.HasPrefix(goName, "bpfCore") {
		return nil, fmt.Errorf("%s has no body, and the CO-RE checks are the bpf package's%s; call one, such as "+
			"bpf.CoreFieldExists", goName, goLine(sourceLoc(m, inst)))
	}
	info, check := fieldInfoKinds[goName]
	if !check && goName != "CoreReadBitfield" {
		return nil, nil
	}
	ref, err := fieldAddress(m, fn, inst, goName)
	if err != nil {
		return nil, err
	}
	m.AddDeclaration(fieldInfoIntrinsicDecl)
	if check {
		if goName == "CoreFieldOffset" && stridedElement(fn, accessRoot(fn, ref)) != nil {
			return fieldOffset(fn, inst, ref, n), nil
		}
		inst.Call.Callee = fieldInfoIntrinsic
		inst.Call.Args = []ir.Operand{{Type: "ptr", Value: ref}, {Type: "i64", Value: strconv.Itoa(info)}}
		return nil, nil
	}
	return readBitfield(fn, inst, ref, n), nil
}

// fieldAddress returns the argument of inst, a call in fn, a function of m, to the bpf package's CO-RE field function
// name, which must be the address of a bpfCore struct's field: a relocated field access that the core-access pass made.
// Any other argument fails, since the relocation would not know which field it asks about.
func fieldAddress(m *ir.Module, fn *ir.Function, inst *ir.Instruction, name string) (string, error) {
	ref := inst.Call.Arg(0).Value
	if def := findSSADef(fn.Blocks, ref); def == nil || def.CalleeName() != coreIntrinsicName {
		return "", fmt.Errorf("bpf.%s needs the address of a field of a bpfCore struct read through a typed "+
			"pointer%s; pass one, such as unsafe.Pointer(&task.Tgid)", name, goLine(sourceLoc(m, inst)))
	}
	return ref, nil
}

// fieldOffset rewrites inst, the n-th call in fn that takes more than one relocation, to the offset of the field at ref
// in the outermost struct around it, and returns the instructions that compute its parts. llc's relocation of a field
// in an element at an index that is no constant counts from the element, so the element's offset in its array, which
// core-access computes, and the array's own are the other parts.
func fieldOffset(fn *ir.Function, inst *ir.Instruction, ref string, n int) []*ir.Instruction {
	var insts []*ir.Instruction
	sum := "0"
	add := func(part string) {
		name := fmt.Sprintf("%%field.%d.%d", n, len(insts)/2)
		insts = append(insts, ir.ParseInstruction("  "+name+" = "+part),
			ir.ParseInstruction(fmt.Sprintf("  %s.sum = add i32 %s, %s", name, sum, name)))
		sum = name + ".sum"
	}
	for {
		if elem := stridedElement(fn, ref); elem != nil {
			add("trunc i64 " + elem.Operands[1].Value + " to i32")
			ref = elem.Operands[0].Value
		} else if root := accessRoot(fn, ref); root != ref {
			add("call i32 " + ir.Ref(fieldInfoIntrinsic) + "(ptr " + ref + ", i64 0)")
			ref = root
		} else {
			break
		}
	}
	last := insts[len(insts)-1]
	last.SSAName, last.Metadata = inst.SSAName, inst.Metadata
	*inst = *last
	return insts[:len(insts)-1]
}

// stridedElement returns the instruction of fn that defines ref if it is core-access's address of an element at an index
// that is no constant, or else nil.
func stridedElement(fn *ir.Function, ref string) *ir.Instruction {
	def := findSSADef(fn.Blocks, ref)
	if def == nil || def.Op != "getelementptr" || !strings.HasPrefix(def.Operands[1].Value, elementPrefix) {
		return nil
	}
	return def
}

// readBitfield rewrites inst, the n-th call in fn that takes more than one relocation, one to bpf.CoreReadBitfield whose
// argument ref is a field's address, to call the bpf package's coreReadBitfield with the struct the field's offset
// counts from and the relocations bitfieldInfoKinds lists, and returns the instructions that compute them.
func readBitfield(fn *ir.Function, inst *ir.Instruction, ref string, n int) []*ir.Instruction {
	args := []ir.Operand{{Type: "ptr", Value: accessRoot(fn, ref)}}
	infos := make([]*ir.Instruction, 0, len(bitfieldInfoKinds))
	for _, k := range bitfieldInfoKinds {
		value := fmt.Sprintf("%%bitfield.%d.%s", n, k.name)
		infos = append(infos, ir.ParseInstruction(fmt.Sprintf("  %s = call i32 %s(ptr %s, i64 %d)", value,
			ir.Ref(fieldInfoIntrinsic), ref, k.kind)))
		args = append(args, ir.Operand{Type: "i32", Value: value})
	}
	args = append(args, inst.Call.Args[len(inst.Call.Args)-1]) // the context TinyGo passes every Go function
	inst.Call.Callee, inst.Call.Args = bpfPackage+".coreReadBitfield", args
	return infos
}

// accessRoot returns the pointer that the relocated access of fn that ref is the address of, and the accesses it is
// nested in, start from, such as the socket of sk.Common.SkcReuse, which the relocated offset counts from. It is ref
// itself if that is no access.
func accessRoot(fn *ir.Function, ref string) string {
	for {
		def := findSSADef(fn.Blocks, ref)
		if def == nil || def.CalleeName() != coreIntrinsicName && def.CalleeName() != elementIntrinsicName {
			return ref
		}
		ref = def.Call.Arg(0).Value
	}
}
