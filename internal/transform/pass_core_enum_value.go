package transform

import (
	"fmt"
	"go/token"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// enumValueFlags are the bpf package's CO-RE enum checks, by name, with the flag of llvm.bpf.preserve.enum.value each
// is, as clang's bpf_core_enum_value_exists and bpf_core_enum_value are.
var enumValueFlags = map[string]int{"CoreEnumValueExists": 0, "CoreEnumValue": 1}

const (
	enumValueIntrinsic     = "llvm.bpf.preserve.enum.value"
	enumValueIntrinsicDecl = "declare i64 @llvm.bpf.preserve.enum.value(i32, ptr, i64)"
)

// enumValueCall is a call to a CO-RE enum check: inst asks with flag about the enumerator name of the kernel enum the
// bpfCore type typeName is named for.
type enumValueCall struct {
	inst     *ir.Instruction
	flag     int
	typeName string
	name     string
}

// enumType is the debug type of a kernel enum that a program asks about: ref refers to it, and names are the
// enumerators it asks about, whose values in it are their indices.
type enumType struct {
	ref   string
	names []string
}

// rewriteCoreEnumValueModule replaces each call to a CO-RE enum check, such as bpf.CoreEnumValue[T]("name"), with
// llvm.bpf.preserve.enum.value for the enumerator of the kernel enum T is named for, as clang does for
// bpf_core_enum_value. TinyGo describes no such enum, so it adds the enum's debug type, with each enumerator the
// program asks about. It runs before extract-programs, which deletes the checks' generic functions it leaves uncalled.
func rewriteCoreEnumValueModule(m *ir.Module) error {
	calls, errs := enumValueCalls(m)
	if len(errs) > 0 || len(calls) == 0 {
		return fail.WrapErrors(diag.StageTransform, errs, "")
	}
	enums := enumTypes(m, calls)
	for seq, c := range calls {
		e := enums[c.typeName]
		value := fmt.Sprintf("%s:%d", c.name, slices.Index(e.names, c.name))
		str := ir.Ref(fmt.Sprintf("%s$enum.%d", bpfPackage, seq))
		m.AddGlobal(fmt.Sprintf(`%s = private unnamed_addr constant [%d x i8] c"%s\00", align 1`, str, len(value)+1,
			value))
		c.inst.Call.Callee, c.inst.Call.Attrs = enumValueIntrinsic, ""
		c.inst.Call.Args = []ir.Operand{
			{Type: "i32", Value: strconv.Itoa(seq)}, {Type: "ptr", Value: str}, {Type: "i64", Value: strconv.Itoa(c.flag)},
		}
		c.inst.Metadata = append(c.inst.Metadata, ir.MetaAttach{Key: "llvm.preserve.access.index", Value: e.ref})
	}
	m.AddDeclaration(enumValueIntrinsicDecl)
	return nil
}

// enumValueCalls returns m's calls to CO-RE enum checks, and an error for each it can't rewrite: one whose type is not
// a bpfCore type, or whose name is not a constant string, and a check used other than by a call, which would keep its
// generic function.
func enumValueCalls(m *ir.Module) ([]enumValueCall, []error) {
	globals := m.GlobalsByName()
	var calls []enumValueCall
	var errs []error
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				callee := inst.CalleeName()
				for _, ref := range ir.GlobalRefs(inst.String()) {
					if check, _ := enumCheck(ref); check != "" && ref != callee {
						errs = append(errs, fmt.Errorf("bpf.%s is used other than by a call%s; call it", check,
							goLine(sourceLoc(m, inst))))
					}
				}
				check, flag := enumCheck(callee)
				if check == "" {
					continue
				}
				c, err := enumValueCallOf(m, globals, inst, check, flag)
				if err != nil {
					errs = append(errs, err)
					continue
				}
				calls = append(calls, c)
			}
		}
	}
	return calls, errs
}

// enumCheck returns the name of the CO-RE enum check that the function named name is an instance of, such as
// CoreEnumValue for bpf.CoreEnumValue[named:main.bpfCoreCgroupSubsysID], with its flag, or "" if it is none.
func enumCheck(name string) (string, int) {
	rest, ok := strings.CutPrefix(name, bpfPackage+".")
	if !ok {
		return "", 0
	}
	check, _, generic := strings.Cut(rest, "[")
	flag, known := enumValueFlags[check]
	if !generic || !known {
		return "", 0
	}
	return check, flag
}

// enumValueCallOf returns inst, a call of m's to an instance of the CO-RE enum check named check, whose flag is flag,
// or an error if its type argument is no bpfCore type or its name is not a constant string of globals, m's globals.
func enumValueCallOf(m *ir.Module, globals map[string]*ir.Global, inst *ir.Instruction, check string,
	flag int) (enumValueCall, error) {
	at := goLine(sourceLoc(m, inst))
	typeName, arg, ok := coreTypeArg(inst.CalleeName())
	if !ok {
		return enumValueCall{}, fmt.Errorf("bpf.%s[%s]: %s is not a bpfCore type%s; name the kernel's enum with one, "+
			"such as bpfCoreCgroupSubsysID for enum cgroup_subsys_id", check, arg, arg, at)
	}
	var name string
	if args := stripContextArg(inst.Call.Args); len(args) == 2 {
		name, ok = constantString(globals, args[0].Value, args[1].Value)
	}
	if !ok || !token.IsIdentifier(name) {
		return enumValueCall{}, fmt.Errorf("bpf.%s[%s] needs the enumerator's name as a constant string%s, such as "+
			`"memory_cgrp_id"`, check, goName(typeName), at)
	}
	return enumValueCall{inst: inst, flag: flag, typeName: typeName, name: name}, nil
}

// constantString returns the string that a call passes as ptr and length if it is a constant, as TinyGo passes one:
// the first length bytes of the constant global of globals that ptr refers to.
func constantString(globals map[string]*ir.Global, ptr, length string) (string, bool) {
	n, err := strconv.Atoi(length)
	g := globals[ir.RefName(ptr)]
	if err != nil || g == nil || !strings.Contains(g.Linkage, "constant") {
		return "", false
	}
	text, ok := strings.CutPrefix(g.Initializer, `c"`)
	if !ok || !strings.HasSuffix(text, `"`) || strings.Contains(text, `\`) || n < 0 || n > len(text)-1 {
		return "", false
	}
	return text[:n], true
}

// enumTypes adds to m the debug type of each kernel enum that calls ask about, with each enumerator they ask about,
// and returns them by the bpfCore type's name. llc describes the enum in BTF, by which the loader finds the kernel's.
func enumTypes(m *ir.Module, calls []enumValueCall) map[string]*enumType {
	enums := map[string]*enumType{}
	var order []string
	for _, c := range calls {
		e := enums[c.typeName]
		if e == nil {
			e = &enumType{}
			enums[c.typeName] = e
			order = append(order, c.typeName)
		}
		if !slices.Contains(e.names, c.name) {
			e.names = append(e.names, c.name)
		}
	}
	base := m.AddMetadata(`!DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)`)
	for _, typeName := range order {
		e := enums[typeName]
		refs := make([]string, len(e.names))
		for i, name := range e.names {
			refs[i] = m.AddMetadata(fmt.Sprintf(`!DIEnumerator(name: "%s", value: %d)`, name, i))
		}
		e.ref = m.AddMetadata(fmt.Sprintf(`!DICompositeType(tag: DW_TAG_enumeration_type, name: "%s", baseType: %s, `+
			`size: 32, elements: %s)`, kernelTypeName(typeName), base, m.AddMetadata("!{"+strings.Join(refs, ", ")+"}")))
	}
	return enums
}
