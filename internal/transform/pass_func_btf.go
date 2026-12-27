package transform

import (
	"fmt"
	"go/token"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// funcBTFModule makes each function's debug type describe it as its BTF must. TinyGo's DISubroutineType lists only a
// function's parameter types, but LLVM, and so the BTF llc emits, reads the first element as the return type, so
// every BTF signature was shifted by one: a program returned its context pointer and took no arguments. It adds the
// return type, from the function's IR return type, since TinyGo records none. It also names each parameter TinyGo
// describes no variable for, as nameParams does. It runs before struct-ops, which types each function member of a
// struct_ops variable as a pointer to its function's prototype.
func funcBTFModule(m *ir.Module) {
	for _, fn := range m.Functions {
		sp := subprogram(m, fn)
		if sp == nil {
			continue
		}
		ret, ok := retTypeRef(m, fn.RetType)
		if !ok { // an aggregate, which BTF needs no type for
			continue
		}
		sub := m.Meta(sp.Fields["type"])
		if sub == nil || sub.Kind != "DISubroutineType" {
			continue
		}
		params, ok := m.Tuple(sub.Fields["types"])
		if !ok {
			continue
		}
		nameParams(m, fn, sp, params)
		types := append([]string{ret}, params...)
		sp.SetValue("type", m.AddMetadata(fmt.Sprintf("!DISubroutineType(types: !{%s})", strings.Join(types, ", "))))
	}
}

// nameParams describes a variable for each parameter of fn, whose debug subprogram is sp and parameters' debug types
// are params, that sp has none for, named as the IR names the parameter: BTF takes a parameter's name from its
// variable, the kernel rejects a function with an unnamed one, and TinyGo describes none for the functions it writes
// itself, such as a method value's, (*main.adder).add$bound.
func nameParams(m *ir.Module, fn *ir.Function, sp *ir.MetadataNode, params []string) {
	retained, _ := m.Tuple(sp.Fields["retainedNodes"])
	named := make(map[string]bool)
	for _, ref := range retained {
		if v := m.Meta(ref); v != nil && v.Kind == "DILocalVariable" {
			named[v.Fields["arg"]] = true
		}
	}
	irParams := fn.ParamList()
	nodes := slices.Clone(retained)
	for i, typ := range params {
		arg := strconv.Itoa(i + 1)
		if named[arg] {
			continue
		}
		name := "arg" + arg
		if i < len(irParams) {
			if n := ir.LocalName(ir.ParseOperand(irParams[i]).Value); token.IsIdentifier(n) {
				name = n
			}
		}
		nodes = append(nodes, m.AddMetadata(fmt.Sprintf("!DILocalVariable(name: %q, arg: %s, scope: %s, file: %s, type: %s)",
			name, arg, sp.Ref(), sp.Fields["file"], typ)))
	}
	if len(nodes) > len(retained) {
		sp.SetValue("retainedNodes", "!{"+strings.Join(nodes, ", ")+"}")
	}
}

// retTypeRef returns a reference to a debug type in m for the IR type t, as a function's return type, and whether
// it has one: null for void, a basic type for a number, and an untyped pointer for a pointer. An aggregate has none; a
// function returning one is inlined into its callers and gets no BTF of its own.
func retTypeRef(m *ir.Module, t string) (string, bool) {
	switch t = strings.TrimSpace(t); t {
	case "", "void":
		return "null", true
	case "ptr":
		return m.AddMetadata("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64, align: 64)"), true
	case "i1":
		return m.AddMetadata(`!DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`), true
	case "i8", "i16", "i32", "i64":
		bits := strings.TrimPrefix(t, "i")
		return m.AddMetadata(fmt.Sprintf(`!DIBasicType(name: "int%s", size: %s, encoding: DW_ATE_signed)`, bits, bits)), true
	case "float":
		return m.AddMetadata(`!DIBasicType(name: "float32", size: 32, encoding: DW_ATE_float)`), true
	case "double":
		return m.AddMetadata(`!DIBasicType(name: "float64", size: 64, encoding: DW_ATE_float)`), true
	}
	return "", false
}
