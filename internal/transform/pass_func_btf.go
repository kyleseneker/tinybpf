package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// funcBTFModule makes each function's debug type describe it as its BTF must. TinyGo's DISubroutineType lists only a
// function's parameter types, but LLVM, and so the BTF llc emits, reads the first element as the return type, so
// every BTF signature was shifted by one: a program returned its context pointer and took no arguments. It adds the
// return type, from the function's IR return type, since TinyGo records none. It runs before struct-ops, which types
// each function member of a struct_ops variable as a pointer to its function's prototype.
func funcBTFModule(m *ir.Module) {
	for _, fn := range m.Functions {
		sp := subprogram(m, fn)
		if sp == nil {
			continue
		}
		ret, ok := retTypeRef(m, fn.RetType)
		if !ok {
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
		types := append([]string{ret}, params...)
		sp.SetValue("type", m.AddMetadata(fmt.Sprintf("!DISubroutineType(types: !{%s})", strings.Join(types, ", "))))
	}
}

// retTypeRef returns a reference to a debug type in m for the IR type t, as a function's return type, and whether
// it has one: null for void, a basic type for an integer, and an untyped pointer for a pointer. An aggregate has none;
// a function returning one is inlined into its callers and gets no BTF of its own.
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
	}
	return "", false
}
