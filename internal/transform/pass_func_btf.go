package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// funcBTFModule makes each function's debug information describe it as its BTF must. TinyGo's DISubroutineType lists
// only a function's parameter types, but LLVM, and so the BTF llc emits, reads the first element as the return type,
// so every BTF signature was shifted by one: a program returned its context pointer and took no arguments. It adds
// the return type, from the function's IR return type, since TinyGo records none. It also names each program's
// DISubprogram after the program, as clang does, so that the BTF function matches the program's symbol, by which
// freplace programs and fentry programs on BPF programs find it.
func funcBTFModule(m *ir.Module) {
	b := newDIBuilder(m)
	retyped := map[string]string{} // old subroutine type and return type -> new subroutine type
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		sp := subprogram(fn, b.byID)
		if sp == nil {
			continue
		}
		if fn.Section != "" && fn.Section != ".text" && sp.Fields["name"] != fn.Name {
			sp.SetString("name", fn.Name)
			sp.SetString("linkageName", fn.Name)
		}
		ret, ok := b.typeRef(fn.RetType)
		if !ok {
			continue
		}
		key := sp.Fields["type"] + " " + ret
		ref, done := retyped[key]
		if !done {
			sub := b.byID[parseMetaID(sp.Fields["type"])]
			if sub == nil || sub.Kind != "DISubroutineType" {
				continue
			}
			params, ok := tupleEntries(sub.Fields["types"], b.byID)
			if !ok {
				continue
			}
			types := append([]string{ret}, params...)
			ref = b.add(fmt.Sprintf("!DISubroutineType(types: !{%s})", strings.Join(types, ", ")))
			retyped[key] = ref
		}
		sp.SetValue("type", ref)
	}
}

// tupleEntries returns the entries of a metadata tuple, given by reference (!N) or inline (!{...}), duplicates and
// nulls included, and whether ref is a tuple.
func tupleEntries(ref string, byID map[int]*ir.MetadataNode) ([]string, bool) {
	ref = strings.TrimSpace(ref)
	if inner, ok := strings.CutPrefix(ref, "!{"); ok {
		inner = strings.TrimSpace(strings.TrimSuffix(inner, "}"))
		if inner == "" {
			return nil, true
		}
		entries := strings.Split(inner, ",")
		for i := range entries {
			entries[i] = strings.TrimSpace(entries[i])
		}
		return entries, true
	}
	node := byID[parseMetaID(ref)]
	if node == nil || node.Kind != "" {
		return nil, false
	}
	return node.Tuple, true
}

// diBuilder adds debug metadata nodes to a module, reusing a basic type that already exists.
type diBuilder struct {
	m     *ir.Module
	byID  map[int]*ir.MetadataNode
	next  int
	added map[string]string // node text -> reference, for the nodes the builder added
}

// newDIBuilder returns a diBuilder for m.
func newDIBuilder(m *ir.Module) *diBuilder {
	return &diBuilder{m: m, byID: metadataByID(m), next: findMaxMetaIDFromModule(m) + 1, added: map[string]string{}}
}

// add appends a metadata node with text node, or returns the reference to the one it already added.
func (b *diBuilder) add(node string) string {
	if ref, ok := b.added[node]; ok {
		return ref
	}
	ref := fmt.Sprintf("!%d", b.next)
	appendMetaEntryToModule(b.m, ref+" = "+node)
	b.added[node] = ref
	b.next++
	return ref
}

// typeRef returns a reference to a debug type for the IR type t, as a function's return type, and whether it has one:
// null for void, a basic type for an integer, and an untyped pointer for a pointer. An aggregate has none; a function
// returning one is inlined into its callers and gets no BTF of its own.
func (b *diBuilder) typeRef(t string) (string, bool) {
	switch t = strings.TrimSpace(t); t {
	case "", "void":
		return "null", true
	case "ptr":
		return b.add("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64, align: 64)"), true
	case "i1":
		return b.basicType("bool", 8, "DW_ATE_boolean"), true
	case "i8", "i16", "i32", "i64":
		bits := strings.TrimPrefix(t, "i")
		return b.basicType("int"+bits, atoiOrZero(bits), "DW_ATE_signed"), true
	}
	return "", false
}

// basicType returns a reference to a DIBasicType of the given name, size in bits, and encoding, reusing the module's.
func (b *diBuilder) basicType(name string, bits int, encoding string) string {
	size := fmt.Sprint(bits)
	for _, mn := range b.m.MetadataNodes {
		if mn.Kind == "DIBasicType" && mn.Fields["name"] == name && mn.Fields["size"] == size &&
			mn.Fields["encoding"] == encoding {
			return fmt.Sprintf("!%d", mn.ID)
		}
	}
	return b.add(fmt.Sprintf(`!DIBasicType(name: "%s", size: %d, encoding: %s)`, name, bits, encoding))
}
