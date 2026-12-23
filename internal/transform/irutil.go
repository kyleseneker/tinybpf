package transform

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// bpfPackage is the import path of the bpf package, whose helper declarations and map types tinybpf recognizes
// alongside the bpfXxx functions a program declares itself.
const bpfPackage = "github.com/kyleseneker/tinybpf/bpf"

// bpfPackageMapDef is the bpf package's MapDef type as LLVM IR names it.
const bpfPackageMapDef = `%"` + bpfPackage + `.MapDef"`

// bpfPackageMapPrefix starts the name LLVM IR gives an instance of the bpf package's generic Map type, such as
// %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]".
const bpfPackageMapPrefix = `%"` + bpfPackage + `.Map[`

// bpfPackageProgArray is the bpf package's ProgArray type as LLVM IR names it.
const bpfPackageProgArray = `%"` + bpfPackage + `.ProgArray"`

// bpfPackageMapOfMapsPrefix starts the name LLVM IR gives an instance of the bpf package's generic MapOfMaps type, such
// as %"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]]".
const bpfPackageMapOfMapsPrefix = `%"` + bpfPackage + `.MapOfMaps[`

// isMapType reports whether t, an LLVM type, is a map's: the bpf package's MapDef or ProgArray, or an instance of its
// Map or MapOfMaps. A type that only holds maps, such as an array of them, is not.
func isMapType(t string) bool {
	return t == bpfPackageMapDef || t == bpfPackageProgArray || isGenericInstance(t, bpfPackageMapPrefix) ||
		isGenericInstance(t, bpfPackageMapOfMapsPrefix)
}

// isGenericInstance reports whether t, an LLVM type, is an instance of the generic type whose name starts with
// prefix, such as %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]" for bpfPackageMapPrefix.
func isGenericInstance(t, prefix string) bool {
	return strings.HasPrefix(t, prefix) && strings.HasSuffix(t, `]"`)
}

// The LLVM intrinsics that set and copy memory, and their declarations.
const (
	memsetIntrinsicName  = "llvm.memset.p0.i64"
	memsetDecl           = "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)"
	memcpyIntrinsicName  = "llvm.memcpy.p0.p0.i64"
	memcpyDecl           = "declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)"
	memmoveIntrinsicName = "llvm.memmove.p0.p0.i64"
	memmoveDecl          = "declare void @llvm.memmove.p0.p0.i64(ptr, ptr, i64, i1)"
)

// findSSADef returns the instruction in blocks that defines ssaName, or nil.
func findSSADef(blocks []*ir.BasicBlock, ssaName string) *ir.Instruction {
	for _, block := range blocks {
		for _, inst := range block.Instructions {
			if inst.SSAName == ssaName {
				return inst
			}
		}
	}
	return nil
}

// sliceBacking returns the global that backs the slice in field i of g's struct initializer, and the slice's length,
// or nil and 0 for a nil slice. globals holds the module's globals by name.
func sliceBacking(g *ir.Global, i int, globals map[string]*ir.Global) (*ir.Global, int, error) {
	init := strings.TrimSpace(g.Initializer)
	if isZeroInitializer(init) {
		return nil, 0, nil
	}
	if !strings.HasPrefix(init, "{") || !strings.HasSuffix(init, "}") {
		return nil, 0, errors.New("its initializer is not a struct constant")
	}
	fields := ir.SplitOperands(init[1 : len(init)-1])
	if i >= len(fields) {
		return nil, 0, fmt.Errorf("its initializer has %d fields, not %d", len(fields), i+1)
	}
	val := ir.ParseOperand(fields[i]).Value
	if isZeroInitializer(val) {
		return nil, 0, nil
	}
	parts := ir.SplitOperands(strings.TrimSuffix(strings.TrimPrefix(val, "{"), "}"))
	if len(parts) != 3 {
		return nil, 0, fmt.Errorf("field %d is not a slice constant", i)
	}
	ref := strings.TrimSpace(strings.TrimPrefix(parts[0], "ptr"))
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(parts[1], "i64")))
	if err != nil {
		return nil, 0, fmt.Errorf("field %d has no constant length", i)
	}
	if n == 0 {
		return nil, 0, nil
	}
	backing := globals[ir.RefName(ref)]
	if backing == nil {
		return nil, 0, fmt.Errorf("field %d's elements are not a global", i)
	}
	return backing, n, nil
}

// pointerWords returns the pointers that val, a constant of type typ made of pointers, holds in order: the symbol each
// points to, such as @f, or null.
func pointerWords(typ, val string) ([]string, error) {
	t, err := ir.ParseType(typ)
	if err != nil {
		return nil, err
	}
	val = strings.TrimSpace(val)
	switch {
	case isZeroInitializer(val):
		return zeroPointerWords(t)
	case t.Kind == ir.PointerType && strings.HasPrefix(val, "@"):
		return []string{val}, nil
	case t.Kind == ir.PointerType:
		return nil, errors.New("an element is not a pointer to a symbol")
	case t.Kind == ir.ArrayType:
		return aggregatePointerWords(val, "[", "]")
	case t.Kind == ir.StructType && t.Packed:
		return aggregatePointerWords(val, "<{", "}>")
	case t.Kind == ir.StructType:
		return aggregatePointerWords(val, "{", "}")
	}
	return nil, fmt.Errorf("%s is not a pointer", t)
}

// zeroPointerWords returns the pointers a zero value of t, a type made of pointers, holds: a null for each.
func zeroPointerWords(t *ir.Type) ([]string, error) {
	switch t.Kind {
	case ir.PointerType:
		return []string{"null"}, nil
	case ir.ArrayType:
		one, err := zeroPointerWords(t.Elem)
		if err != nil {
			return nil, err
		}
		return slices.Repeat(one, t.Len), nil
	case ir.StructType:
		var words []string
		for _, f := range t.Fields {
			w, err := zeroPointerWords(f)
			if err != nil {
				return nil, err
			}
			words = append(words, w...)
		}
		return words, nil
	}
	return nil, fmt.Errorf("%s is not a pointer", t)
}

// aggregatePointerWords returns the pointers of val, an array or struct constant between open and closing, whose
// elements are typed values.
func aggregatePointerWords(val, open, closing string) ([]string, error) {
	if !strings.HasPrefix(val, open) || !strings.HasSuffix(val, closing) {
		return nil, errors.New("an element is not a constant")
	}
	var words []string
	for _, elem := range ir.SplitOperands(val[len(open) : len(val)-len(closing)]) {
		op := ir.ParseOperand(elem)
		w, err := pointerWords(op.Type, op.Value)
		if err != nil {
			return nil, err
		}
		words = append(words, w...)
	}
	return words, nil
}

// isZeroInitializer reports whether a global's initializer is a zero value, which llc places in .bss.
func isZeroInitializer(init string) bool {
	return zeroInitializers[strings.TrimSpace(init)]
}

// constantString returns the bytes of g, a constant that holds a string, as TinyGo keeps one. It reports whether g, which
// may be nil, is one.
func constantString(g *ir.Global) (string, bool) {
	if g == nil || !strings.Contains(g.Linkage, "constant") {
		return "", false
	}
	text, ok := strings.CutPrefix(g.Initializer, `c"`)
	if !ok {
		return "", false
	}
	return unescapeLLVMString(strings.TrimSuffix(text, `"`)), true
}

// buildModuleIdentRefs returns, for the name of each global and function, the indices of m's entries that refer to it.
func buildModuleIdentRefs(m *ir.Module) map[string][]int {
	refs := make(map[string][]int)
	for i := range m.Entries {
		for _, name := range ir.GlobalRefs(m.EntryText(i)) {
			refs[name] = append(refs[name], i)
		}
	}
	return refs
}

// zeroInitializers are the initializers of a zero value of a scalar type, or of any type.
var zeroInitializers = map[string]bool{
	"zeroinitializer": true, "0": true, "null": true, "false": true, "undef": true, "poison": true,
	"0.0": true, "0.000000e+00": true,
}

// identReferencedElsewhere reports whether name appears in any entry other than defIdx.
func identReferencedElsewhere(refs map[string][]int, name string, defIdx int) bool {
	for _, idx := range refs[name] {
		if idx != defIdx {
			return true
		}
	}
	return false
}

// functionUsers returns the functions of m that refer to each symbol, by its name.
func functionUsers(m *ir.Module) map[string]map[*ir.Function]bool {
	users := make(map[string]map[*ir.Function]bool)
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				for _, name := range append(ir.GlobalRefs(strings.Join(inst.Values(), " ")), inst.CalleeName()) {
					if users[name] == nil {
						users[name] = make(map[*ir.Function]bool)
					}
					users[name][fn] = true
				}
			}
		}
	}
	return users
}
