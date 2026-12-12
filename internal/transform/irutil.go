package transform

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// isRuntimeFunc reports whether name belongs to TinyGo's runtime.
func isRuntimeFunc(name string) bool {
	if name == "main" || name == "__dynamic_loader" {
		return true
	}
	for _, prefix := range []string{"tinygo_", "runtime.", "internal/"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// isRuntimeFuncInModule reports whether fn, a function of m, is a TinyGo runtime function by symbol name or
// DISubprogram name.
func isRuntimeFuncInModule(m *ir.Module, fn *ir.Function) bool {
	if isRuntimeFunc(fn.Name) {
		return true
	}
	sp := subprogram(m, fn)
	return sp != nil && isRuntimeFunc(sp.Fields["name"])
}

// isRuntimeGlobal reports whether a global name belongs to the TinyGo runtime or standard library.
func isRuntimeGlobal(name string) bool {
	for _, prefix := range []string{"runtime.", "internal/", "reflect.", "llvm."} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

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

const (
	memsetIntrinsicName = "llvm.memset.p0.i64"
	memsetDecl          = "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)"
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
		return nil, 0, fmt.Errorf("its initializer %q is not a struct", init)
	}
	fields := ir.SplitOperands(init[1 : len(init)-1])
	if i >= len(fields) {
		return nil, 0, fmt.Errorf("its initializer has %d fields, not %d", len(fields), i+1)
	}
	_, val := ir.SplitTypedValue(fields[i])
	if isZeroInitializer(val) {
		return nil, 0, nil
	}
	parts := ir.SplitOperands(strings.TrimSuffix(strings.TrimPrefix(val, "{"), "}"))
	if len(parts) != 3 {
		return nil, 0, fmt.Errorf("field %d, %q, is not a slice", i, val)
	}
	ref := strings.TrimSpace(strings.TrimPrefix(parts[0], "ptr"))
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(parts[1], "i64")))
	if err != nil {
		return nil, 0, fmt.Errorf("field %d, %q, has no constant length", i, val)
	}
	if n == 0 {
		return nil, 0, nil
	}
	backing := globals[ir.RefName(ref)]
	if backing == nil {
		return nil, 0, fmt.Errorf("field %d's elements, %s, are not a global", i, ref)
	}
	return backing, n, nil
}

// pointerWords returns the pointers that val, a constant of type typ made of pointers, holds in order: the symbol each
// points to, such as @f, or null.
func pointerWords(typ, val string) ([]string, error) {
	typ, val = strings.TrimSpace(typ), strings.TrimSpace(val)
	zero := isZeroInitializer(val)
	switch {
	case typ == "ptr":
		if zero {
			return []string{"null"}, nil
		}
		if strings.HasPrefix(val, "@") {
			return []string{val}, nil
		}
		return nil, fmt.Errorf("%q is not a pointer to a symbol", val)
	case strings.HasPrefix(typ, "[") && strings.HasSuffix(typ, "]"):
		count, elemType, ok := strings.Cut(typ[1:len(typ)-1], " x ")
		n, err := strconv.Atoi(strings.TrimSpace(count))
		if !ok || err != nil {
			return nil, fmt.Errorf("%s is not an array type", typ)
		}
		if zero {
			return repeatPointerWords(elemType, n)
		}
		return aggregatePointerWords(val, "[", "]")
	case strings.HasPrefix(typ, "{") && strings.HasSuffix(typ, "}"):
		if !zero {
			return aggregatePointerWords(val, "{", "}")
		}
		var words []string
		for _, t := range ir.SplitOperands(typ[1 : len(typ)-1]) {
			w, err := pointerWords(t, "zeroinitializer")
			if err != nil {
				return nil, err
			}
			words = append(words, w...)
		}
		return words, nil
	default:
		return nil, fmt.Errorf("%s is not a pointer", typ)
	}
}

// repeatPointerWords returns the pointers of n zero values of type typ.
func repeatPointerWords(typ string, n int) ([]string, error) {
	one, err := pointerWords(typ, "zeroinitializer")
	if err != nil {
		return nil, err
	}
	words := make([]string, 0, n*len(one))
	for range n {
		words = append(words, one...)
	}
	return words, nil
}

// aggregatePointerWords returns the pointers of val, an array or struct constant between open and closing, whose
// elements are typed values.
func aggregatePointerWords(val, open, closing string) ([]string, error) {
	if !strings.HasPrefix(val, open) || !strings.HasSuffix(val, closing) {
		return nil, fmt.Errorf("%q is not an aggregate constant", val)
	}
	var words []string
	for _, elem := range ir.SplitOperands(val[len(open) : len(val)-len(closing)]) {
		w, err := pointerWords(ir.SplitTypedValue(elem))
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

// reLocalRef matches a reference to a local value, such as %0 or %"x y", quoted or bare.
var reLocalRef = regexp.MustCompile(`%(?:"[^"]*"|[-a-zA-Z$._0-9]+)`)

// identReferencedElsewhere reports whether name appears in any entry other than defIdx.
func identReferencedElsewhere(refs map[string][]int, name string, defIdx int) bool {
	for _, idx := range refs[name] {
		if idx != defIdx {
			return true
		}
	}
	return false
}

// phiIncoming returns the type of a phi whose operands are operands, such as "i64 [ %a, %entry ], [ 0, %loop ]", and
// the values it chooses between, and reports whether operands are a phi's.
func phiIncoming(operands string) (string, []string, bool) {
	typ, pairs := ir.SplitTypedValue(operands)
	var values []string
	for _, pair := range ir.SplitOperands(pairs) {
		inner, open := strings.CutPrefix(pair, "[")
		inner, closed := strings.CutSuffix(inner, "]")
		ops := ir.SplitOperands(inner)
		if !open || !closed || len(ops) != 2 {
			return "", nil, false
		}
		values = append(values, ops[0])
	}
	if len(values) == 0 {
		return "", nil, false
	}
	return typ, values, true
}
