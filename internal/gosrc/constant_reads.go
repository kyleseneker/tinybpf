package gosrc

import (
	"cmp"
	"go/token"
	"go/types"
	"maps"
	"slices"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// ConstantRead is a field access of a struct at an address the compiler knows: that of a package's variable, or one
// computed from it, through any variables and conversions. TinyGo compiles it to a constant, which leaves its IR no
// trace of the access.
type ConstantRead struct {
	Struct types.Type     // the struct's type
	Var    *types.Var     // the variable
	Pos    token.Position // the field's name
}

// constantReads returns the field accesses at constant addresses in the functions of those of the packages, roots and
// all they import, that build is true for, by position. It finds them in the form of the program that TinyGo compiles,
// which has the instances of a generic function but not the function, and not in the function that initializes a package's
// variables, whose accesses are the fields a literal gives.
func constantReads(roots []*packages.Package, build func(*packages.Package) bool) []ConstantRead {
	prog, _ := ssautil.AllPackages(roots, ssa.BareInits|ssa.InstantiateGenerics)
	packages.Visit(roots, nil, func(pkg *packages.Package) {
		if p := prog.Package(pkg.Types); p != nil && build(pkg) {
			p.Build()
		}
	})
	reads := make(map[ConstantRead]bool) // each once, however many instances of a generic function make it
	known := make(origins)
	for fn := range ssautil.AllFunctions(prog) {
		if fn.Pkg != nil && fn == fn.Pkg.Func("init") || fn.TypeParams().Len() != len(fn.TypeArgs()) {
			continue
		}
		for _, block := range fn.Blocks {
			for _, inst := range block.Instrs {
				access, ok := inst.(*ssa.FieldAddr)
				if !ok || !isUsed(access) {
					continue
				}
				if g := known.of(access.X).v; g != nil {
					v, _ := g.Object().(*types.Var)
					reads[ConstantRead{pointeeOf(access.X.Type()), v, prog.Fset.Position(access.Pos())}] = true
				}
			}
		}
	}
	return slices.SortedFunc(maps.Keys(reads), func(a, b ConstantRead) int {
		return cmp.Or(cmp.Compare(a.Pos.Filename, b.Pos.Filename), a.Pos.Offset-b.Pos.Offset)
	})
}

// isUsed reports whether a program uses v, or what is at the address v or a part of it, for more than the size of its
// type: unsafe.Sizeof reads nothing, though in a generic function it is a call that takes the value.
func isUsed(v ssa.Value) bool {
	return slices.ContainsFunc(*v.Referrers(), func(by ssa.Instruction) bool {
		switch by := by.(type) {
		case *ssa.Call:
			return !isSize(by)
		case *ssa.IndexAddr:
			return by.Index == v || isUsed(by) // the program checks an index
		case *ssa.FieldAddr, *ssa.UnOp:
			return isUsed(by.(ssa.Value))
		}
		return true
	})
}

// isSize reports whether call is one of unsafe.Sizeof or unsafe.Alignof, whose result depends on its argument's type only.
func isSize(call *ssa.Call) bool {
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	return ok && (builtin.Name() == "Alignof" || builtin.Name() == "Sizeof")
}

// origins is what the compiler knows of values, each worked out once.
type origins map[ssa.Value]origin

// origin is whether the compiler knows a value, one that is computed from constants and addresses of variables only, and
// the first of those variables.
type origin struct {
	known bool
	v     *ssa.Global
}

// of returns v's origin. TinyGo folds an operation on values it knows, but not a choice between two of them, an index of a
// string or an array, which it loads from memory, or one that makes a string or a slice, which its runtime does.
func (o origins) of(v ssa.Value) origin {
	if from, ok := o[v]; ok {
		return from
	}
	var from origin
	switch v := v.(type) {
	case *ssa.Const, *ssa.Builtin:
		from.known = true
	case *ssa.Global:
		from = origin{true, v}
	case *ssa.UnOp:
		if v.Op != token.MUL && v.Op != token.ARROW { // which load what v.X points to, or a channel holds
			from = o.of(v.X)
		}
	case *ssa.BinOp, *ssa.Convert:
		if !isStringOrSlice(v.Type()) {
			from = o.ofAll(v.(ssa.Instruction).Operands(nil))
		}
	case *ssa.Call:
		from = o.ofCall(v)
	case *ssa.TypeAssert:
		if !v.CommaOk { // which chooses between the value and a zero
			from = o.of(v.X)
		}
	case *ssa.ChangeInterface, *ssa.ChangeType, *ssa.Field, *ssa.FieldAddr, *ssa.IndexAddr, *ssa.MakeInterface, *ssa.Slice,
		*ssa.SliceToArrayPointer:
		from = o.ofAll(v.(ssa.Instruction).Operands(nil))
	}
	o[v] = from
	return from
}

// ofCall returns the origin of call's result. TinyGo folds those of some builtins, and calls LLVM's functions for min and
// max, and its runtime for others.
func (o origins) ofCall(call *ssa.Call) origin {
	if isSize(call) {
		return origin{known: true}
	}
	if builtin, ok := call.Call.Value.(*ssa.Builtin); ok {
		switch builtin.Name() {
		case "Add", "Slice", "SliceData", "String", "StringData", "cap", "complex", "imag", "len", "real", "ssa:wrapnilchk":
			return o.ofAll(call.Operands(nil))
		}
	}
	return origin{}
}

// ofAll returns the origin of a value computed from operands, of which those that a slice expression leaves out are nil.
func (o origins) ofAll(operands []*ssa.Value) origin {
	all := origin{known: true}
	for _, operand := range operands {
		if *operand == nil {
			continue
		}
		from := o.of(*operand)
		if !from.known {
			return origin{}
		}
		all.v = cmp.Or(all.v, from.v)
	}
	return all
}

// isStringOrSlice reports whether t is the type of a string or a slice.
func isStringOrSlice(t types.Type) bool {
	basic, _ := t.Underlying().(*types.Basic)
	_, isSlice := t.Underlying().(*types.Slice)
	return isSlice || basic != nil && basic.Info()&types.IsString != 0
}
