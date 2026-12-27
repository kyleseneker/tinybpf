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

// globalFunctionsHint is the hint for a function the kernel cannot verify by itself.
const globalFunctionsHint = "the kernel verifies by itself a function that a program calls and //export makes global, " +
	"and an freplace program, which replaces one: it takes at most five integers and pointers, and returns an integer; " +
	"remove //export from a function to have it verified as part of the programs that call it"

// globalFunctionsModule describes each global function, one marked //export that a program calls, as the kernel must
// find it to verify it by itself, knowing only its parameters' types in BTF. Go code takes a program's context as an
// unsafe.Pointer or a pointer to a struct of its own, so each parameter given one gets the type of the context of the
// programs that reach the function, or, if they have no one type the kernel knows it by, the tag C's __arg_ctx gives
// it, which Linux 6.8 reads. A pointer to a bpfCore struct, which is kernel memory, gets the tag of C's
// __arg_trusted, which Linux 6.9 reads. It describes an freplace program, whose parameters are those of the global
// function it replaces, alike. It fails for a function the kernel would refuse. It also forgets what TinyGo inferred of
// the functions that reach a global one, as forgetInferred does.
func globalFunctionsModule(m *ir.Module) error {
	reaching, contexts := reachingFunctions(m), contextParams(m)
	noInline := noInlineAttrRefs(m)
	var errs []error
	for _, fn := range m.Functions {
		if isReplacement(fn) {
			if err := describeGlobalFunc(m, fn, "", nil); err != nil {
				errs = append(errs, fmt.Errorf("program %s cannot replace a function: %w%s", fn.Name, err, goLine(funcLoc(m, fn))))
			}
		}
		if !isGlobalFunc(fn) {
			continue
		}
		if err := describeGlobalFunc(m, fn, contextStruct(m, reaching[fn.Name]), contexts[fn]); err != nil {
			errs = append(errs, fmt.Errorf("function %s cannot be global: %w%s", fn.Name, err, goLine(funcLoc(m, fn))))
		}
		forgetInferred(fn, noInline)
		for _, caller := range reaching[fn.Name] {
			forgetInferred(caller, noInline)
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, globalFunctionsHint)
}

// reachingFunctions returns the functions of m that reach each global function, by its name: those that refer to it, and
// those that refer to them.
func reachingFunctions(m *ir.Module) map[string][]*ir.Function {
	users := functionUsers(m)
	reaching := make(map[string][]*ir.Function)
	for _, fn := range m.Functions {
		if !isGlobalFunc(fn) {
			continue
		}
		seen := make(map[*ir.Function]bool)
		for todo := []string{fn.Name}; len(todo) > 0; todo = todo[1:] {
			for user := range users[todo[0]] {
				if !seen[user] {
					seen[user] = true
					todo = append(todo, user.Name)
				}
			}
		}
		reaching[fn.Name] = slices.SortedFunc(maps.Keys(seen), func(a, b *ir.Function) int {
			return strings.Compare(a.Name, b.Name)
		})
	}
	return reaching
}

// contextParams returns, for each function of m a program gives its context to, itself or through other functions, the
// parameters that take it, by their index. A program takes its own as its first, and an freplace program, whose
// parameters are those of the function it replaces, as any that points to a context's struct.
func contextParams(m *ir.Module) map[*ir.Function]map[int]bool {
	funcs := m.FunctionsByName()
	params := make(map[*ir.Function]map[int]bool)
	var add func(fn *ir.Function, param int)
	add = func(fn *ir.Function, param int) {
		if params[fn][param] {
			return
		}
		if params[fn] == nil {
			params[fn] = make(map[int]bool)
		}
		params[fn][param] = true
		context, defs := ir.ParseOperand(fn.ParamList()[param]).Value, ssaDefs(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				callee := funcs[inst.CalleeName()]
				if callee == nil {
					continue
				}
				for i, arg := range inst.Call.Args {
					if slices.Contains(valueSources(arg.Value, defs), context) {
						add(callee, i)
					}
				}
			}
		}
	}
	for _, fn := range m.Functions {
		if !isProgram(fn) {
			continue
		}
		for i := range fn.ParamList() {
			if isReplacement(fn) && paramContext(m, fn, i) != "" || !isReplacement(fn) && i == 0 {
				add(fn, i)
			}
		}
	}
	return params
}

// programContext returns the name of the struct of the context of fn, a program of m: its type's, or, for an freplace
// program, that a parameter of it points to. It returns "" if there is none.
func programContext(m *ir.Module, fn *ir.Function) string {
	if !isReplacement(fn) {
		return progtype.Types[progtype.Of(fn.Section)].Context
	}
	for i := range fn.ParamList() {
		if name := paramContext(m, fn, i); name != "" {
			return name
		}
	}
	return ""
}

// paramContext returns the name of the program context's struct that parameter i of fn, a function of m, points to, or
// "" if it points to none that contextName knows.
func paramContext(m *ir.Module, fn *ir.Function, i int) string {
	sp := subprogram(m, fn)
	if sp == nil {
		return ""
	}
	types := prototype(m, sp)
	if i+1 >= len(types) {
		return ""
	}
	return contextName(pointerBase(m, m.Meta(types[i+1])))
}

// contextName returns the kernel's name of typ, a debug type or nil, if it is a program's context: a bpfCore struct or
// one of the bpf package's. Otherwise it returns "".
func contextName(typ *ir.MetadataNode) string {
	if typ == nil {
		return ""
	}
	name := kernelStructName(typ.Fields["name"])
	for _, t := range progtype.Types {
		if t.Context == name {
			return name
		}
	}
	return ""
}

// contextStruct returns the name of the struct of the context of the programs among fns, functions of m, or "" if they
// have different ones, or one of them has none.
func contextStruct(m *ir.Module, fns []*ir.Function) string {
	name, first := "", true
	for _, fn := range fns {
		if !isProgram(fn) {
			continue
		}
		ctx := programContext(m, fn)
		if ctx == "" || !first && ctx != name {
			return ""
		}
		name, first = ctx, false
	}
	return name
}

// contextType returns a reference to the debug type of m of the struct named name, a context's: that of the package's
// bpfCore struct for it, or, without one, a new one.
func contextType(m *ir.Module, name string) string {
	types := coreTypeMeta(m)
	for _, core := range slices.Sorted(maps.Keys(types)) {
		if kernelTypeName(ir.LocalName(core)) == name {
			return types[core].Ref()
		}
	}
	return m.AddMetadata(fmt.Sprintf("!DICompositeType(tag: DW_TAG_structure_type, name: %q, elements: !{})", name))
}

// describeGlobalFunc gives the prototype of fn, a global function of m or an freplace program, the parameter types and
// tags the kernel verifies it by, where context names the struct of its programs' context, or is "", and contexts holds
// the indexes of the parameters they give it to. It returns an error that says why the kernel would refuse fn, if it
// would.
func describeGlobalFunc(m *ir.Module, fn *ir.Function, context string, contexts map[int]bool) error {
	if err := checkIntegerResult(fn); err != nil {
		return err
	}
	sp := subprogram(m, fn)
	if sp == nil {
		return errors.New("it has no debug information")
	}
	if err := checkScalarParams(m, sp); err != nil {
		return err
	}
	vars := paramVariables(m, sp)
	types := slices.Clone(prototype(m, sp))
	for i := 1; i < len(types); i++ {
		typ := resolveTypedefs(m, m.Meta(types[i]))
		if typ.Kind == "DIBasicType" {
			continue
		}
		pointee := m.Meta(typ.Fields["baseType"])
		switch {
		case isReplacement(fn) && (pointee == nil || resolveTypedefs(m, pointee).Fields["tag"] != "DW_TAG_structure_type"):
			return fmt.Errorf("its parameter %s points to no struct, by which the kernel matches it to the function's",
				vars[i].Fields["name"])
		case pointee == nil || contexts[i-1]:
			types[i] = contextPointer(m, vars[i], context)
		case strings.HasPrefix(pointee.Fields["name"], bpfPackage+".Map"):
			return fmt.Errorf("its parameter %s is a map", vars[i].Fields["name"])
		case isCoreTypeName(pointee.Fields["name"]) && contextName(pointee) == "":
			tagParam(m, vars[i], "trusted")
		}
	}
	if n := len(types) - 1; n > maxBPFCallArgs {
		return fmt.Errorf("it has %d parameters", n)
	}
	sp.SetValue("type", m.AddMetadata(fmt.Sprintf("!DISubroutineType(types: !{%s})", strings.Join(types, ", "))))
	return nil
}

// checkIntegerResult returns an error if fn returns anything but an integer.
func checkIntegerResult(fn *ir.Function) error {
	switch ret := strings.TrimSpace(fn.RetType); {
	case ret == "void":
		return errors.New("it returns nothing")
	case ret == "ptr":
		return errors.New("it returns a pointer")
	case isAggregateType(ret):
		return errors.New("it returns a struct or several values")
	case intBits(ret) == 0:
		return errors.New("it returns a floating-point number")
	}
	return nil
}

// contextPointer returns a reference to the debug type that v, the variable of m that describes a parameter given the
// programs' context, has for the kernel: a pointer to the struct context names, or, if it is "", an untyped one, for
// which it tags v.
func contextPointer(m *ir.Module, v *ir.MetadataNode, context string) string {
	target := "null"
	if context != "" {
		target = contextType(m, context)
	} else {
		tagParam(m, v, "ctx")
	}
	return m.AddMetadata(fmt.Sprintf("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64)", target))
}

// tagParam gives v, the variable of m that describes a parameter, the BTF declaration tag arg:<tag>, as C's
// __arg_<tag> does.
func tagParam(m *ir.Module, v *ir.MetadataNode, tag string) {
	v.SetValue("annotations", m.AddMetadata(fmt.Sprintf("!{%s}",
		m.AddMetadata(fmt.Sprintf(`!{!"btf_decl_tag", !"arg:%s"}`, tag)))))
}

// forgetInferred removes what TinyGo inferred of fn from its body, such as memory(none) for a function that calls only
// functions that touch no memory, or readnone for a parameter none of them reads. It does not hold of a global
// function, which the verifier takes to do anything with its arguments, and which an freplace program can replace, nor
// of a function that reaches one: opt would drop a call whose result is unused, and the writes of what it is passed.
// It keeps noinline, which refs, noInlineAttrRefs', holds the groups of.
func forgetInferred(fn *ir.Function, refs map[string]bool) {
	noInline := isNoInline(fn, refs)
	fn.RetAttrs, fn.Attrs = "", "nounwind"
	if noInline {
		fn.Attrs += " noinline"
	}
	params := fn.ParamList()
	for i, p := range params {
		op := ir.ParseOperand(p)
		op.Attrs = ""
		params[i] = op.String()
	}
	fn.Params = strings.Join(params, ", ")
}
