package transform

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/progtype"
)

// globalFunctionsHint is the hint for a function the kernel cannot verify by itself.
const globalFunctionsHint = "a program calls the function, and //export makes it global: the kernel verifies it by " +
	"itself, given at most five integers and pointers, and it returns an integer; remove //export to have it verified " +
	"as part of the programs that call it"

// globalFunctionsModule describes each global function, one marked //export that a program calls, as the kernel must
// find it to verify it by itself, knowing only its parameters' types in BTF. Go code takes a program's context as an
// unsafe.Pointer or a pointer to a struct of its own, so each parameter given one gets the type of the context of the
// programs that reach the function, or, if they have no one type the kernel knows it by, the tag C's __arg_ctx gives
// it, which Linux 6.8 reads. A pointer to a bpfCore struct, which is kernel memory, gets the tag of C's
// __arg_trusted, which Linux 6.9 reads. It fails for a function the kernel would refuse. It also forgets what TinyGo
// inferred of the functions that reach a global one, as forgetInferred does.
func globalFunctionsModule(m *ir.Module) error {
	reaching, contexts := reachingFunctions(m), contextParams(m)
	noInline := noInlineAttrRefs(m)
	var errs []error
	for _, fn := range m.Functions {
		if !isGlobalFunc(fn) {
			continue
		}
		if err := describeGlobalFunc(m, fn, contextStruct(reaching[fn.Name]), contexts[fn]); err != nil {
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
// parameters that take it, by their index. A program takes its own as its first.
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
		if isProgram(fn) && len(fn.ParamList()) > 0 {
			add(fn, 0)
		}
	}
	return params
}

// contextStruct returns the name of the struct of the context of the programs among fns, or "" if they have different
// ones, or one of them has none.
func contextStruct(fns []*ir.Function) string {
	name, first := "", true
	for _, fn := range fns {
		if !isProgram(fn) {
			continue
		}
		ctx := progtype.Contexts[progtype.Of(fn.Section)]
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

// describeGlobalFunc gives the prototype of fn, a global function of m, the parameter types and tags the kernel
// verifies it by, where context names the struct of its programs' context, or is "", and contexts holds the indexes of
// the parameters they give it to. It returns an error that says why the kernel would refuse fn, if it would.
func describeGlobalFunc(m *ir.Module, fn *ir.Function, context string, contexts map[int]bool) error {
	switch ret := strings.TrimSpace(fn.RetType); {
	case ret == "void":
		return errors.New("it returns nothing")
	case ret == "ptr":
		return errors.New("it returns a pointer")
	case isAggregateType(ret):
		return errors.New("it returns a struct or several values")
	}
	sp := subprogram(m, fn)
	if sp == nil {
		return errors.New("it has no debug information")
	}
	vars := paramVariables(m, sp)
	prototype, _ := m.Tuple(m.Meta(sp.Fields["type"]).Fields["types"])
	types := slices.Clone(prototype) // the result's type, then each parameter's
	for i := 1; i < len(types); i++ {
		typ := resolveTypedefs(m, m.Meta(types[i]))
		if typ.Kind == "DIBasicType" {
			continue
		}
		if typ.Fields["tag"] != "DW_TAG_pointer_type" {
			return fmt.Errorf("its parameter %s is %s, not an integer or a pointer", vars[i].Fields["name"],
				describeType(m, types[i]))
		}
		pointee := m.Meta(typ.Fields["baseType"])
		switch {
		case pointee == nil || contexts[i-1]:
			target := "null"
			if context != "" {
				target = contextType(m, context)
			} else {
				tagParam(m, vars[i], "ctx")
			}
			types[i] = m.AddMetadata(fmt.Sprintf("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64)", target))
		case strings.HasPrefix(pointee.Fields["name"], bpfPackage+".Map"):
			return fmt.Errorf("its parameter %s is a map", vars[i].Fields["name"])
		case isCoreTypeName(pointee.Fields["name"]):
			tagParam(m, vars[i], "trusted")
		}
	}
	if n := len(types) - 1; n > maxBPFCallArgs {
		return fmt.Errorf("it has %d parameters", n)
	}
	sp.SetValue("type", m.AddMetadata(fmt.Sprintf("!DISubroutineType(types: !{%s})", strings.Join(types, ", "))))
	return nil
}

// paramVariables returns the variables of m that describe the parameters of the function whose DISubprogram is sp, by
// their number, from 1. func-btf gives each parameter one.
func paramVariables(m *ir.Module, sp *ir.MetadataNode) map[int]*ir.MetadataNode {
	vars := make(map[int]*ir.MetadataNode)
	retained, _ := m.Tuple(sp.Fields["retainedNodes"])
	for _, ref := range retained {
		if v := m.Meta(ref); v != nil && v.Kind == "DILocalVariable" {
			if arg, err := strconv.Atoi(v.Fields["arg"]); err == nil {
				vars[arg] = v
			}
		}
	}
	return vars
}

// describeType describes the type of m that ref refers to, one that is no integer or pointer, for an error, as "a
// stat", "an array", or "a function", which TinyGo gives no name.
func describeType(m *ir.Module, ref string) string {
	typ := m.Meta(ref)
	switch {
	case typ.Fields["name"] != "":
		return "a " + sourceTypeName(typ.Fields["name"])
	case typ.Fields["tag"] == "DW_TAG_array_type":
		return "an array"
	}
	return "a function"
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
