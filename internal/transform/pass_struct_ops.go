package transform

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/progtype"
)

// structOpsSection is the section of struct_ops maps that are attached through a BPF link, as libbpf's
// SEC(".struct_ops.link") places them; cilium/ebpf loads no other kind.
const structOpsSection = ".struct_ops.link"

// structOpsCallee is the function a program's main calls to declare a struct_ops map.
const structOpsCallee = bpfPackage + ".StructOps"

// structOpsModule places each variable whose address is passed to bpf.StructOps in the .struct_ops.link section,
// and removes the calls. TinyGo emits a package-level variable only if code takes its address, which no BPF program
// does for a struct_ops map, so main, which tinybpf discards, declares it with the call. The variable's debug type
// is pointed past its typedef to the struct, which libbpf and cilium/ebpf match with the kernel's by name, and which
// variables of one type share. The functions the variables hold become programs, which it adds to programs, in the
// sections lowerStructOpsVar gives them from sections, the build's.
func structOpsModule(m *ir.Module, sections map[string]string, programs programSet) error {
	globals := m.GlobalsByName()
	var errs []error
	var types []*ir.MetadataNode // the variables' struct types, in order of their first variables
	varsOf := make(map[*ir.MetadataNode][]*ir.Global)
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			kept := block.Instructions[:0]
			for _, inst := range block.Instructions {
				if inst.Call == nil || inst.CalleeName() != structOpsCallee {
					kept = append(kept, inst)
					continue
				}
				var g *ir.Global
				if arg := inst.Call.Arg(0); arg.Type == "ptr" && strings.HasPrefix(arg.Value, "@") {
					g = globals[ir.RefName(arg.Value)]
				}
				if g == nil {
					errs = append(errs, fmt.Errorf("bpf.StructOps takes the address of a package-level variable%s",
						goLine(sourceLoc(m, inst))))
					continue
				}
				g.Section = structOpsSection
				comp, err := pointVarAtStruct(m, g)
				if err != nil {
					errs = append(errs, structOpsVarError(m, g, err))
					continue
				}
				if comp == nil || slices.Contains(varsOf[comp], g) {
					continue
				}
				if varsOf[comp] == nil {
					types = append(types, comp)
				}
				varsOf[comp] = append(varsOf[comp], g)
			}
			block.Instructions = kept
		}
	}
	var renames []symbolRename
	for _, comp := range types {
		r, lowerErrs := lowerStructOpsType(m, comp, varsOf[comp], sections, programs)
		renames = append(renames, r...)
		errs = append(errs, lowerErrs...)
	}
	errs = append(errs, applyRenames(m, renames, "program")...)
	return fail.WrapErrors(diag.StageTransform, errs,
		"pass bpf.StructOps the address of a package-level variable of a bpfCore struct type")
}

// structOpsVarError returns err, about struct_ops variable g of m, with the variable's name and Go line.
func structOpsVarError(m *ir.Module, g *ir.Global, err error) error {
	return fmt.Errorf("struct_ops variable %s: %w%s", g.Name, err, goLine(globalLoc(m, g)))
}

// funcValue returns the function that val, TinyGo's value of a function field, its closure context and its function,
// such as { ptr null, ptr @main.f }, refers to, or "" if val is no such value.
func funcValue(val string) string {
	inner, open := strings.CutPrefix(val, "{ ")
	inner, closed := strings.CutSuffix(inner, " }")
	ops := ir.SplitOperands(inner)
	if !open || !closed || len(ops) != 2 {
		return ""
	}
	ctx, fn := ir.ParseOperand(ops[0]), ir.ParseOperand(ops[1])
	if ctx.Type != "ptr" || ctx.Value == "" || fn.Type != "ptr" {
		return ""
	}
	return ir.RefName(fn.Value)
}

// lowerStructOpsType gives each function member of comp, the struct type of struct_ops variables vars, one pointer, to
// the function, as a C struct_ops type has, in place of TinyGo's closure context and function, in the type and in each
// variable. It returns the renames of the functions' symbols, and an error for each variable it can't lower.
func lowerStructOpsType(m *ir.Module, comp *ir.MetadataNode, vars []*ir.Global, sections map[string]string,
	programs programSet) ([]symbolRename, []error) {
	members := structMembers(m, comp)
	if isFuncFree(m, members) {
		return nil, nil
	}
	protos := make([]string, len(members))
	var renames []symbolRename
	var errs []error
	for _, g := range vars {
		r, err := lowerStructOpsVar(m, g, members, protos, sections, programs)
		if err != nil {
			errs = append(errs, structOpsVarError(m, g, err))
		}
		renames = append(renames, r...)
	}
	if err := setStructOpsMembers(m, comp, members, protos); err != nil {
		errs = append(errs, structOpsVarError(m, vars[0], err))
	}
	return renames, errs
}

// lowerStructOpsVar makes each function that struct_ops variable g holds a struct_ops program, which it adds to
// programs, and gives the variable a pointer to it in place of TinyGo's value. The program's section is
// struct_ops/<name>, or the struct_ops section that sections maps it to, such as struct_ops.s/<name> for a sleepable one.
// members are those of the variable's type, as TinyGo describes them, and lowerStructOpsVar sets the element of protos
// for each that holds a function to the function's debug type. It returns the renames of the functions' symbols, which
// drop the main. prefix.
func lowerStructOpsVar(m *ir.Module, g *ir.Global, members []*ir.MetadataNode, protos []string,
	sections map[string]string, programs programSet) ([]symbolRename, error) {
	init := strings.TrimSpace(g.Initializer)
	if !strings.HasPrefix(init, "{") || !strings.HasSuffix(init, "}") {
		return nil, errors.New("its initializer is not a struct constant")
	}
	elems := ir.SplitOperands(init[1 : len(init)-1])
	if len(elems) != len(members) {
		return nil, fmt.Errorf("its initializer has %d fields and its type %d", len(elems), len(members))
	}

	funcs := m.FunctionsByName()
	types := make([]string, len(elems))
	var renames []symbolRename
	for i, elem := range elems {
		op := ir.ParseOperand(elem)
		types[i] = op.Type
		if !isFuncMember(m, members[i]) {
			continue
		}
		types[i], elems[i] = "ptr", "ptr null"
		fn, err := memberFunc(members[i], op.Value, funcs)
		if err != nil {
			return nil, err
		}
		if fn == nil {
			continue
		}
		name, err := programs.add(fn)
		if err != nil {
			return nil, err
		}
		fn.Section = "struct_ops/" + name
		if progtype.IsStructOps(sections[name]) {
			fn.Section = sections[name]
		}
		renames = append(renames, symbolRename{old: fn.Name, new: name})
		elems[i] = "ptr " + ir.Ref(name)
		if sp := subprogram(m, fn); sp != nil {
			protos[i] = sp.Fields["type"]
		}
	}
	g.Type = "{ " + strings.Join(types, ", ") + " }"
	g.Initializer = "{ " + strings.Join(elems, ", ") + " }"
	return renames, nil
}

// structMembers returns the members of comp, a struct type of m, in order.
func structMembers(m *ir.Module, comp *ir.MetadataNode) []*ir.MetadataNode {
	var members []*ir.MetadataNode
	for _, mn := range elements(m, comp) {
		if mn.Fields["tag"] == "DW_TAG_member" {
			members = append(members, mn)
		}
	}
	return members
}

// memberFunc returns the function, one of funcs, that val, TinyGo's value of function member member, holds, or nil if
// it holds none.
func memberFunc(member *ir.MetadataNode, val string, funcs map[string]*ir.Function) (*ir.Function, error) {
	if val == "zeroinitializer" {
		return nil, nil
	}
	name := funcValue(val)
	if name == "" {
		return nil, fmt.Errorf("member %s does not hold a package-level function", member.Fields["name"])
	}
	if funcs[name] == nil {
		return nil, fmt.Errorf("member %s: %s is not a function defined in the program", member.Fields["name"], name)
	}
	return funcs[name], nil
}

// isFuncMember reports whether member, a struct member of m, is a Go function, which TinyGo describes as an unnamed
// struct of its closure context and its function, or as a typedef of one if its type has a name.
func isFuncMember(m *ir.Module, member *ir.MetadataNode) bool {
	typ := resolveTypedefs(m, m.Meta(member.Fields["baseType"]))
	if typ == nil || typ.Kind != "DICompositeType" || typ.Fields["name"] != "" {
		return false
	}
	var names []string
	for _, mn := range elements(m, typ) {
		names = append(names, mn.Fields["name"])
	}
	return len(names) == 2 && names[0] == "context" && names[1] == "fn"
}

// isFuncFree reports whether none of members, struct members of m, is a function.
func isFuncFree(m *ir.Module, members []*ir.MetadataNode) bool {
	for _, mn := range members {
		if isFuncMember(m, mn) {
			return false
		}
	}
	return true
}

// setStructOpsMembers gives comp, a struct type of m, its own copies of members, since LLVM makes one node of the
// members that structs have in common. Each function among them becomes a pointer to its element of protos, a
// function's debug type, or to a function without a prototype where that is empty. It sets the members' offsets, and
// the size of comp, as LLVM lays out the struct: each member at the next multiple of its alignment, and the struct
// padded to a multiple of its largest.
func setStructOpsMembers(m *ir.Module, comp *ir.MetadataNode, members []*ir.MetadataNode, protos []string) error {
	refs := make([]string, len(members))
	off, maxAlign := 0, 8
	for i, orig := range members {
		mn := m.CopyMetadata(orig)
		refs[i] = mn.Ref()
		if isFuncMember(m, orig) {
			proto := protos[i]
			if proto == "" {
				proto = m.AddMetadata("!DISubroutineType(types: !{null})")
			}
			mn.SetValue("baseType", m.AddMetadata(fmt.Sprintf(
				"!DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64, align: 64)", proto)))
			mn.SetValue("size", "64")
			mn.SetValue("align", "64")
		}
		size, err1 := strconv.Atoi(mn.Fields["size"])
		align, err2 := strconv.Atoi(mn.Fields["align"])
		if err1 != nil || err2 != nil || align <= 0 {
			return fmt.Errorf("member %s has no size and alignment", mn.Fields["name"])
		}
		off = (off + align - 1) / align * align
		if off == 0 {
			mn.DeleteField("offset")
		} else {
			mn.SetValue("offset", strconv.Itoa(off))
		}
		off += size
		maxAlign = max(maxAlign, align)
	}
	comp.SetValue("elements", m.AddMetadata("!{"+strings.Join(refs, ", ")+"}"))
	comp.SetValue("size", strconv.Itoa((off+maxAlign-1)/maxAlign*maxAlign))
	return nil
}

// pointVarAtStruct sets the type of the DIGlobalVariable of g, a global of m, to the struct its typedef names, as a C
// struct_ops variable has, and returns the struct, or nil without debug info.
func pointVarAtStruct(m *ir.Module, g *ir.Global) (*ir.MetadataNode, error) {
	gv, err := globalVar(m, g)
	if err != nil || gv == nil {
		return nil, err
	}
	typ := m.Meta(gv.Fields["type"])
	if typ != nil && typ.Kind == "DIDerivedType" && typ.Fields["tag"] == "DW_TAG_typedef" {
		typ = typedefStruct(m, typ)
		if typ != nil {
			gv.SetValue("type", typ.Ref())
		}
	}
	if typ == nil || typ.Kind != "DICompositeType" || typ.Fields["tag"] != "DW_TAG_structure_type" {
		return nil, errors.New("its type is not a struct")
	}
	return typ, nil
}

// hasStructOps reports whether m declares a struct_ops map, which an object can hold without any program.
func hasStructOps(m *ir.Module) bool {
	for _, g := range m.Globals {
		if g.Section == structOpsSection {
			return true
		}
	}
	return false
}
