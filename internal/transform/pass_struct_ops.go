package transform

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// structOpsSection is the section of struct_ops maps that are attached through a BPF link, as libbpf's
// SEC(".struct_ops.link") places them; cilium/ebpf loads no other kind.
const structOpsSection = ".struct_ops.link"

// structOpsCallee is the function a program's main calls to declare a struct_ops map.
var structOpsCallee = ir.QuoteIdent(bpfPackage + ".StructOps")

// structOpsModule places each variable whose address is passed to bpf.StructOps in the .struct_ops.link section,
// and removes the calls. TinyGo emits a package-level variable only if code takes its address, which no BPF program
// does for a struct_ops map, so main, which tinybpf discards, declares it with the call. The variable's debug type
// is pointed past its typedef to the struct, which libbpf and cilium/ebpf match with the kernel's by name.
func structOpsModule(m *ir.Module) error {
	globals := make(map[string]*ir.Global, len(m.Globals))
	for _, g := range m.Globals {
		globals["@"+ir.QuoteIdent(g.Name)] = g
	}
	metaByID := metadataByID(m)
	var errs []error
	var opsVars []*ir.Global
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			kept := block.Instructions[:0]
			for _, inst := range block.Instructions {
				if inst.Kind != ir.InstCall || inst.Call == nil || inst.Call.Callee != "@"+structOpsCallee {
					kept = append(kept, inst)
					continue
				}
				fn.Modified = true
				var g *ir.Global
				if fields := strings.Fields(firstCommaArg(inst.Call.Args)); len(fields) == 2 && fields[0] == "ptr" {
					g = globals[fields[1]]
				}
				if g == nil {
					errs = append(errs, fmt.Errorf("%s: bpf.StructOps takes the address of a package-level variable, got %q",
						fn.Name, strings.TrimSpace(inst.Call.Args)))
					continue
				}
				g.Section = structOpsSection
				g.Modified = true
				if err := pointVarAtStruct(g, metaByID); err != nil {
					errs = append(errs, fmt.Errorf("struct_ops variable %s: %w", g.Name, err))
					continue
				}
				opsVars = append(opsVars, g)
			}
			block.Instructions = kept
		}
	}
	var renames []symbolRename
	for _, g := range opsVars {
		r, err := lowerStructOpsFuncs(m, g, metaByID)
		if err != nil {
			errs = append(errs, fmt.Errorf("struct_ops variable %s: %w", g.Name, err))
		}
		renames = append(renames, r...)
	}
	applyRenames(m, renames)
	return diag.WrapErrors(diag.StageTransform, "struct-ops", errs,
		"pass bpf.StructOps the address of a package-level variable of a bpfCore struct type")
}

// reFuncValue matches TinyGo's value of a function field, its closure context and its function, capturing the function.
var reFuncValue = regexp.MustCompile(`^\{\s*ptr \S+,\s*ptr (@\S+?)\s*\}$`)

// reContextRef matches a reference to TinyGo's closure context parameter.
var reContextRef = regexp.MustCompile(`%context\b`)

// lowerStructOpsFuncs gives each function member of struct_ops variable g one pointer, to the function, as a C
// struct_ops variable has, in place of TinyGo's closure context and function, and makes each function a struct_ops
// program. It returns the renames of the functions' symbols, which drop the main. prefix.
func lowerStructOpsFuncs(m *ir.Module, g *ir.Global, metaByID map[int]*ir.MetadataNode) ([]symbolRename, error) {
	gv, err := globalVarDI(g, metaByID)
	if err != nil || gv == nil {
		return nil, err
	}
	comp := metaByID[parseMetaID(gv.Fields["type"])]
	members := structMembers(comp, metaByID)
	if isFuncFree(members, metaByID) {
		return nil, nil
	}
	init := strings.TrimSpace(g.Initializer)
	if !strings.HasPrefix(init, "{") || !strings.HasSuffix(init, "}") {
		return nil, fmt.Errorf("its initializer %q is not a struct", init)
	}
	elems := splitAggregate(init[1 : len(init)-1])
	if len(elems) != len(members) {
		return nil, fmt.Errorf("its initializer has %d fields and its type %d", len(elems), len(members))
	}

	funcs := make(map[string]*ir.Function, len(m.Functions))
	for _, fn := range m.Functions {
		funcs["@"+ir.QuoteIdent(fn.Name)] = fn
	}
	next := findMaxMetaIDFromModule(m) + 1
	types := make([]string, len(elems))
	var renames []symbolRename
	for i, elem := range elems {
		typ, val := splitTypedValue(elem)
		types[i] = typ
		if !isFuncMember(members[i], metaByID) {
			continue
		}
		types[i] = "ptr"
		lowered, rename, err := lowerFuncMember(m, members[i], val, funcs, metaByID, &next)
		if err != nil {
			return nil, err
		}
		elems[i] = lowered
		if rename != nil {
			renames = append(renames, *rename)
		}
	}
	g.Type = "{ " + strings.Join(types, ", ") + " }"
	g.Initializer = "{ " + strings.Join(elems, ", ") + " }"
	g.Modified = true
	return renames, layOutMembers(comp, members)
}

// structMembers returns the members of struct type comp, in order.
func structMembers(comp *ir.MetadataNode, metaByID map[int]*ir.MetadataNode) []*ir.MetadataNode {
	var members []*ir.MetadataNode
	for _, id := range resolveMetaRefsFromAST(comp.Fields["elements"], metaByID) {
		if mn := metaByID[id]; mn != nil && mn.Fields["tag"] == "DW_TAG_member" {
			members = append(members, mn)
		}
	}
	return members
}

// lowerFuncMember returns the initializer of function member member, a pointer to the function of TinyGo value val
// or null, makes the function a struct_ops program, and gives the member the debug type of a pointer to the
// function's prototype, numbering new metadata from *next. It also returns the rename of the function's symbol.
func lowerFuncMember(
	m *ir.Module, member *ir.MetadataNode, val string,
	funcs map[string]*ir.Function, metaByID map[int]*ir.MetadataNode, next *int,
) (string, *symbolRename, error) {
	elem, subroutine := "ptr null", ""
	var rename *symbolRename
	if mat := reFuncValue.FindStringSubmatch(val); mat != nil {
		fn := funcs[mat[1]]
		if fn == nil {
			return "", nil, fmt.Errorf("member %s: %s is not a function defined in the program", member.Fields["name"], mat[1])
		}
		name, err := makeStructOpsProgram(fn, metaByID)
		if err != nil {
			return "", nil, err
		}
		rename = &symbolRename{oldRef: mat[1], newRef: "@" + name}
		elem = "ptr @" + name
		subroutine = subprogramType(fn, metaByID)
	} else if val != "zeroinitializer" {
		return "", nil, fmt.Errorf("member %s: %q is not a package-level function", member.Fields["name"], val)
	}
	if subroutine == "" {
		appendMetaEntryToModule(m, fmt.Sprintf("!%d = !DISubroutineType(types: !{null})", *next))
		subroutine = fmt.Sprintf("!%d", *next)
		*next++
	}
	appendMetaEntryToModule(m, fmt.Sprintf("!%d = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64, align: 64)",
		*next, subroutine))
	member.SetValue("baseType", fmt.Sprintf("!%d", *next))
	member.SetValue("size", "64")
	member.SetValue("align", "64")
	*next++
	return elem, rename, nil
}

// isFuncMember reports whether a struct member is a Go function, which TinyGo describes as an unnamed struct of
// its closure context and its function.
func isFuncMember(member *ir.MetadataNode, metaByID map[int]*ir.MetadataNode) bool {
	typ := metaByID[parseMetaID(member.Fields["baseType"])]
	if typ == nil || typ.Kind != "DICompositeType" || typ.Fields["name"] != "" {
		return false
	}
	var names []string
	for _, id := range resolveMetaRefsFromAST(typ.Fields["elements"], metaByID) {
		if mn := metaByID[id]; mn != nil {
			names = append(names, mn.Fields["name"])
		}
	}
	return len(names) == 2 && names[0] == "context" && names[1] == "fn"
}

// isFuncFree reports whether none of members is a function.
func isFuncFree(members []*ir.MetadataNode, metaByID map[int]*ir.MetadataNode) bool {
	for _, mn := range members {
		if isFuncMember(mn, metaByID) {
			return false
		}
	}
	return true
}

// makeStructOpsProgram makes fn a struct_ops program, in section struct_ops/<name>, and returns its name.
func makeStructOpsProgram(fn *ir.Function, metaByID map[int]*ir.MetadataNode) (string, error) {
	name, err := makeProgram(fn, metaByID)
	if err != nil {
		return "", err
	}
	fn.Section = "struct_ops/" + name
	return name, nil
}

// makeProgram makes fn, a function a variable holds as a value, a program, with the global linkage and the one
// context argument of a BPF program, as an exported function has, and returns its name: fn's without the main.
// prefix.
func makeProgram(fn *ir.Function, metaByID map[int]*ir.MetadataNode) (string, error) {
	name := strings.TrimPrefix(fn.Name, "main.")
	if !reIdentifier.MatchString(name) {
		return "", fmt.Errorf("%s is not a package-level function of package main", fn.Name)
	}
	ir.EnsureBlocks(fn)
	for _, linkage := range []string{"define internal ", "define private "} {
		fn.Raw = strings.Replace(fn.Raw, linkage, "define ", 1)
	}
	if params := fn.ParamList(); len(params) > 0 && isContextParam(params[len(params)-1]) {
		kept := strings.Join(params[:len(params)-1], ", ")
		fn.Raw = strings.Replace(fn.Raw, "("+fn.Params+")", "("+kept+")", 1)
		fn.Params = kept
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if reContextRef.MatchString(inst.Raw) {
					inst.Raw = reContextRef.ReplaceAllString(inst.Raw, "undef")
					inst.Modified = false
				}
			}
		}
	}
	if len(fn.ParamList()) != 1 {
		return "", fmt.Errorf("%s takes %d arguments; a program takes its context", fn.Name, len(fn.ParamList()))
	}
	fn.Name = name
	fn.Modified = true
	if sp := subprogram(fn, metaByID); sp != nil {
		sp.SetString("name", name)
		sp.SetString("linkageName", name)
	}
	return name, nil
}

// isContextParam reports whether param is TinyGo's closure context parameter, a ptr named %context, with any
// attributes, such as the readnone captures(none) TinyGo 0.45 adds.
func isContextParam(param string) bool {
	fields := strings.Fields(param)
	return len(fields) >= 2 && fields[0] == "ptr" && fields[len(fields)-1] == "%context"
}

// reIdentifier matches a Go identifier that is also a valid BPF program and BTF name.
var reIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// subprogram returns fn's DISubprogram, or nil without debug info.
func subprogram(fn *ir.Function, metaByID map[int]*ir.MetadataNode) *ir.MetadataNode {
	for _, ma := range fn.Metadata {
		if ma.Key == "dbg" {
			if sp := metaByID[parseMetaID(ma.Value)]; sp != nil && sp.Kind == "DISubprogram" {
				return sp
			}
		}
	}
	return nil
}

// subprogramType returns the reference to fn's DISubroutineType, or "" without debug info.
func subprogramType(fn *ir.Function, metaByID map[int]*ir.MetadataNode) string {
	if sp := subprogram(fn, metaByID); sp != nil {
		return sp.Fields["type"]
	}
	return ""
}

// layOutMembers sets the offsets of members, and the size of comp, as LLVM lays out the struct: each member at the
// next multiple of its alignment, and the struct padded to a multiple of its largest.
func layOutMembers(comp *ir.MetadataNode, members []*ir.MetadataNode) error {
	off, maxAlign := 0, 8
	for _, mn := range members {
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
	comp.SetValue("size", strconv.Itoa((off+maxAlign-1)/maxAlign*maxAlign))
	return nil
}

// splitAggregate splits the body of an aggregate constant at its top-level commas.
func splitAggregate(body string) []string {
	var elems []string
	depth, start, quoted := 0, 0, false
	for i := range len(body) {
		switch c := body[i]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{' || c == '[' || c == '<' || c == '(':
			depth++
		case c == '}' || c == ']' || c == '>' || c == ')':
			depth--
		case c == ',' && depth == 0:
			elems = append(elems, strings.TrimSpace(body[start:i]))
			start = i + 1
		}
	}
	if rest := strings.TrimSpace(body[start:]); rest != "" {
		elems = append(elems, rest)
	}
	return elems
}

// splitTypedValue splits an aggregate element such as "{ ptr, ptr } { ptr null, ptr @f }" into its type and value.
func splitTypedValue(elem string) (string, string) {
	end := strings.IndexByte(elem, ' ')
	if strings.HasPrefix(elem, `%"`) {
		// A quoted type name, such as %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]", holds spaces.
		if q := strings.IndexByte(elem[2:], '"'); q >= 0 {
			end = q + 3
		}
	} else if elem != "" && strings.ContainsRune("{[<", rune(elem[0])) {
		depth := 0
		for i := range len(elem) {
			switch elem[i] {
			case '{', '[', '<', '(':
				depth++
			case '}', ']', '>', ')':
				depth--
			}
			if depth == 0 {
				end = i + 1
				break
			}
		}
	}
	if end < 0 {
		return elem, ""
	}
	return strings.TrimSpace(elem[:end]), strings.TrimSpace(elem[end:])
}

// pointVarAtStruct sets the type of g's DIGlobalVariable to the struct its typedef names, as a C struct_ops variable
// has.
func pointVarAtStruct(g *ir.Global, metaByID map[int]*ir.MetadataNode) error {
	gv, err := globalVarDI(g, metaByID)
	if err != nil || gv == nil {
		return err
	}
	typ := metaByID[parseMetaID(gv.Fields["type"])]
	if typ != nil && typ.Kind == "DIDerivedType" && typ.Fields["tag"] == "DW_TAG_typedef" {
		typ = metaByID[parseMetaID(typ.Fields["baseType"])]
		if typ != nil {
			gv.SetValue("type", fmt.Sprintf("!%d", typ.ID))
		}
	}
	if typ == nil || typ.Kind != "DICompositeType" || typ.Fields["tag"] != "DW_TAG_structure_type" {
		return fmt.Errorf("its type is not a struct")
	}
	return nil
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
