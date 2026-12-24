package testutil

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// Golden checks that got is the content of the file golden or, with UPDATE set in the environment, writes it there.
func Golden(tb testing.TB, golden, got string) {
	tb.Helper()
	if os.Getenv("UPDATE") != "" {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			tb.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		tb.Fatalf("%v; the test writes it with UPDATE=1", err)
	}
	if got != string(want) {
		tb.Errorf("%s is out of date, which the test rewrites with UPDATE=1:\n%s", golden, LineDiff(string(want), got))
	}
}

// reLocalID matches the object's BTF type ID in a CO-RE relocation's description, which any change to the object's
// types, or to the order LLVM gives them, renumbers.
var reLocalID = regexp.MustCompile(`, local_id=\d+`)

// Manifest describes what spec holds, as testdata records it for each example and the kitchen sink: its programs'
// license; each program's section and type, the helpers, kfuncs, and functions it calls, the maps and kernel symbols it
// uses, and its CO-RE relocations; each global function's prototype and its parameters' tags; each map's type, key and
// value with their BTF types, maximum entries, flags, pinning, inner map, and contents; each variable's section, size,
// and type; and each extern's section and type.
func Manifest(spec *ebpf.CollectionSpec) string {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		if b.Len() == 0 {
			fmt.Fprintf(&b, "license %s\n", spec.Programs[name].License)
		}
		writeProgramSpec(&b, name, spec.Programs[name])
	}
	writeGlobalFuncs(&b, spec)
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		fmt.Fprintf(&b, "map %s\n", name)
		writeMapSpec(&b, spec.Maps[name], "\t")
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Variables)) {
		v := spec.Variables[name]
		fmt.Fprintf(&b, "variable %s\n\tsection %s\n\tsize %d\n\ttype %v\n", name, v.SectionName, v.Size(), v.Type.Type)
	}
	writeExterns(&b, spec.Types)
	return b.String()
}

// writeGlobalFuncs writes to b the manifest lines of each function of spec that its BTF says is global and that is no
// program, sorted by name: what the kernel verifies it by, its prototype, as C writes it, and its parameters' tags.
func writeGlobalFuncs(b *strings.Builder, spec *ebpf.CollectionSpec) {
	if spec.Types == nil {
		return
	}
	var lines []string
	for typ, err := range spec.Types.All() {
		fn, ok := typ.(*btf.Func)
		if err != nil || !ok || fn.Linkage != btf.GlobalFunc || spec.Programs[fn.Name] != nil {
			continue
		}
		line := fmt.Sprintf("function %s\n\ttype %s\n", fn.Name, cType(fn.Type))
		for i, tags := range fn.ParamTags {
			if len(tags) > 0 {
				line += fmt.Sprintf("\tparameter %d %s\n", i+1, strings.Join(tags, " "))
			}
		}
		lines = append(lines, line)
	}
	slices.Sort(lines)
	for _, l := range lines {
		b.WriteString(l)
	}
}

// writeExterns writes to b the manifest lines of each variable and kfunc that types, an object's BTF, declares in
// .kconfig or .ksyms, which loaders resolve, sorted by name: a kfunc's type is its prototype, as C writes it.
func writeExterns(b *strings.Builder, types *btf.Spec) {
	if types == nil {
		return
	}
	var lines []string
	for _, section := range []string{".kconfig", ".ksyms"} {
		var ds *btf.Datasec
		if types.TypeByName(section, &ds) != nil {
			continue
		}
		for _, vs := range ds.Vars {
			switch v := vs.Type.(type) {
			case *btf.Var:
				lines = append(lines, fmt.Sprintf("extern %s\n\tsection %s\n\ttype %v\n", v.Name, section, v.Type))
			case *btf.Func:
				lines = append(lines, fmt.Sprintf("extern %s\n\tsection %s\n\ttype %s\n", v.Name, section, cType(v.Type)))
			}
		}
	}
	slices.Sort(lines)
	for _, l := range lines {
		b.WriteString(l)
	}
}

// cType returns t as C writes a type, with what a loader matches a kfunc's prototype by: a pointer's target, a
// struct's or union's kind, and an integer's name, past typedefs and qualifiers, which it skips. An anonymous struct,
// as TinyGo describes a Go struct, is struct {...}.
func cType(t btf.Type) string {
	switch t := btf.UnderlyingType(t).(type) {
	case *btf.Void:
		return "void"
	case *btf.Pointer:
		target := cType(t.Target)
		if strings.HasSuffix(target, "*") {
			return target + "*"
		}
		return target + " *"
	case *btf.Struct:
		return "struct " + cmp.Or(t.Name, "{...}")
	case *btf.Union:
		return "union " + cmp.Or(t.Name, "{...}")
	case *btf.FuncProto:
		params := make([]string, len(t.Params))
		for i, p := range t.Params {
			params[i] = cType(p.Type)
		}
		if len(params) == 0 {
			params = []string{"void"}
		}
		ret := cType(t.Return)
		if !strings.HasSuffix(ret, "*") {
			ret += " "
		}
		return ret + "(" + strings.Join(params, ", ") + ")"
	default:
		if name := t.TypeName(); name != "" {
			return name
		}
		return fmt.Sprint(t)
	}
}

// writeProgramSpec writes the lines of the manifest of p, the program name, to b.
func writeProgramSpec(b *strings.Builder, name string, p *ebpf.ProgramSpec) {
	fmt.Fprintf(b, "program %s\n\tsection %s\n\ttype %s\n", name, p.SectionName, p.Type)
	uses := map[string]map[string]bool{}
	add := func(kind, what string) {
		if uses[kind] == nil {
			uses[kind] = map[string]bool{}
		}
		uses[kind][what] = true
	}
	defined := map[string]bool{}
	for _, ins := range p.Instructions {
		if sym := ins.Symbol(); sym != "" {
			defined[sym] = true
		}
	}
	for _, ins := range p.Instructions {
		if kind, what := instructionUse(ins, defined); kind != "" {
			add(kind, what)
		}
		if cr := btf.CORERelocationMetadata(&ins); cr != nil {
			add("core", reLocalID.ReplaceAllString(cr.String(), ""))
		}
	}
	for _, kind := range []string{"helpers", "kfuncs", "calls", "maps", "ksyms"} {
		if len(uses[kind]) > 0 {
			fmt.Fprintf(b, "\t%s %s\n", kind, strings.Join(slices.Sorted(maps.Keys(uses[kind])), " "))
		}
	}
	for _, cr := range slices.Sorted(maps.Keys(uses["core"])) {
		fmt.Fprintf(b, "\tcore %s\n", cr)
	}
}

// instructionUse returns what ins, an instruction of a program that defines the functions defined, uses, and the
// manifest's kind of it: a helper, kfunc, or function it calls, a map it loads from, or a kernel symbol whose address
// it loads; or "" if it uses none.
func instructionUse(ins asm.Instruction, defined map[string]bool) (kind, what string) {
	switch {
	case ins.IsBuiltinCall():
		return "helpers", asm.BuiltinFunc(ins.Constant).String() //nolint:gosec // a helper call's constant is its ID
	case ins.IsKfuncCall(), ins.IsFunctionCall() && !defined[ins.Reference()]:
		// A kfunc is a function the object calls but doesn't define; a loader finds it by the BTF finalize adds from
		// the building machine's kernel, which a macOS build has none of.
		return "kfuncs", ins.Reference()
	case ins.IsFunctionCall():
		return "calls", ins.Reference()
	case ins.IsLoadFromMap() && ins.Reference() == "":
		// cilium/ebpf names no map for a kconfig variable's load: it makes .kconfig, and points the load at it, when
		// it loads the program.
		return "maps", ".kconfig"
	case ins.IsLoadFromMap():
		return "maps", ins.Reference()
	case ins.OpCode.IsDWordLoad() && ins.Reference() != "" && !ins.IsLoadOfFunctionPointer():
		// The address of a kernel symbol, which a loader finds in kallsyms, or of a kfunc.
		return "ksyms", ins.Reference()
	}
	return "", ""
}

// writeMapSpec writes the lines of m's manifest to b, each after indent.
func writeMapSpec(b *strings.Builder, m *ebpf.MapSpec, indent string) {
	fmt.Fprintf(b, "%stype %s\n%skey %d%s\n%svalue %d%s\n%smax entries %d\n", indent, m.Type,
		indent, m.KeySize, btfTypeSuffix(m.Key), indent, m.ValueSize, btfTypeSuffix(m.Value), indent, m.MaxEntries)
	if m.Flags != 0 {
		fmt.Fprintf(b, "%sflags %#x\n", indent, m.Flags)
	}
	if m.Pinning != ebpf.PinNone {
		fmt.Fprintf(b, "%spinning %d\n", indent, m.Pinning)
	}
	for _, kv := range m.Contents {
		if data, ok := kv.Value.([]byte); ok {
			if !slices.ContainsFunc(data, func(c byte) bool { return c != 0 }) {
				continue
			}
			kv.Value = fmt.Sprintf("%q", data)
		}
		fmt.Fprintf(b, "%scontents %v %v\n", indent, kv.Key, kv.Value)
	}
	if m.InnerMap != nil {
		fmt.Fprintf(b, "%sinner map\n", indent)
		writeMapSpec(b, m.InnerMap, indent+"\t")
	}
}

// btfTypeSuffix returns typ after a space, or "" if there is no type.
func btfTypeSuffix(typ btf.Type) string {
	if typ == nil {
		return ""
	}
	return fmt.Sprintf(" %v", typ)
}

// LineDiff returns the lines of got that want lacks, after a +, and those of want that got lacks, after a -.
func LineDiff(want, got string) string {
	wantLines, gotLines := strings.Split(want, "\n"), strings.Split(got, "\n")
	var b strings.Builder
	for _, l := range wantLines {
		if !slices.Contains(gotLines, l) {
			fmt.Fprintf(&b, "-%s\n", l)
		}
	}
	for _, l := range gotLines {
		if !slices.Contains(wantLines, l) {
			fmt.Fprintf(&b, "+%s\n", l)
		}
	}
	return b.String()
}
