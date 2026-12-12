package testutil

import (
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

// Manifest describes what spec holds, as testdata records it for each example and the kitchen sink: each program's
// section and type, the helpers, kfuncs, and functions it calls, the maps it uses, and its CO-RE relocations; each
// map's type, key and value with their BTF types, maximum entries, flags, pinning, inner map, and contents; and each
// variable's section, size, and type.
func Manifest(spec *ebpf.CollectionSpec) string {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		writeProgramSpec(&b, name, spec.Programs[name])
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Maps)) {
		fmt.Fprintf(&b, "map %s\n", name)
		writeMapSpec(&b, spec.Maps[name], "\t")
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Variables)) {
		v := spec.Variables[name]
		fmt.Fprintf(&b, "variable %s\n\tsection %s\n\tsize %d\n\ttype %v\n", name, v.SectionName, v.Size(), v.Type.Type)
	}
	return b.String()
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
		switch {
		case ins.IsBuiltinCall():
			add("helpers", asm.BuiltinFunc(ins.Constant).String()) //nolint:gosec // a helper call's constant is its ID
		case ins.IsKfuncCall(), ins.IsFunctionCall() && !defined[ins.Reference()]:
			// A kfunc is a function the object calls but doesn't define; a loader finds it by the BTF finalize adds
			// from the building machine's kernel, which a macOS build has none of.
			add("kfuncs", ins.Reference())
		case ins.IsFunctionCall():
			add("calls", ins.Reference())
		case ins.IsLoadFromMap():
			add("maps", ins.Reference())
		}
		if cr := btf.CORERelocationMetadata(&ins); cr != nil {
			add("core", reLocalID.ReplaceAllString(cr.String(), ""))
		}
	}
	for _, kind := range []string{"helpers", "kfuncs", "calls", "maps"} {
		if len(uses[kind]) > 0 {
			fmt.Fprintf(b, "\t%s %s\n", kind, strings.Join(slices.Sorted(maps.Keys(uses[kind])), " "))
		}
	}
	for _, cr := range slices.Sorted(maps.Keys(uses["core"])) {
		fmt.Fprintf(b, "\tcore %s\n", cr)
	}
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
