package transform

import (
	"fmt"
	"go/types"
	"os"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/files"
	"github.com/kyleseneker/tinybpf/internal/gosrc"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// Describe gives the IR at path, TinyGo's, the debug info the transform reads that TinyGo leaves out, from the
// program's Go source: the type of each struct a program that reads a bpfCore struct reads through a pointer, and the
// prototype of each kfunc; and the program's license. prog is the program, type-checked for arch, the GOARCH TinyGo
// compiled it for.
func Describe(path, arch string, prog *gosrc.Program) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fail.Wrap(diag.StageCompile, err, "")
	}
	m, err := ir.Parse(string(data))
	if err != nil {
		return fail.Wrap(diag.StageCompile, fmt.Errorf("parse TinyGo's output: %w", err), fail.BugHint)
	}
	d := &describer{m: m, prog: prog, sizes: types.SizesFor("gc", arch), typedefs: goTypedefs(m)}
	if err := d.describeReads(); err != nil {
		return fail.Wrap(diag.StageCompile, err, fail.BugHint)
	}
	if err := d.describeKfuncs(); err != nil {
		return err
	}
	if err := d.describeLicense(); err != nil {
		return err
	}
	if err := files.Write(path, []byte(ir.Serialize(m))); err != nil {
		return fail.Wrap(diag.StageCompile, err, "")
	}
	return nil
}

// describer describes m by its Go source, prog, with Go's sizes for the architecture TinyGo compiled m for, and
// TinyGo's debug types of m's named Go types, its typedefs, by name.
type describer struct {
	m        *ir.Module
	prog     *gosrc.Program
	sizes    types.Sizes
	typedefs map[string]string
}

// goTypedefs returns the typedefs by which TinyGo describes the named Go types of m, by the type's name, such as
// main.bpfCoreTaskStruct.
func goTypedefs(m *ir.Module) map[string]string {
	typedefs := map[string]string{}
	for _, mn := range m.MetadataNodes {
		if mn.Kind == "DIDerivedType" && mn.Fields["tag"] == "DW_TAG_typedef" && mn.Fields["name"] != "" {
			typedefs[mn.Fields["name"]] = mn.Ref()
		}
	}
	return typedefs
}

// debugType returns a debug type of d's module for t, a Go type of a function's parameter or result, as clang describes
// the C type a loader matches the kernel's by: an integer of t's width, a bool, void * for unsafe.Pointer, or a pointer
// to what t points to; or an error that says what t is if it has no such C type.
func (d *describer) debugType(t types.Type) (string, error) {
	switch t := types.Unalias(t).(type) {
	case *types.Basic:
		switch {
		case t.Kind() == types.UnsafePointer:
			return d.m.AddMetadata("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)"), nil
		case t.Info()&types.IsBoolean != 0:
			return d.m.AddMetadata(`!DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`), nil
		case t.Info()&types.IsInteger != 0:
			encoding := "DW_ATE_signed"
			if t.Info()&types.IsUnsigned != 0 {
				encoding = "DW_ATE_unsigned"
			}
			return d.m.AddMetadata(fmt.Sprintf(`!DIBasicType(name: %q, size: %d, encoding: %s)`, t.Name(),
				d.sizes.Sizeof(t)*8, encoding)), nil
		}
	case *types.Pointer:
		target, err := d.pointee(t.Elem())
		if err != nil {
			return "", fmt.Errorf("a pointer to %w", err)
		}
		return d.m.AddMetadata(fmt.Sprintf("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64)",
			target)), nil
	case *types.Named:
		if _, ok := t.Underlying().(*types.Basic); ok {
			return d.debugType(t.Underlying())
		}
	}
	return "", fmt.Errorf("a %s, which has no C type a loader can match", t)
}

// pointee returns a debug type of d's module for t, what a kfunc's pointer parameter or result points to: TinyGo's
// typedef of a named struct, or, if TinyGo describes none, a struct of t's size with no members, which a loader matches
// a kernel struct by, with the kernel's name of a bpfCore struct or of one of bpfKernelStructs, or a typedef of it like
// TinyGo's; or the debug type of any other type a kfunc takes.
func (d *describer) pointee(t types.Type) (string, error) {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return d.debugType(t)
	}
	if _, ok := named.Underlying().(*types.Struct); !ok {
		return d.debugType(t)
	}
	name := goSymbolName(named.Obj())
	if ref, ok := d.typedefs[name]; ok {
		return ref, nil
	}
	size := d.sizes.Sizeof(named) * 8
	kernelName, ok := bpfKernelStructs[name]
	if !ok && isCoreTypeName(name) {
		kernelName, ok = kernelTypeName(name), true
	}
	if !ok {
		return d.m.AddMetadata(fmt.Sprintf(`!DIDerivedType(tag: DW_TAG_typedef, name: %q, baseType: %s)`, name,
			d.m.AddMetadata(fmt.Sprintf(`!DICompositeType(tag: DW_TAG_structure_type, size: %d, elements: !{})`, size)))), nil
	}
	return d.m.AddMetadata(fmt.Sprintf(`!DICompositeType(tag: DW_TAG_structure_type, name: %q, size: %d, elements: !{})`,
		kernelName, size)), nil
}

// goSymbolName returns the name of o, a type or variable a package declares, as TinyGo writes it: main.bpfCoreTaskStruct
// for one of the program's own package, the only one named main, and the import path and name for one of another.
func goSymbolName(o types.Object) string {
	if o.Pkg().Name() == "main" {
		return "main." + o.Name()
	}
	return o.Pkg().Path() + "." + o.Name()
}
