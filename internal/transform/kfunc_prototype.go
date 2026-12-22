package transform

import (
	"fmt"
	"go/types"
	"os"
	"path/filepath"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/files"
	"github.com/kyleseneker/tinybpf/internal/gosrc"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// kfuncTypesHint says how to declare a kfunc whose Go types have no C type a loader can match the kernel's with.
const kfuncTypesHint = "declare a kfunc with the kernel's types: an integer of its width, a bool, a pointer such as " +
	"*bpfCoreTaskStruct for struct task_struct *, unsafe.Pointer for void *, or a func of these for a function"

// DescribeKfuncs gives each kfunc that the IR at path declares the debug info of its Go declaration, which TinyGo
// gives no function it only declares, as clang gives a kfunc its C prototype's: a DISubprogram, from whose type llc
// writes the kfunc's BTF, by which loaders match it to the kernel's. prog is the program, type-checked for arch, the
// GOARCH TinyGo compiled it for.
func DescribeKfuncs(path, arch string, prog *gosrc.Program) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fail.Wrap(diag.StageCompile, err, "")
	}
	m, err := ir.Parse(string(data))
	if err != nil {
		return fail.Wrap(diag.StageCompile, fmt.Errorf("parse TinyGo's output: %w", err), fail.BugHint)
	}
	var kfuncs []*ir.Declare
	for _, e := range m.Entries {
		if e.Declare == nil || e.Declare.Metadata.Get("dbg") != "" {
			continue
		}
		if kind, _ := declOf(e.Declare.Name); kind == kfuncDecl {
			kfuncs = append(kfuncs, e.Declare)
		}
	}
	if len(kfuncs) == 0 {
		return nil
	}
	d := &kfuncDescriber{m: m, prog: prog, sizes: types.SizesFor("gc", arch), typedefs: goTypedefs(m)}
	var errs []error
	for _, decl := range kfuncs {
		if err := d.describe(decl); err != nil {
			errs = append(errs, err)
		}
	}
	if err := fail.WrapErrors(diag.StageCompile, errs, kfuncTypesHint); err != nil {
		return err
	}
	if err := files.Write(path, []byte(ir.Serialize(m))); err != nil {
		return fail.Wrap(diag.StageCompile, err, "")
	}
	return nil
}

// kfuncDescriber describes the kfuncs of m by their Go declarations, in prog, with Go's sizes for the architecture
// TinyGo compiled m for, and TinyGo's debug types of m's named Go types, its typedefs, by name.
type kfuncDescriber struct {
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

// describe attaches to decl, a kfunc's declaration, the DISubprogram of its Go declaration, named for the kernel's
// function.
func (d *kfuncDescriber) describe(decl *ir.Declare) error {
	pkg, _ := symbolPackage(decl.Name)
	name := goName(decl.Name)
	fn := d.prog.Func(pkg, name)
	if fn == nil {
		return fmt.Errorf("kfunc %s has no Go declaration in package %s", name, pkg)
	}
	pos := d.prog.Position(fn.Pos())
	at := goLine(fmt.Sprintf("%s:%d", pos.Filename, pos.Line))
	proto, err := d.subroutineType(fn.Type().(*types.Signature), d.paramType)
	if err != nil {
		return fmt.Errorf("kfunc %s: %w%s", name, err, at)
	}
	file := d.m.AddMetadata(fmt.Sprintf(`!DIFile(filename: "%s", directory: "%s")`,
		escapeLLVMString(filepath.Base(pos.Filename)), escapeLLVMString(filepath.Dir(pos.Filename))))
	decl.Metadata = append(decl.Metadata, ir.MetaAttach{Key: "dbg", Value: d.m.AddMetadata(fmt.Sprintf(
		`!DISubprogram(name: %q, scope: %s, file: %s, line: %d, type: %s, flags: DIFlagPrototyped, spFlags: 0)`,
		kernelKfuncName(name), file, file, pos.Line, proto))})
	return nil
}

// subroutineType returns a debug type of d's module for a function of sig, a C prototype, whose parameters' debug types
// param returns; or an error that says which parameter or result has no C type.
func (d *kfuncDescriber) subroutineType(sig *types.Signature, param func(types.Type) (string, error)) (string, error) {
	ret := "null"
	switch sig.Results().Len() {
	case 0:
	case 1:
		t, err := d.debugType(sig.Results().At(0).Type())
		if err != nil {
			return "", fmt.Errorf("its result is %w", err)
		}
		ret = t
	default:
		return "", fmt.Errorf("it returns %d values, and a C function returns at most one", sig.Results().Len())
	}
	refs := []string{ret}
	for p := range sig.Params().Variables() {
		t, err := param(p.Type())
		if err != nil {
			return "", fmt.Errorf("its parameter %s is %w", p.Name(), err)
		}
		refs = append(refs, t)
	}
	return d.m.AddMetadata(fmt.Sprintf("!DISubroutineType(types: %s)",
		d.m.AddMetadata("!{"+strings.Join(refs, ", ")+"}"))), nil
}

// paramType returns debugType's type for t, a Go type of a kfunc's parameter, or, if t is a func, a pointer to a function
// of its prototype, by which callbacksModule finds the kfunc's callback.
func (d *kfuncDescriber) paramType(t types.Type) (string, error) {
	sig, ok := t.Underlying().(*types.Signature)
	if !ok {
		return d.debugType(t)
	}
	proto, err := d.subroutineType(sig, d.debugType)
	if err != nil {
		return "", fmt.Errorf("a function, and %w", err)
	}
	return d.m.AddMetadata(fmt.Sprintf("!DIDerivedType(tag: DW_TAG_pointer_type, baseType: %s, size: 64)", proto)), nil
}

// debugType returns a debug type of d's module for t, a Go type of a function's parameter or result, as clang describes
// the C type a loader matches the kernel's by: an integer of t's width, a bool, void * for unsafe.Pointer, or a pointer
// to what t points to; or an error that says what t is if it has no such C type.
func (d *kfuncDescriber) debugType(t types.Type) (string, error) {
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
// a kernel struct by, with the kernel's name of a bpfCore struct or of one of bpfKernelStructs; or the debug type of any
// other type a kfunc takes.
func (d *kfuncDescriber) pointee(t types.Type) (string, error) {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		return d.debugType(t)
	}
	if _, ok := named.Underlying().(*types.Struct); !ok {
		return d.debugType(t)
	}
	name := goTypeName(named)
	if ref, ok := d.typedefs[name]; ok {
		return ref, nil
	}
	if kernelName, ok := bpfKernelStructs[name]; ok {
		name = kernelName
	} else if isCoreTypeName(name) {
		name = kernelTypeName(name)
	}
	return d.m.AddMetadata(fmt.Sprintf(`!DICompositeType(tag: DW_TAG_structure_type, name: %q, size: %d, elements: !{})`,
		name, d.sizes.Sizeof(named)*8)), nil
}

// goTypeName returns the name of t, a type a package declares, as TinyGo writes it in debug info: main.bpfCoreTaskStruct
// for a type of the program's own package, the only one named main, and the import path and name for one of another.
func goTypeName(t *types.Named) string {
	pkg := t.Obj().Pkg()
	if pkg.Name() == "main" {
		return "main." + t.Obj().Name()
	}
	return pkg.Path() + "." + t.Obj().Name()
}
