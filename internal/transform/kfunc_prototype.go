package transform

import (
	"fmt"
	"go/types"
	"path/filepath"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// kfuncTypesHint says how to declare a kfunc whose Go types have no C type a loader can match the kernel's with.
const kfuncTypesHint = "declare a kfunc with the kernel's types: an integer of its width, a bool, a pointer such as " +
	"*bpfCoreTaskStruct for struct task_struct *, unsafe.Pointer for void *, or a func of these for a function"

// describeKfuncs gives each kfunc that d's module declares the debug info of its Go declaration, which TinyGo gives no
// function it only declares, as clang gives a kfunc its C prototype's: a DISubprogram, from whose type llc writes the
// kfunc's BTF, by which loaders match it to the kernel's.
func (d *describer) describeKfuncs() error {
	var errs []error
	for _, e := range d.m.Entries {
		if e.Declare == nil || e.Declare.Metadata.Get("dbg") != "" {
			continue
		}
		if kind, _ := declOf(e.Declare.Name); kind != kfuncDecl {
			continue
		}
		if err := d.describeKfunc(e.Declare); err != nil {
			errs = append(errs, err)
		}
	}
	return fail.WrapErrors(diag.StageCompile, errs, kfuncTypesHint)
}

// describeKfunc attaches to decl, a kfunc's declaration, the DISubprogram of its Go declaration, named for the kernel's
// function.
func (d *describer) describeKfunc(decl *ir.Declare) error {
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
func (d *describer) subroutineType(sig *types.Signature, param func(types.Type) (string, error)) (string, error) {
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
func (d *describer) paramType(t types.Type) (string, error) {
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

// cType returns the debug type ref of m, or void if it is null, as C writes a type, with what a loader and the kernel know
// a kfunc's prototype by: an integer's size and sign, a pointer's target, and a kernel struct's name, which a struct of
// the program's own, a typedef of one without a name, doesn't have.
func cType(m *ir.Module, ref string) string {
	t := m.Meta(ref)
	if t == nil {
		return "void"
	}
	switch t.Kind {
	case "DIBasicType":
		switch encoding := t.Fields["encoding"]; {
		case encoding == "DW_ATE_boolean":
			return "bool"
		case strings.HasPrefix(encoding, "DW_ATE_unsigned"):
			return "uint" + t.Fields["size"]
		}
		return "int" + t.Fields["size"]
	case "DISubroutineType":
		types, _ := m.Tuple(t.Fields["types"])
		if len(types) < 2 {
			types = append(types, "", "")[:2]
		}
		params := make([]string, len(types)-1)
		for i, param := range types[1:] {
			params[i] = cType(m, param)
		}
		return cType(m, types[0]) + " (" + strings.Join(params, ", ") + ")"
	case "DICompositeType":
		kind := strings.TrimSuffix(strings.TrimPrefix(t.Fields["tag"], "DW_TAG_"), "_type")
		return strings.TrimSuffix(strings.Replace(kind, "structure", "struct", 1)+" "+t.Fields["name"], " ")
	}
	target := cType(m, t.Fields["baseType"])
	switch {
	case t.Fields["tag"] != "DW_TAG_pointer_type":
		return target // of a typedef or a qualifier
	case strings.HasSuffix(target, "*"):
		return target + "*"
	}
	return target + " *"
}
