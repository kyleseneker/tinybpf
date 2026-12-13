package object

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
)

// KfuncBTF returns f's .BTF section with BTF for kfuncs, the kfuncs f calls, as appendKfuncBTF adds it, or nil if it
// needs none, and how many FUNCs it added.
func (f *File) KfuncBTF(kernelSpec *btf.Spec, kfuncs []string) ([]byte, int, error) {
	raw, err := f.section(".BTF")
	if err != nil {
		return nil, 0, fail.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	if raw == nil {
		return nil, 0, fail.Wrap(diag.StageBTF, fmt.Errorf("object calls kfuncs %v but has no .BTF section", kfuncs),
			"llc emits .BTF from debug info; build without stripping debug info (TinyGo emits it unless -no-debug is set)")
	}
	return appendKfuncBTF(raw, kernelSpec, kfuncs)
}

// appendKfuncBTF returns raw, a program's .BTF section, with an extern FUNC for each of kfuncs that it does not
// declare, copied from the kernel's BTF, and its .ksyms DATASEC listing them, or nil if raw needs no change. It
// appends them after the section's types and strings, which keeps the IDs and offsets that .BTF.ext, the program's
// function and line information, refers to; re-encoding the whole section would move them. It also returns how many
// FUNCs it added.
func appendKfuncBTF(raw []byte, kernelSpec *btf.Spec, kfuncs []string) ([]byte, int, error) {
	orig, err := parseRawBTF(raw)
	if err != nil {
		return nil, 0, fail.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	progSpec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, 0, fail.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	records, err := btfRecords(orig.types, orig.order)
	if err != nil {
		return nil, 0, fail.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	ksyms, listed, err := ksymsDatasec(progSpec)
	if err != nil {
		return nil, 0, err
	}

	declared, added, err := sortKfuncs(progSpec, kernelSpec, kfuncs, listed)
	if err != nil {
		return nil, 0, err
	}
	if len(declared) == 0 && len(added) == 0 {
		return nil, 0, nil
	}

	out := &rawBTF{order: orig.order, header: orig.header, types: bytes.Clone(orig.types), strings: bytes.Clone(orig.strings)}
	entries := declared
	if len(added) > 0 {
		ids, err := appendTypes(out, btfLen(len(records)), added, progSpec)
		if err != nil {
			return nil, 0, err
		}
		entries = append(entries, ids...)
	}
	listKsyms(out, records, ksyms, entries)
	encoded, err := out.encode()
	if err != nil {
		return nil, 0, fail.Wrap(diag.StageBTF, fmt.Errorf("encoding the object's BTF with its kfuncs: %w", err), "")
	}
	return encoded, len(added), nil
}

// sortKfuncs returns the IDs of the kfuncs the program's BTF declares as FUNCs and the extern FUNCs, from the
// kernel's BTF, of those it does not, leaving out those its .ksyms DATASEC already lists.
func sortKfuncs(progSpec, kernelSpec *btf.Spec, kfuncs []string, listed map[string]bool) ([]btf.TypeID, []*btf.Func, error) {
	var declared []btf.TypeID
	var added []*btf.Func
	for _, name := range kfuncs {
		if listed[name] {
			continue
		}
		var fn *btf.Func
		if err := progSpec.TypeByName(name, &fn); err == nil {
			id, err := progSpec.TypeID(fn)
			if err != nil {
				return nil, nil, fail.Wrap(diag.StageBTF, fmt.Errorf("reading the object's BTF for kfunc %s: %w", name, err), "")
			}
			declared = append(declared, id)
			continue
		}
		fn, err := externKfunc(kernelSpec, name)
		if err != nil {
			return nil, nil, err
		}
		added = append(added, fn)
	}
	return declared, added, nil
}

// externKfunc copies a kfunc's signature from kernel BTF as an extern FUNC.
func externKfunc(kernelSpec *btf.Spec, name string) (*btf.Func, error) {
	var kernelFn *btf.Func
	if err := kernelSpec.TypeByName(name, &kernelFn); err != nil {
		return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("kfunc %q not found in kernel BTF: %w", name, err),
			"ensure the kernel registers it (kernel >= 6.1 for task kfuncs)")
	}
	return &btf.Func{
		Name:    kernelFn.Name,
		Type:    kernelFn.Type,
		Linkage: btf.ExternFunc,
		Tags:    []string{"kfunc"},
	}, nil
}

// ksymsDatasec returns the ID of the program's .ksyms DATASEC, which llc emits for its //go:extern kernel symbols,
// and the names of what it lists, or 0 and none if it has none.
func ksymsDatasec(progSpec *btf.Spec) (btf.TypeID, map[string]bool, error) {
	var ds *btf.Datasec
	if err := progSpec.TypeByName(".ksyms", &ds); errors.Is(err, btf.ErrNotFound) {
		return 0, nil, nil
	} else if err != nil {
		return 0, nil, fail.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .ksyms section: %w", err), "")
	}
	id, err := progSpec.TypeID(ds)
	if err != nil {
		return 0, nil, fail.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .ksyms section: %w", err), "")
	}
	names := make(map[string]bool, len(ds.Vars))
	for _, v := range ds.Vars {
		names[v.Type.TypeName()] = true
	}
	return id, names, nil
}

// appendTypes appends the BTF records of fns, shaped by shapeKfuncs, and the types they refer to after out's count
// types and its strings, and returns the IDs fns get. A struct or union whose name and kind one of prog's types has, out's
// own, refers to that type.
func appendTypes(out *rawBTF, count uint32, fns []*btf.Func, prog *btf.Spec) ([]btf.TypeID, error) {
	shaped, reused := shapeKfuncs(fns, prog)
	b, err := btf.NewBuilder(nil, nil)
	if err != nil {
		return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("encoding the BTF of the object's kfuncs: %w", err), "")
	}
	// The builder gives the types added first the first IDs and records, so those standing for the program's types are
	// IDs 1 to len(reused), whose records are left out.
	for _, r := range reused {
		if _, err := b.Add(r.stub); err != nil {
			return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("adding %v to the object's BTF: %w", r.stub, err), "")
		}
	}
	ids := make([]btf.TypeID, len(shaped))
	for i, fn := range shaped {
		id, err := b.Add(fn)
		if err != nil {
			return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("adding kfunc %s to the object's BTF: %w", fn.Name, err), "")
		}
		ids[i] = id
	}
	encoded, err := b.Marshal(nil, &btf.MarshalOptions{Order: out.order})
	if err != nil {
		return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("encoding the BTF of the object's kfuncs: %w", err), "")
	}
	add, err := parseRawBTF(encoded)
	if err != nil {
		return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("encoding the BTF of the object's kfuncs: %w", err), fail.BugHint)
	}
	skip := btf.TypeID(btfLen(len(reused)))
	typeID := func(id btf.TypeID) btf.TypeID {
		if id <= skip {
			return reused[id-1].id
		}
		return id - skip + btf.TypeID(count)
	}
	types := bytes.Clone(add.types)
	records, err := relocateBTFTypes(types, out.order, typeID, btfLen(len(out.strings)))
	if err != nil {
		return nil, fail.Wrap(diag.StageBTF, fmt.Errorf("encoding the BTF of the object's kfuncs: %w", err), fail.BugHint)
	}
	if len(records) <= len(reused) {
		return nil, fail.Wrap(diag.StageBTF, errors.New("encoding the BTF of the object's kfuncs: no FUNC records"), fail.BugHint)
	}
	out.types = append(out.types, types[records[len(reused)].off:]...)
	out.strings = append(out.strings, add.strings...)
	for i, id := range ids {
		ids[i] = typeID(id)
	}
	return ids, nil
}

// reusedType is a struct or union of shapeKfuncs' result that stands for the program's type with its name and kind,
// whose ID is id.
type reusedType struct {
	stub btf.Type
	id   btf.TypeID
}

// shapeKfuncs returns copies of fns, extern FUNCs from the kernel's BTF, in which each struct and union is memberless,
// with its name, kind, and size, and those of them whose name and kind one of prog's types has, with its ID. libbpf and
// cilium/ebpf match a kfunc's parameters to the kernel's by kind alone, and the kernel checks a call against its own
// BTF, so the kernel's definitions would add nothing but every type they reach: much of vmlinux, with names such as
// task_struct that the program's own types have.
func shapeKfuncs(fns []*btf.Func, prog *btf.Spec) ([]*btf.Func, []reusedType) {
	shapes := make(map[btf.Type]btf.Type)
	var reused []reusedType
	var shape func(btf.Type) btf.Type
	shape = func(t btf.Type) btf.Type {
		if s, ok := shapes[t]; ok {
			return s
		}
		var s btf.Type
		switch t := t.(type) {
		case *btf.Struct:
			s = &btf.Struct{Name: t.Name, Size: t.Size}
		case *btf.Union:
			s = &btf.Union{Name: t.Name, Size: t.Size}
		case *btf.Pointer:
			s = &btf.Pointer{Target: shape(t.Target)}
		case *btf.Array:
			s = &btf.Array{Index: shape(t.Index), Type: shape(t.Type), Nelems: t.Nelems}
		case *btf.Typedef:
			s = &btf.Typedef{Name: t.Name, Type: shape(t.Type), Tags: t.Tags}
		case *btf.Const:
			s = &btf.Const{Type: shape(t.Type)}
		case *btf.Volatile:
			s = &btf.Volatile{Type: shape(t.Type)}
		case *btf.Restrict:
			s = &btf.Restrict{Type: shape(t.Type)}
		case *btf.TypeTag:
			s = &btf.TypeTag{Value: t.Value, Type: shape(t.Type)}
		case *btf.FuncProto:
			params := make([]btf.FuncParam, len(t.Params))
			for i, p := range t.Params {
				params[i] = btf.FuncParam{Name: p.Name, Type: shape(p.Type)}
			}
			s = &btf.FuncProto{Return: shape(t.Return), Params: params}
		default:
			// Ints, floats, enums, forward declarations, and void refer to no other type.
			s = t
		}
		shapes[t] = s
		if id, ok := progTypeID(prog, s); ok {
			reused = append(reused, reusedType{stub: s, id: id})
		}
		return s
	}
	out := make([]*btf.Func, len(fns))
	for i, fn := range fns {
		out[i] = &btf.Func{Name: fn.Name, Type: shape(fn.Type), Linkage: fn.Linkage, Tags: fn.Tags, ParamTags: fn.ParamTags}
	}
	return out, reused
}

// progTypeID returns the ID of the one type of prog with the name and kind of t, if t is a named struct or union.
func progTypeID(prog *btf.Spec, t btf.Type) (btf.TypeID, bool) {
	switch t.(type) {
	case *btf.Struct, *btf.Union:
	default:
		return 0, false
	}
	if t.TypeName() == "" {
		return 0, false
	}
	types, err := prog.AnyTypesByName(t.TypeName())
	if err != nil {
		return 0, false
	}
	var match btf.Type
	for _, typ := range types {
		if reflect.TypeOf(typ) != reflect.TypeOf(t) {
			continue
		}
		if match != nil {
			return 0, false
		}
		match = typ
	}
	if match == nil {
		return 0, false
	}
	id, err := prog.TypeID(match)
	return id, err == nil
}

// listKsyms lists the types with ids in out's .ksyms DATASEC, as libbpf and cilium/ebpf find the kfuncs a program
// calls: the one with ID ksyms, whose record is among records, out's first types, or, if ksyms is 0, a new one.
func listKsyms(out *rawBTF, records []btfRecord, ksyms btf.TypeID, ids []btf.TypeID) {
	entries := make([]byte, 12*len(ids))
	for i, id := range ids {
		out.order.PutUint32(entries[12*i:], uint32(id))
	}
	if ksyms == 0 {
		rec := make([]byte, 12)
		out.order.PutUint32(rec, btfLen(len(out.strings)))
		out.order.PutUint32(rec[4:], btfKindDatasec<<24|btfLen(len(ids)))
		out.types = slices.Concat(out.types, rec, entries)
		out.strings = append(out.strings, ".ksyms\x00"...)
		return
	}
	rec := records[ksyms-1]
	out.order.PutUint32(out.types[rec.off+4:], btfKindDatasec<<24|btfLen(rec.vlen+len(ids)))
	end := rec.off + 12 + rec.extra
	out.types = slices.Concat(out.types[:end], entries, out.types[end:])
}
