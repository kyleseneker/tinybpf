package transform

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// irLayout lays out LLVM IR types under the BPF datalayout (e-m:e-p:64:64-i64:64-i128:128-n32:64-S128), resolving
// named struct types, such as a bpfCore struct's field of another bpfCore struct, through the module's type
// definitions.
type irLayout struct {
	named map[string]*ir.Type // a named type -> the type it names
}

// scalarSizes are the sizes of the scalar types irLayout lays out, which are also their alignments.
var scalarSizes = map[string]int{"i1": 1, "i8": 1, "i16": 2, "i32": 4, "float": 4, "i64": 8, "double": 8, "ptr": 8}

// newIRLayout returns an irLayout for m's named types.
func newIRLayout(m *ir.Module) irLayout {
	named := make(map[string]*ir.Type, len(m.TypeDefs))
	for _, td := range m.TypeDefs {
		if td.Type != nil {
			named[td.Name] = td.Type
		}
	}
	return irLayout{named: named}
}

// resolve returns the type t names, if t is a named type, or else t, and false for a named type l does not know.
func (l irLayout) resolve(t *ir.Type) (*ir.Type, bool) {
	for t.Kind == ir.NamedType {
		if t = l.named[t.Name]; t == nil {
			return nil, false
		}
	}
	return t, true
}

// structFields returns the field types of t, an LLVM type, if it is a literal or named struct type.
func (l irLayout) structFields(t string) ([]*ir.Type, bool) {
	typ, err := ir.ParseType(t)
	if err != nil {
		return nil, false
	}
	if typ, ok := l.resolve(typ); ok && typ.Kind == ir.StructType {
		return typ.Fields, true
	}
	return nil, false
}

// holdsStruct reports whether t is a struct type, or an array of them.
func (l irLayout) holdsStruct(t *ir.Type) bool {
	r, ok := l.resolve(t)
	for ok && r.Kind == ir.ArrayType {
		r, ok = l.resolve(r.Elem)
	}
	return ok && r.Kind == ir.StructType
}

// carriesPointer reports whether a value of type t, an LLVM type, can hold a pointer, as one of a type l does not know
// may.
func (l irLayout) carriesPointer(t string) bool {
	typ, err := ir.ParseType(t)
	return err != nil || l.hasPointer(typ)
}

// hasPointer reports whether t is a pointer type, an array of them, or a struct with such a field, or is a named type l
// does not know.
func (l irLayout) hasPointer(t *ir.Type) bool {
	r, ok := l.resolve(t)
	switch {
	case !ok:
		return true
	case r.Elem != nil:
		return l.hasPointer(r.Elem)
	}
	return r.Kind == ir.PointerType || slices.ContainsFunc(r.Fields, l.hasPointer)
}

// holdsMap reports whether a value of type t holds a map: t is a map's type, or an array or struct with one in it.
func (l irLayout) holdsMap(t *ir.Type) bool {
	if t.Kind == ir.NamedType && isMapType(ir.LocalName(t.Name)) {
		return true
	}
	r, ok := l.resolve(t)
	return ok && (r.Elem != nil && l.holdsMap(r.Elem) || slices.ContainsFunc(r.Fields, l.holdsMap))
}

// scalars returns how many scalars a value of type t has, such as 4 for [4 x i8], or 0 for a type l does not know, and
// their size in bytes, which is less than t's if it has padding.
func (l irLayout) scalars(t *ir.Type) (n, size int) {
	r, ok := l.resolve(t)
	switch {
	case !ok:
		return 0, 0
	case r.Kind == ir.ArrayType:
		n, size = l.scalars(r.Elem)
		return r.Len * n, r.Len * size
	case r.Kind == ir.StructType:
		for _, f := range r.Fields {
			fields, bytes := l.scalars(f)
			n, size = n+fields, size+bytes
		}
		return n, size
	}
	return 1, scalarSizes[r.String()]
}

// size returns the size in bytes of t.
func (l irLayout) size(t *ir.Type) (int, error) {
	r, ok := l.resolve(t)
	switch {
	case !ok:
		return 0, fmt.Errorf("unsupported IR type: %s", t)
	case r.Kind == ir.StructType:
		// A struct: its fields laid out with their alignments, and padded to a multiple of the largest.
		offsets, err := l.fieldOffsets(r)
		if err != nil || len(r.Fields) == 0 {
			return 0, err
		}
		last, err := l.size(r.Fields[len(r.Fields)-1])
		if err != nil {
			return 0, err
		}
		align := l.align(r)
		return (offsets[len(r.Fields)-1] + last + align - 1) / align * align, nil
	case r.Kind == ir.ArrayType:
		n, err := l.size(r.Elem)
		return r.Len * n, err
	}
	if n, ok := scalarSizes[r.String()]; ok {
		return n, nil
	}
	return 0, fmt.Errorf("unsupported IR type: %s", t)
}

// align returns the ABI alignment in bytes of t: a scalar's size, its largest field's for a struct, or 1 for a packed
// struct.
func (l irLayout) align(t *ir.Type) int {
	r, ok := l.resolve(t)
	switch {
	case !ok:
		return 1
	case r.Kind == ir.StructType && r.Packed:
		return 1
	case r.Kind == ir.StructType:
		align := 1
		for _, f := range r.Fields {
			align = max(align, l.align(f))
		}
		return align
	case r.Kind == ir.ArrayType:
		return l.align(r.Elem)
	}
	return max(scalarSizes[r.String()], 1)
}

// fieldOffsets returns the byte offset of each of a struct type's fields: each aligned, unless the struct is packed.
func (l irLayout) fieldOffsets(s *ir.Type) ([]int, error) {
	offsets := make([]int, len(s.Fields))
	off := 0
	for i, f := range s.Fields {
		size, err := l.size(f)
		if err != nil {
			return nil, err
		}
		if align := l.align(f); !s.Packed && align > 1 {
			off = (off + align - 1) &^ (align - 1)
		}
		offsets[i] = off
		off += size
	}
	return offsets, nil
}

// constantOffset returns the byte offset that gep, a getelementptr, adds to its base, and whether it is a constant l
// can compute.
func (l irLayout) constantOffset(gep *ir.Instruction) (int, bool) {
	t, err := ir.ParseType(gep.Type)
	if err != nil {
		return 0, false
	}
	offset := 0
	for i, op := range gep.Operands[1:] {
		index, err := strconv.Atoi(op.Value)
		if err != nil {
			return 0, false
		}
		if r, ok := l.resolve(t); i > 0 && ok && r.Kind == ir.StructType {
			offsets, err := l.fieldOffsets(r)
			if err != nil || index < 0 || index >= len(offsets) {
				return 0, false
			}
			offset, t = offset+offsets[index], r.Fields[index]
			continue
		} else if i > 0 {
			if !ok || r.Elem == nil {
				return 0, false
			}
			t = r.Elem
		}
		size, err := l.size(t)
		if err != nil {
			return 0, false
		}
		offset += index * size
	}
	return offset, true
}
