package pipeline

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/diag"
)

// btfMagic is the first field of a BTF header.
const btfMagic = 0xeB9F

// btfHeaderLen is the length of the BTF header this file reads and writes: magic, version, flags, hdr_len, type_off,
// type_len, str_off, and str_len.
const btfHeaderLen = 24

// BTF type kinds, as the kernel's btf.h numbers them.
const (
	btfKindInt       = 1
	btfKindPtr       = 2
	btfKindArray     = 3
	btfKindStruct    = 4
	btfKindUnion     = 5
	btfKindEnum      = 6
	btfKindFwd       = 7
	btfKindTypedef   = 8
	btfKindVolatile  = 9
	btfKindConst     = 10
	btfKindRestrict  = 11
	btfKindFunc      = 12
	btfKindFuncProto = 13
	btfKindVar       = 14
	btfKindDatasec   = 15
	btfKindFloat     = 16
	btfKindDeclTag   = 17
	btfKindTypeTag   = 18
	btfKindEnum64    = 19
)

// rawBTF is a .BTF section split into its parts.
type rawBTF struct {
	order   binary.ByteOrder
	header  []byte
	types   []byte
	strings []byte
}

// parseRawBTF splits a .BTF section into its header, type section, and string section.
func parseRawBTF(raw []byte) (*rawBTF, error) {
	if len(raw) < btfHeaderLen {
		return nil, errors.New("BTF is shorter than its header")
	}
	var order binary.ByteOrder = binary.LittleEndian
	if binary.LittleEndian.Uint16(raw) != btfMagic {
		if binary.BigEndian.Uint16(raw) != btfMagic {
			return nil, errors.New("BTF has no magic number")
		}
		order = binary.BigEndian
	}
	hdrLen := order.Uint32(raw[4:])
	typeOff, typeLen := order.Uint32(raw[8:]), order.Uint32(raw[12:])
	strOff, strLen := order.Uint32(raw[16:]), order.Uint32(raw[20:])
	body := uint64(len(raw)) - uint64(hdrLen)
	if hdrLen < btfHeaderLen || uint64(hdrLen) > uint64(len(raw)) ||
		uint64(typeOff)+uint64(typeLen) > body || uint64(strOff)+uint64(strLen) > body {
		return nil, errors.New("BTF header has sections outside it")
	}
	data := raw[hdrLen:]
	return &rawBTF{
		order:   order,
		header:  raw[:hdrLen],
		types:   data[typeOff : typeOff+typeLen],
		strings: data[strOff : strOff+strLen],
	}, nil
}

// encode returns the BTF section of r's header, with its sections' offsets and lengths updated, types, and strings.
func (r *rawBTF) encode() ([]byte, error) {
	size := uint64(len(r.types)) + uint64(len(r.strings))
	if size > math.MaxUint32 {
		return nil, errors.New("BTF is larger than its header can describe")
	}
	typeLen, strLen := btfLen(len(r.types)), btfLen(len(r.strings))
	hdr := bytes.Clone(r.header)
	r.order.PutUint32(hdr[8:], 0)
	r.order.PutUint32(hdr[12:], typeLen)
	r.order.PutUint32(hdr[16:], typeLen)
	r.order.PutUint32(hdr[20:], strLen)
	return append(append(hdr, r.types...), r.strings...), nil
}

// btfLen returns n, the length of part of a BTF section or an offset into it, as the 32-bit value BTF holds. A length
// that does not fit makes the whole section too large, which encode rejects.
func btfLen(n int) uint32 {
	return uint32(n) //nolint:gosec // encode rejects a section too large for 32-bit lengths and offsets
}

// btfRecordLayout returns, for a type record of kind with vlen entries, the length of the data after its common
// fields and whether its third common field refers to a type rather than giving a size.
func btfRecordLayout(kind, vlen int) (extra int, refersToType bool, err error) {
	switch kind {
	case btfKindPtr, btfKindTypedef, btfKindVolatile, btfKindConst, btfKindRestrict, btfKindFunc, btfKindTypeTag:
		return 0, true, nil
	case btfKindVar, btfKindDeclTag:
		return 4, true, nil
	case btfKindFuncProto:
		return 8 * vlen, true, nil
	case btfKindInt:
		return 4, false, nil
	case btfKindArray:
		return 12, false, nil
	case btfKindStruct, btfKindUnion, btfKindDatasec, btfKindEnum64:
		return 12 * vlen, false, nil
	case btfKindEnum:
		return 8 * vlen, false, nil
	case btfKindFwd, btfKindFloat:
		return 0, false, nil
	}
	return 0, false, fmt.Errorf("unknown kind %d", kind)
}

// relocateBTFData shifts the type references and name offsets in the extra bytes of data that follow a type record's
// common fields, for a record of kind; shift adds by to the field at an offset unless it is 0.
func relocateBTFData(kind, data, extra int, shift func(at int, by uint32), typeShift, strShift uint32) {
	switch kind {
	case btfKindArray:
		shift(data, typeShift)
		shift(data+4, typeShift)
	case btfKindStruct, btfKindUnion:
		for m := data; m < data+extra; m += 12 {
			shift(m, strShift)
			shift(m+4, typeShift)
		}
	case btfKindEnum, btfKindEnum64:
		step := 8
		if kind == btfKindEnum64 {
			step = 12
		}
		for m := data; m < data+extra; m += step {
			shift(m, strShift)
		}
	case btfKindFuncProto:
		for p := data; p < data+extra; p += 8 {
			shift(p, strShift)
			shift(p+4, typeShift)
		}
	case btfKindDatasec:
		for v := data; v < data+extra; v += 12 {
			shift(v, typeShift)
		}
	}
}

// relocateBTFTypes walks the type records in types, adds typeShift to each reference to a type other than void and
// strShift to each name offset other than the empty name's, and returns how many records there are.
func relocateBTFTypes(types []byte, order binary.ByteOrder, typeShift, strShift uint32) (int, error) {
	shift := func(at int, by uint32) {
		if v := order.Uint32(types[at:]); v != 0 {
			order.PutUint32(types[at:], v+by)
		}
	}
	count := 0
	for off := 0; off < len(types); count++ {
		if off+12 > len(types) {
			return 0, errors.New("BTF type record is truncated")
		}
		info := order.Uint32(types[off+4:])
		kind, vlen := int(info>>24&0x1f), int(info&0xffff)
		extra, refersToType, err := btfRecordLayout(kind, vlen)
		if err != nil {
			return 0, fmt.Errorf("BTF type record %d has %w", count+1, err)
		}
		data := off + 12
		if data+extra > len(types) {
			return 0, errors.New("BTF type record is truncated")
		}
		shift(off, strShift)
		if refersToType {
			shift(off+8, typeShift)
		}
		relocateBTFData(kind, data, extra, shift, typeShift, strShift)
		off = data + extra
	}
	return count, nil
}

// appendKfuncBTF returns raw, a program's .BTF section, with an extern FUNC for each of kfuncs that it does not
// declare, copied from the kernel's BTF, and a .ksyms DATASEC that lists them, or nil if raw needs no change. It
// appends them after the section's types and strings, which keeps the IDs and offsets that .BTF.ext, the program's
// function and line information, refers to; re-encoding the whole section would move them. It also returns how many
// FUNCs it added.
func appendKfuncBTF(raw []byte, kernelSpec *btf.Spec, kfuncs []string) ([]byte, int, error) {
	orig, err := parseRawBTF(raw)
	if err != nil {
		return nil, 0, diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	progSpec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, 0, diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	count, err := relocateBTFTypes(bytes.Clone(orig.types), orig.order, 0, 0)
	if err != nil {
		return nil, 0, diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .BTF section: %w", err), "")
	}
	listed, err := ksymsFuncNames(progSpec)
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
	if listed != nil {
		return nil, 0, diag.Wrap(diag.StageBTF, errors.New("the object's BTF has a .ksyms section that does not list all its kfuncs"),
			bugHint)
	}

	out := &rawBTF{order: orig.order, header: orig.header, types: bytes.Clone(orig.types), strings: bytes.Clone(orig.strings)}
	entries := declared
	if len(added) > 0 {
		ids, err := appendTypes(out, btfLen(count), added)
		if err != nil {
			return nil, 0, err
		}
		entries = append(entries, ids...)
	}
	appendKsymsDatasec(out, entries)
	encoded, err := out.encode()
	if err != nil {
		return nil, 0, diag.Wrap(diag.StageBTF, fmt.Errorf("encoding the object's BTF with its kfuncs: %w", err), "")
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
				return nil, nil, diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's BTF for kfunc %s: %w", name, err), "")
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

// ksymsFuncNames returns the names of the FUNCs that the program's .ksyms DATASEC lists, or nil if it has none.
func ksymsFuncNames(progSpec *btf.Spec) (map[string]bool, error) {
	var ds *btf.Datasec
	if err := progSpec.TypeByName(".ksyms", &ds); errors.Is(err, btf.ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, diag.Wrap(diag.StageBTF, fmt.Errorf("reading the object's .ksyms section: %w", err), "")
	}
	names := make(map[string]bool, len(ds.Vars))
	for _, v := range ds.Vars {
		names[v.Type.TypeName()] = true
	}
	return names, nil
}

// appendTypes appends the BTF records of fns and the types they refer to after out's count types and its strings,
// and returns the IDs fns get.
func appendTypes(out *rawBTF, count uint32, fns []*btf.Func) ([]btf.TypeID, error) {
	b, err := btf.NewBuilder(nil, nil)
	if err != nil {
		return nil, diag.Wrap(diag.StageBTF, fmt.Errorf("encoding the BTF of the object's kfuncs: %w", err), "")
	}
	ids := make([]btf.TypeID, len(fns))
	for i, fn := range fns {
		id, err := b.Add(fn)
		if err != nil {
			return nil, diag.Wrap(diag.StageBTF, fmt.Errorf("adding kfunc %s to the object's BTF: %w", fn.Name, err), "")
		}
		ids[i] = id + btf.TypeID(count)
	}
	encoded, err := b.Marshal(nil, &btf.MarshalOptions{Order: out.order})
	if err != nil {
		return nil, diag.Wrap(diag.StageBTF, fmt.Errorf("encoding the BTF of the object's kfuncs: %w", err), "")
	}
	add, err := parseRawBTF(encoded)
	if err != nil {
		return nil, diag.Wrap(diag.StageBTF, fmt.Errorf("encoding the BTF of the object's kfuncs: %w", err), bugHint)
	}
	types := bytes.Clone(add.types)
	if _, err := relocateBTFTypes(types, out.order, count, btfLen(len(out.strings))); err != nil {
		return nil, diag.Wrap(diag.StageBTF, fmt.Errorf("encoding the BTF of the object's kfuncs: %w", err), bugHint)
	}
	out.types = append(out.types, types...)
	out.strings = append(out.strings, add.strings...)
	return ids, nil
}

// appendKsymsDatasec appends to out a .ksyms DATASEC listing the types with ids, as libbpf and cilium/ebpf find the
// kfuncs a program calls.
func appendKsymsDatasec(out *rawBTF, ids []btf.TypeID) {
	rec := make([]byte, 12+12*len(ids))
	out.order.PutUint32(rec, btfLen(len(out.strings)))
	out.order.PutUint32(rec[4:], btfKindDatasec<<24|btfLen(len(ids)))
	for i, id := range ids {
		out.order.PutUint32(rec[12+12*i:], uint32(id))
	}
	out.types = append(out.types, rec...)
	out.strings = append(out.strings, ".ksyms\x00"...)
}
