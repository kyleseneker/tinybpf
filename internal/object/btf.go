package object

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/cilium/ebpf/btf"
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

// btfKindNames names the BTF kinds in error messages.
var btfKindNames = map[int]string{
	btfKindInt: "INT", btfKindPtr: "PTR", btfKindArray: "ARRAY", btfKindStruct: "STRUCT", btfKindUnion: "UNION",
	btfKindEnum: "ENUM", btfKindFwd: "FWD", btfKindTypedef: "TYPEDEF", btfKindVolatile: "VOLATILE",
	btfKindConst: "CONST", btfKindRestrict: "RESTRICT", btfKindFunc: "FUNC", btfKindFuncProto: "FUNC_PROTO",
	btfKindVar: "VAR", btfKindDatasec: "DATASEC", btfKindFloat: "FLOAT", btfKindDeclTag: "DECL_TAG",
	btfKindTypeTag: "TYPE_TAG", btfKindEnum64: "ENUM64",
}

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

// name returns the string at off in r's string section.
func (r *rawBTF) name(off uint32) (string, error) {
	if uint64(off) >= uint64(len(r.strings)) {
		return "", fmt.Errorf("name offset %d is outside the string section", off)
	}
	s := r.strings[off:]
	if end := bytes.IndexByte(s, 0); end >= 0 {
		s = s[:end]
	}
	return string(s), nil
}

// btfLen returns n, the length of part of a BTF section or an offset into it, as the 32-bit value BTF holds. A length
// that does not fit makes the whole section too large, which encode rejects.
func btfLen(n int) uint32 {
	return uint32(n) //nolint:gosec // encode rejects a section too large for 32-bit lengths and offsets
}

// btfRecord is a type's record in a BTF type section: its common fields, name_off, info, and a size or a type, at
// off, and after them extra bytes of data, for vlen entries of kind's.
type btfRecord struct {
	off, kind, vlen, extra int
	// refersToType reports whether its third common field refers to a type rather than giving a size.
	refersToType bool
}

// btfRecords returns the records of types, a BTF type section, in order: the first is type 1's.
func btfRecords(types []byte, order binary.ByteOrder) ([]btfRecord, error) {
	var records []btfRecord
	for off := 0; off < len(types); {
		id := len(records) + 1
		if off+12 > len(types) {
			return nil, fmt.Errorf("BTF type %d is truncated", id)
		}
		info := order.Uint32(types[off+4:])
		rec := btfRecord{off: off, kind: int(info >> 24 & 0x1f), vlen: int(info & 0xffff)}
		var err error
		if rec.extra, rec.refersToType, err = btfRecordLayout(rec.kind, rec.vlen); err != nil {
			return nil, fmt.Errorf("BTF type %d has %w", id, err)
		}
		if off+12+rec.extra > len(types) {
			return nil, fmt.Errorf("BTF type %d is truncated", id)
		}
		records = append(records, rec)
		off += 12 + rec.extra
	}
	return records, nil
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

// relocateBTFData relocates the type references and name offsets in the extra bytes of data that follow a type
// record's common fields, for a record of kind, with typeRef and nameRef, which each relocate the field at an offset.
func relocateBTFData(kind, data, extra int, typeRef, nameRef func(at int)) {
	switch kind {
	case btfKindArray:
		typeRef(data)
		typeRef(data + 4)
	case btfKindStruct, btfKindUnion:
		for m := data; m < data+extra; m += 12 {
			nameRef(m)
			typeRef(m + 4)
		}
	case btfKindEnum, btfKindEnum64:
		step := 8
		if kind == btfKindEnum64 {
			step = 12
		}
		for m := data; m < data+extra; m += step {
			nameRef(m)
		}
	case btfKindFuncProto:
		for p := data; p < data+extra; p += 8 {
			nameRef(p)
			typeRef(p + 4)
		}
	case btfKindDatasec:
		for v := data; v < data+extra; v += 12 {
			typeRef(v)
		}
	}
}

// relocateBTFTypes replaces each reference to a type other than void in types, a BTF type section, with typeID's
// result for it and adds strShift to each name offset other than the empty name's, and returns its records.
func relocateBTFTypes(types []byte, order binary.ByteOrder, typeID func(btf.TypeID) btf.TypeID, strShift uint32) ([]btfRecord, error) {
	records, err := btfRecords(types, order)
	if err != nil {
		return nil, err
	}
	typeRef := func(at int) {
		if v := order.Uint32(types[at:]); v != 0 {
			order.PutUint32(types[at:], uint32(typeID(btf.TypeID(v))))
		}
	}
	nameRef := func(at int) {
		if v := order.Uint32(types[at:]); v != 0 {
			order.PutUint32(types[at:], v+strShift)
		}
	}
	for _, rec := range records {
		nameRef(rec.off)
		if rec.refersToType {
			typeRef(rec.off + 8)
		}
		relocateBTFData(rec.kind, rec.off+12, rec.extra, typeRef, nameRef)
	}
	return records, nil
}
