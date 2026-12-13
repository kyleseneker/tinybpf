package object

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// btfMagic is the first field of a BTF header.
const btfMagic = 0xeB9F

// btfHeaderLen is the length of the BTF header this file reads: magic, version, flags, hdr_len, type_off,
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

// rawBTF is a .BTF section's type and string sections, in its byte order.
type rawBTF struct {
	order   binary.ByteOrder
	types   []byte
	strings []byte
}

// parseRawBTF splits a .BTF section into its type section and string section.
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
		types:   data[typeOff : typeOff+typeLen],
		strings: data[strOff : strOff+strLen],
	}, nil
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

// btfRecord is a type's record in a BTF type section: its common fields, name_off, info, and a size or a type, at
// off, and after them extra bytes of data, for vlen entries of kind's.
type btfRecord struct {
	off, kind, vlen, extra int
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
		if rec.extra, err = btfRecordExtra(rec.kind, rec.vlen); err != nil {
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

// btfRecordExtra returns, for a type record of kind with vlen entries, the length of the data after its common fields.
func btfRecordExtra(kind, vlen int) (int, error) {
	switch kind {
	case btfKindPtr, btfKindTypedef, btfKindVolatile, btfKindConst, btfKindRestrict, btfKindFunc, btfKindTypeTag,
		btfKindFwd, btfKindFloat:
		return 0, nil
	case btfKindVar, btfKindDeclTag, btfKindInt:
		return 4, nil
	case btfKindFuncProto, btfKindEnum:
		return 8 * vlen, nil
	case btfKindArray:
		return 12, nil
	case btfKindStruct, btfKindUnion, btfKindDatasec, btfKindEnum64:
		return 12 * vlen, nil
	}
	return 0, fmt.Errorf("unknown kind %d", kind)
}
