package elfcheck

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
)

// BTF type kinds, from include/uapi/linux/btf.h.
const (
	btfKindInt = iota + 1
	btfKindPtr
	btfKindArray
	btfKindStruct
	btfKindUnion
	btfKindEnum
	btfKindFwd
	btfKindTypedef
	btfKindVolatile
	btfKindConst
	btfKindRestrict
	btfKindFunc
	btfKindFuncProto
	btfKindVar
	btfKindDatasec
	btfKindFloat
	btfKindDeclTag
	btfKindTypeTag
	btfKindEnum64
)

// btfKindNames names the BTF kinds in error messages.
var btfKindNames = map[uint32]string{
	btfKindInt: "INT", btfKindPtr: "PTR", btfKindArray: "ARRAY", btfKindStruct: "STRUCT", btfKindUnion: "UNION",
	btfKindEnum: "ENUM", btfKindFwd: "FWD", btfKindTypedef: "TYPEDEF", btfKindVolatile: "VOLATILE",
	btfKindConst: "CONST", btfKindRestrict: "RESTRICT", btfKindFunc: "FUNC", btfKindFuncProto: "FUNC_PROTO",
	btfKindVar: "VAR", btfKindDatasec: "DATASEC", btfKindFloat: "FLOAT", btfKindDeclTag: "DECL_TAG",
	btfKindTypeTag: "TYPE_TAG", btfKindEnum64: "ENUM64",
}

// btfMaxNameLen is the longest name every supported kernel accepts: KSYM_NAME_LEN is 128 before Linux 6.1.
const btfMaxNameLen = 127

// btfHeaderLen is the size of struct btf_header.
const btfHeaderLen = 24

// validateBTFNames rejects BTF names the kernel would reject when loading the object, so the build fails rather
// than the load.
func validateBTFNames(f *elf.File) error {
	sec := f.Section(".BTF")
	if sec == nil {
		return nil
	}
	data, err := sec.Data()
	if err != nil {
		return fail.Wrap(diag.StageValidate, fmt.Errorf("reading the .BTF section: %w", err), "")
	}
	if err := checkBTFNames(data); err != nil {
		return fail.Wrap(diag.StageValidate, err,
			"the kernel rejects this BTF when loading the object; "+fail.BugHint)
	}
	return nil
}

// btfReader walks the type and string sections of raw BTF.
type btfReader struct {
	order   binary.ByteOrder
	types   []byte
	strings []byte
}

// checkBTFNames checks every name in raw BTF against the rules of every supported kernel's BTF verifier.
func checkBTFNames(data []byte) error {
	r, err := newBTFReader(data)
	if err != nil {
		return err
	}
	for id, off := 1, 0; off < len(r.types); id++ {
		if off+12 > len(r.types) {
			return fmt.Errorf("BTF type %d: truncated", id)
		}
		nameOff := r.order.Uint32(r.types[off:])
		info := r.order.Uint32(r.types[off+4:])
		kind, vlen := (info>>24)&0x1f, int(info&0xffff)
		trailer, err := btfTrailerLen(kind, vlen)
		if err != nil {
			return fmt.Errorf("BTF type %d: %w", id, err)
		}
		if off+12+trailer > len(r.types) {
			return fmt.Errorf("BTF type %d: truncated", id)
		}
		if err := r.checkType(kind, nameOff, r.types[off+12:off+12+trailer], vlen); err != nil {
			return fmt.Errorf("BTF type %d: %w", id, err)
		}
		off += 12 + trailer
	}
	return nil
}

// newBTFReader parses the BTF header, whose magic gives the byte order.
func newBTFReader(data []byte) (*btfReader, error) {
	if len(data) < btfHeaderLen {
		return nil, errors.New("BTF: truncated header")
	}
	var order binary.ByteOrder
	switch {
	case binary.LittleEndian.Uint16(data) == 0xeb9f:
		order = binary.LittleEndian
	case binary.BigEndian.Uint16(data) == 0xeb9f:
		order = binary.BigEndian
	default:
		return nil, errors.New("BTF: bad magic")
	}
	hdrLen := order.Uint32(data[4:])
	typeOff, typeLen := order.Uint32(data[8:]), order.Uint32(data[12:])
	strOff, strLen := order.Uint32(data[16:]), order.Uint32(data[20:])
	body := uint64(len(data)) - uint64(hdrLen)
	if uint64(hdrLen) > uint64(len(data)) || uint64(typeOff)+uint64(typeLen) > body || uint64(strOff)+uint64(strLen) > body {
		return nil, errors.New("BTF: sections out of bounds")
	}
	base := data[hdrLen:]
	return &btfReader{
		order:   order,
		types:   base[typeOff : typeOff+typeLen],
		strings: base[strOff : strOff+strLen],
	}, nil
}

// btfTrailerLen returns the size of the kind-specific data after a struct btf_type.
func btfTrailerLen(kind uint32, vlen int) (int, error) {
	switch kind {
	case btfKindInt, btfKindVar, btfKindDeclTag:
		return 4, nil
	case btfKindArray:
		return 12, nil
	case btfKindStruct, btfKindUnion, btfKindDatasec, btfKindEnum64:
		return 12 * vlen, nil
	case btfKindEnum, btfKindFuncProto:
		return 8 * vlen, nil
	case btfKindPtr, btfKindFwd, btfKindTypedef, btfKindVolatile, btfKindConst, btfKindRestrict, btfKindFunc,
		btfKindFloat, btfKindTypeTag:
		return 0, nil
	}
	return 0, fmt.Errorf("unknown kind %d", kind)
}

// checkType applies the kernel's name rules for one type and the members, enumerators, or parameters after it.
func (r *btfReader) checkType(kind, nameOff uint32, trailer []byte, vlen int) error {
	kindName := btfKindNames[kind]
	name, err := r.name(nameOff)
	if err != nil {
		return err
	}
	switch kind {
	case btfKindPtr, btfKindArray, btfKindVolatile, btfKindConst, btfKindRestrict, btfKindFuncProto:
		if name != "" {
			return fmt.Errorf("%s has name %q; the kernel requires none", kindName, name)
		}
	case btfKindTypedef, btfKindFwd, btfKindFunc, btfKindVar:
		if !validBTFIdentifier(name) {
			return invalidName(kindName, name)
		}
	case btfKindStruct, btfKindUnion, btfKindEnum, btfKindEnum64:
		if name != "" && !validBTFIdentifier(name) {
			return invalidName(kindName, name)
		}
	case btfKindDatasec:
		if !validBTFSectionName(name) {
			return invalidName(kindName, name)
		}
	}

	switch kind {
	case btfKindStruct, btfKindUnion:
		return r.checkMembers(kindName, name, trailer, vlen, 12, true)
	case btfKindEnum:
		return r.checkMembers(kindName, name, trailer, vlen, 8, false)
	case btfKindEnum64:
		return r.checkMembers(kindName, name, trailer, vlen, 12, false)
	case btfKindFuncProto:
		return r.checkMembers(kindName, name, trailer, vlen, 8, true)
	}
	return nil
}

// checkMembers checks the names of the members, enumerators, or parameters after a type; each starts with a name offset.
func (r *btfReader) checkMembers(kindName, typeName string, trailer []byte, vlen, size int, optional bool) error {
	for i := range vlen {
		member, err := r.name(r.order.Uint32(trailer[i*size:]))
		if err != nil {
			return err
		}
		if (member != "" || !optional) && !validBTFIdentifier(member) {
			return fmt.Errorf("%s %q member %d has name %q, which the kernel rejects", kindName, typeName, i, member)
		}
	}
	return nil
}

// name returns the NUL-terminated string at off in the string section.
func (r *btfReader) name(off uint32) (string, error) {
	if uint64(off) >= uint64(len(r.strings)) {
		return "", fmt.Errorf("name offset %d out of bounds", off)
	}
	s := r.strings[off:]
	if end := bytes.IndexByte(s, 0); end >= 0 {
		s = s[:end]
	}
	return string(s), nil
}

// invalidName reports a type name the kernel rejects.
func invalidName(kindName, name string) error {
	return fmt.Errorf("%s has name %q, which the kernel rejects", kindName, name)
}

// validBTFIdentifier reports whether every supported kernel accepts name for a type, member, function, or variable:
// a letter or underscore, then letters, digits, and underscores. Kernels before 6.4 also reject dots.
func validBTFIdentifier(name string) bool {
	if name == "" || len(name) > btfMaxNameLen {
		return false
	}
	for i := range len(name) {
		c := name[i]
		letter := c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// validBTFSectionName reports whether every supported kernel accepts name for a DATASEC: identifier characters and
// dots, as kernels before 6.4 require; newer kernels accept any printable character.
func validBTFSectionName(name string) bool {
	if name == "" || len(name) > btfMaxNameLen {
		return false
	}
	for i := range len(name) {
		c := name[i]
		letter := c == '_' || c == '.' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}
