package object

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
)

// BTFMaxNameLen is the longest name every supported kernel accepts: KSYM_NAME_LEN is 128 before Linux 6.1.
const BTFMaxNameLen = 127

// validateBTFNames rejects BTF names the kernel would reject when loading the object, so the build fails rather
// than the load. It rejects a second .BTF section too, since debug/elf reads the first and cilium/ebpf the last.
func validateBTFNames(f *File) error {
	n := 0
	for _, s := range f.elf.Sections {
		if s.Name == ".BTF" {
			n++
		}
	}
	if n > 1 {
		return fail.Wrap(diag.StageValidate, fmt.Errorf("the object has %d .BTF sections", n),
			"loaders read only one of them; no compiler or linker writes a second")
	}
	data, err := f.section(".BTF")
	if err != nil {
		return fail.Wrap(diag.StageValidate, fmt.Errorf("reading the .BTF section: %w", err), "")
	}
	if data == nil {
		return nil
	}
	if err := checkBTFNames(data); err != nil {
		return fail.Wrap(diag.StageValidate, err,
			"the kernel rejects this BTF when loading the object; "+fail.BugHint)
	}
	return nil
}

// checkBTFNames checks every name in raw BTF against the rules of every supported kernel's BTF verifier.
func checkBTFNames(data []byte) error {
	r, err := parseRawBTF(data)
	if err != nil {
		return err
	}
	records, err := btfRecords(r.types, r.order)
	if err != nil {
		return err
	}
	for i, rec := range records {
		if err := r.checkNames(rec); err != nil {
			return fmt.Errorf("BTF type %d: %w", i+1, err)
		}
	}
	return nil
}

// checkNames applies the kernel's name rules to the type of rec and the members, enumerators, or parameters after it.
func (r *rawBTF) checkNames(rec btfRecord) error {
	kindName := btfKindNames[rec.kind]
	name, err := r.name(r.order.Uint32(r.types[rec.off:]))
	if err != nil {
		return err
	}
	switch rec.kind {
	case btfKindPtr, btfKindArray, btfKindVolatile, btfKindConst, btfKindRestrict, btfKindFuncProto:
		if name != "" {
			return fmt.Errorf("%s has name %q; the kernel requires none", kindName, name)
		}
	case btfKindTypedef, btfKindFwd, btfKindFunc, btfKindVar:
		if !ValidBTFIdentifier(name) {
			return invalidName(kindName, name)
		}
	case btfKindStruct, btfKindUnion, btfKindEnum, btfKindEnum64:
		if name != "" && !ValidBTFIdentifier(name) {
			return invalidName(kindName, name)
		}
	case btfKindDatasec:
		if !validBTFSectionName(name) {
			return invalidName(kindName, name)
		}
	}

	data := r.types[rec.off+12 : rec.off+12+rec.extra]
	switch rec.kind {
	case btfKindStruct, btfKindUnion, btfKindFuncProto:
		return r.checkMembers(kindName, name, data, rec.vlen, true)
	case btfKindEnum, btfKindEnum64:
		return r.checkMembers(kindName, name, data, rec.vlen, false)
	}
	return nil
}

// checkMembers checks the names of the vlen members, enumerators, or parameters in data, the data after a type's
// record, each of which starts with a name offset; optional reports whether they may have none.
func (r *rawBTF) checkMembers(kindName, typeName string, data []byte, vlen int, optional bool) error {
	for i := range vlen {
		size := len(data) / vlen
		member, err := r.name(r.order.Uint32(data[i*size:]))
		if err != nil {
			return err
		}
		if (member != "" || !optional) && !ValidBTFIdentifier(member) {
			return fmt.Errorf("%s %q member %d has name %q, which the kernel rejects", kindName, typeName, i, member)
		}
	}
	return nil
}

// invalidName reports a type name the kernel rejects.
func invalidName(kindName, name string) error {
	return fmt.Errorf("%s has name %q, which the kernel rejects", kindName, name)
}

// ValidBTFIdentifier reports whether every supported kernel accepts name for a type, member, function, or variable:
// a letter or underscore, then letters, digits, and underscores. Kernels before 6.4 also reject dots.
func ValidBTFIdentifier(name string) bool {
	if name == "" || len(name) > BTFMaxNameLen {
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
	if name == "" || len(name) > BTFMaxNameLen {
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
