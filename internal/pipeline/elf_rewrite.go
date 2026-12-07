package pipeline

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// isDWARF reports whether an ELF section holds DWARF, which loaders ignore: the object's BTF carries what they use of
// it, its types and line information, and llvm-objdump -S shows a program's source from BTF's line information.
func isDWARF(name string) bool {
	return strings.HasPrefix(name, ".debug_")
}

// shtLLVMAddrsig is SHT_LLVM_ADDRSIG, whose section lists the indexes of symbols whose address a program takes.
const shtLLVMAddrsig = elf.SectionType(0x6fff4c03)

// Sizes of ELF64 records.
const (
	elf64HeaderSize  = 64
	elf64SectionSize = 64
	elf64SymSize     = 24
	elf64RelSize     = 16
	elf64RelaSize    = 24
)

// droppedSym marks a symbol rewriteELF drops, in the map from old symbol indexes to new.
const droppedSym = ^uint32(0)

// rewriteELF returns the ELF64 relocatable object data without the sections drop reports, and with the contents of
// each section that replace names, as llvm-objcopy --remove-section and --update-section do: a dropped section's
// relocation sections and symbols go with it, and the section and symbol indexes the rest refer to are renumbered.
func rewriteELF(data []byte, drop func(name string) bool, replace map[string][]byte) ([]byte, error) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if f.Class != elf.ELFCLASS64 || f.Type != elf.ET_REL {
		return nil, fmt.Errorf("not an ELF64 relocatable object: %s %s", f.Class, f.Type)
	}
	e := elfRewrite{data: data, order: f.ByteOrder, sections: f.Sections}
	if err := e.readHeaders(); err != nil {
		return nil, err
	}
	if err := e.remove(drop); err != nil {
		return nil, err
	}
	if err := e.renumberSymbols(); err != nil {
		return nil, err
	}
	if err := e.renumberRelocations(); err != nil {
		return nil, err
	}
	if err := e.replace(replace); err != nil {
		return nil, err
	}
	return e.write()
}

// elfRewrite is an object rewriteELF rewrites.
type elfRewrite struct {
	data     []byte
	order    binary.ByteOrder
	sections []*elf.Section
	hdr      elf.Header64
	shdrs    []elf.Section64 // the section headers, as rewriteELF changes them
	removed  []bool
	newIndex []uint16 // each kept section's new index, below SHN_LORESERVE as readHeaders checks the count is
	kept     uint16   // the number of kept sections
	contents [][]byte // each section's new contents, or nil for its old
	symtab   int      // the index of the symbol table, or -1
	symIndex []uint32 // each symbol's new index, or droppedSym
}

// readHeaders reads the object's ELF header and section headers.
func (e *elfRewrite) readHeaders() error {
	if err := binary.Read(bytes.NewReader(e.data), e.order, &e.hdr); err != nil {
		return err
	}
	n := len(e.sections)
	switch {
	case e.hdr.Phnum != 0:
		return errors.New("relocatable object has program headers")
	case int(e.hdr.Shnum) != n || e.hdr.Shstrndx >= uint16(elf.SHN_LORESERVE):
		return errors.New("object uses extended section numbering")
	}
	end := e.hdr.Shoff + uint64(n)*elf64SectionSize
	if end > uint64(len(e.data)) || end < e.hdr.Shoff {
		return errors.New("section headers out of range")
	}
	e.shdrs = make([]elf.Section64, n)
	if err := binary.Read(bytes.NewReader(e.data[e.hdr.Shoff:end]), e.order, e.shdrs); err != nil {
		return err
	}
	e.symtab = -1
	for i, s := range e.sections {
		switch s.Type {
		case elf.SHT_GROUP:
			return fmt.Errorf("section %s is a group, whose members rewriting would renumber", s.Name)
		case elf.SHT_SYMTAB:
			if e.symtab >= 0 {
				return errors.New("object has two symbol tables")
			}
			e.symtab = i
		}
	}
	return nil
}

// remove marks the sections drop reports removed, with the relocation sections of each, and the address-significance
// table if a symbol is in one, as its symbol indexes would change; and gives each kept section its new index.
func (e *elfRewrite) remove(drop func(name string) bool) error {
	n := len(e.sections)
	e.removed = make([]bool, n)
	for i, s := range e.sections {
		e.removed[i] = i > 0 && drop != nil && drop(s.Name)
	}
	for i, s := range e.sections {
		if isRelocation(s.Type) && int(s.Info) < n && e.removed[s.Info] {
			e.removed[i] = true
		}
	}
	if err := e.removeAddrsig(); err != nil {
		return err
	}
	if err := e.checkLinks(); err != nil {
		return err
	}
	e.newIndex = make([]uint16, n)
	for i := range n {
		if !e.removed[i] {
			e.newIndex[i] = e.kept
			e.kept++
		}
	}
	e.contents = make([][]byte, n)
	return nil
}

// checkLinks fails if a kept section, or the ELF header, refers to a removed section by its sh_link or e_shstrndx.
func (e *elfRewrite) checkLinks() error {
	for i, s := range e.sections {
		if !e.removed[i] && s.Link != 0 && int(s.Link) < len(e.sections) && e.removed[s.Link] {
			return fmt.Errorf("section %s links to %s, which is removed", s.Name, e.sections[s.Link].Name)
		}
	}
	if e.removed[e.hdr.Shstrndx] {
		return errors.New("the section name table is removed")
	}
	return nil
}

// removeAddrsig marks the address-significance table removed if a symbol is in a removed section.
func (e *elfRewrite) removeAddrsig() error {
	syms, err := e.symbols()
	if err != nil {
		return err
	}
	for _, sym := range syms {
		if shndx := elf.SectionIndex(sym.Shndx); shndx != elf.SHN_UNDEF && shndx < elf.SHN_LORESERVE && e.removed[shndx] {
			for i, s := range e.sections {
				e.removed[i] = e.removed[i] || s.Type == shtLLVMAddrsig
			}
			return nil
		}
	}
	return nil
}

// symbols returns the symbol table's entries, with their section indexes checked, or none if it has no symbol table.
func (e *elfRewrite) symbols() ([]elf.Sym64, error) {
	if e.symtab < 0 {
		return nil, nil
	}
	raw, err := e.sectionData(e.symtab)
	if err != nil {
		return nil, err
	}
	syms := make([]elf.Sym64, len(raw)/elf64SymSize)
	if err := binary.Read(bytes.NewReader(raw[:len(syms)*elf64SymSize]), e.order, syms); err != nil {
		return nil, err
	}
	for j, sym := range syms {
		switch shndx := elf.SectionIndex(sym.Shndx); {
		case shndx == elf.SHN_XINDEX:
			return nil, errors.New("symbol table uses extended section indexes")
		case shndx < elf.SHN_LORESERVE && int(shndx) >= len(e.sections):
			return nil, fmt.Errorf("symbol %d is in section %d, which doesn't exist", j, shndx)
		}
	}
	return syms, nil
}

// isRelocation reports whether a section of type t holds relocations, whose sh_info is the section they apply to.
func isRelocation(t elf.SectionType) bool {
	return t == elf.SHT_REL || t == elf.SHT_RELA
}

// sectionData returns the contents of section i in the object.
func (e *elfRewrite) sectionData(i int) ([]byte, error) {
	sh := e.shdrs[i]
	if elf.SectionType(sh.Type) == elf.SHT_NOBITS {
		return nil, nil
	}
	end := sh.Off + sh.Size
	if end > uint64(len(e.data)) || end < sh.Off {
		return nil, fmt.Errorf("section %s out of range", e.sections[i].Name)
	}
	return e.data[sh.Off:end], nil
}

// renumberSymbols drops the symbols of removed sections from the symbol table, and renumbers the section indexes of
// the rest.
func (e *elfRewrite) renumberSymbols() error {
	syms, err := e.symbols()
	if err != nil || syms == nil {
		return err
	}
	e.symIndex = make([]uint32, len(syms))
	var out bytes.Buffer
	var kept, locals uint32
	for j, sym := range syms {
		if shndx := elf.SectionIndex(sym.Shndx); shndx != elf.SHN_UNDEF && shndx < elf.SHN_LORESERVE {
			if e.removed[shndx] {
				e.symIndex[j] = droppedSym
				continue
			}
			sym.Shndx = e.newIndex[shndx]
		}
		e.symIndex[j] = kept
		if uint32(j) < e.shdrs[e.symtab].Info {
			locals++
		}
		kept++
		if err := binary.Write(&out, e.order, sym); err != nil {
			return err
		}
	}
	e.contents[e.symtab] = out.Bytes()
	e.shdrs[e.symtab].Info = locals
	return nil
}

// renumberRelocations renumbers the symbol each kept relocation refers to, and the sections a relocation section
// applies to and takes its symbols from.
func (e *elfRewrite) renumberRelocations() error {
	for i, s := range e.sections {
		if e.removed[i] || !isRelocation(s.Type) {
			continue
		}
		if int(s.Link) != e.symtab {
			return fmt.Errorf("relocation section %s doesn't use the symbol table", s.Name)
		}
		raw, err := e.sectionData(i)
		if err != nil {
			return err
		}
		size := elf64RelSize
		if s.Type == elf.SHT_RELA {
			size = elf64RelaSize
		}
		out := bytes.Clone(raw)
		for off := 0; off+size <= len(out); off += size {
			info := e.order.Uint64(out[off+8:])
			sym := info >> 32
			if sym >= uint64(len(e.symIndex)) || e.symIndex[sym] == droppedSym {
				return fmt.Errorf("relocation in %s refers to symbol %d, of a removed section", s.Name, sym)
			}
			e.order.PutUint64(out[off+8:], uint64(e.symIndex[sym])<<32|info&0xffffffff)
		}
		e.contents[i] = out
	}
	return nil
}

// replace gives each section replace names its new contents.
func (e *elfRewrite) replace(replace map[string][]byte) error {
	for name, data := range replace {
		i := -1
		for j, s := range e.sections {
			if s.Name == name && !e.removed[j] {
				i = j
			}
		}
		if i < 0 {
			return fmt.Errorf("object has no section %s", name)
		}
		if e.sections[i].Type == elf.SHT_NOBITS {
			return fmt.Errorf("section %s has no contents to replace", name)
		}
		e.contents[i] = data
	}
	return nil
}

// write lays the kept sections out after the ELF header, each at its alignment, and the section headers after them,
// with the section indexes they refer to renumbered.
func (e *elfRewrite) write() ([]byte, error) {
	var out bytes.Buffer
	out.Write(make([]byte, elf64HeaderSize))
	var shdrs []elf.Section64
	for i, s := range e.sections {
		if e.removed[i] {
			continue
		}
		sh := e.shdrs[i]
		if i > 0 {
			if sh.Link != 0 {
				sh.Link = uint32(e.newIndex[sh.Link])
			}
			if isRelocation(s.Type) || sh.Flags&uint64(elf.SHF_INFO_LINK) != 0 {
				sh.Info = uint32(e.newIndex[sh.Info])
			}
			body := e.contents[i]
			if body == nil {
				var err error
				if body, err = e.sectionData(i); err != nil {
					return nil, err
				}
			}
			pad(&out, max(sh.Addralign, 1))
			sh.Off = bufLen(&out)
			if s.Type != elf.SHT_NOBITS {
				out.Write(body)
				sh.Size = uint64(len(body))
			}
		}
		shdrs = append(shdrs, sh)
	}
	pad(&out, 8)
	hdr := e.hdr
	hdr.Shoff = bufLen(&out)
	hdr.Shnum = e.kept
	hdr.Shstrndx = e.newIndex[hdr.Shstrndx]
	if err := binary.Write(&out, e.order, shdrs); err != nil {
		return nil, err
	}
	result := out.Bytes()
	var h bytes.Buffer
	if err := binary.Write(&h, e.order, hdr); err != nil {
		return nil, err
	}
	copy(result, h.Bytes())
	return result, nil
}

// bufLen returns the length of out, as an ELF offset.
func bufLen(out *bytes.Buffer) uint64 {
	return uint64(out.Len()) //nolint:gosec // a length is never negative
}

// pad writes zeros to out up to a multiple of align.
func pad(out *bytes.Buffer, align uint64) {
	if r := bufLen(out) % align; r != 0 {
		out.Write(make([]byte, align-r))
	}
}

// rewriteELFFile rewrites the ELF object at path as rewriteELF does.
func rewriteELFFile(path string, drop func(name string) bool, replace map[string][]byte) error {
	path = filepath.Clean(path)
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	out, err := rewriteELF(data, drop, replace)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, info.Mode().Perm()) //nolint:gosec // path is the build's object, just read
}
