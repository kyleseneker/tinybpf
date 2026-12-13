// Package object reads ELF objects: the BPF objects tinybpf builds, which it checks and rewrites, and the objects whose
// bitcode tinybpf links. It reads an object's bytes once, and gives debug/elf and cilium/ebpf, which generated loaders
// load objects with, the same bytes.
package object

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf/btf"
)

// File is an ELF object: its bytes, and debug/elf's reading of them.
type File struct {
	data []byte
	elf  *elf.File
}

// Read reads the object at path.
func Read(path string) (*File, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("reading %s as an ELF object: %w", path, err)
	}
	f, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("reading %s as an ELF object: %w", path, err)
	}
	return f, nil
}

// Parse reads the object whose bytes are data.
func Parse(data []byte) (*File, error) {
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return &File{data: data, elf: f}, nil
}

// Bytes returns the object's bytes.
func (f *File) Bytes() []byte {
	return f.data
}

// section returns the contents of the section named name, or nil if f has none.
func (f *File) section(name string) ([]byte, error) {
	s := f.elf.Section(name)
	if s == nil {
		return nil, nil
	}
	return s.Data()
}

// symbols returns f's symbols, or none if it has no symbol table.
func (f *File) symbols() ([]elf.Symbol, error) {
	syms, err := f.elf.Symbols()
	if errors.Is(err, elf.ErrNoSymbols) {
		return nil, nil
	}
	return syms, err
}

// HasBTF reports whether f has a .BTF section that cilium/ebpf reads.
func (f *File) HasBTF() bool {
	raw, err := f.section(".BTF")
	if err != nil || raw == nil {
		return false
	}
	_, err = btf.LoadSpecFromReader(bytes.NewReader(raw))
	return err == nil
}

// Bitcode returns the LLVM bitcode f embeds in its .llvmbc section, where clang -fembed-bitcode puts it.
func (f *File) Bitcode() ([]byte, error) {
	bc, err := f.section(".llvmbc")
	if err != nil {
		return nil, err
	}
	if len(bc) == 0 {
		return nil, errors.New("it has no LLVM bitcode in a .llvmbc section")
	}
	return bc, nil
}

// Kfuncs returns the names of the functions f calls without defining them, in the order of its symbol table: its
// undefined symbols but the variables its BTF declares, a //go:extern kernel symbol or kconfig variable. Helpers are
// calls to their numbers, not symbols, so in an object tinybpf builds these are kfuncs.
func (f *File) Kfuncs() ([]string, error) {
	syms, err := f.symbols()
	if err != nil {
		return nil, err
	}
	vars, err := f.btfVars()
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, s := range syms {
		if s.Section != elf.SHN_UNDEF || s.Name == "" || seen[s.Name] || vars[s.Name] {
			continue
		}
		if typ := elf.ST_TYPE(s.Info); typ != elf.STT_NOTYPE && typ != elf.STT_FUNC {
			continue
		}
		seen[s.Name] = true
		out = append(out, s.Name)
	}
	return out, nil
}

// btfVars returns the names of the variables f's BTF declares, or none if f has no .BTF section.
func (f *File) btfVars() (map[string]bool, error) {
	raw, err := f.section(".BTF")
	if err != nil || raw == nil {
		return nil, err
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("reading the .BTF section: %w", err)
	}
	vars := make(map[string]bool)
	for typ, err := range spec.All() {
		if err != nil {
			return nil, fmt.Errorf("reading the .BTF section: %w", err)
		}
		if v, ok := typ.(*btf.Var); ok {
			vars[v.Name] = true
		}
	}
	return vars, nil
}

// relocation is an entry of a REL or RELA section: the offset it applies at, the index of its symbol, and its type.
type relocation struct {
	off      uint64
	sym, typ uint32
}

// isRelocation reports whether a section of type t holds relocations, whose sh_info is the section they apply to.
func isRelocation(t elf.SectionType) bool {
	return t == elf.SHT_REL || t == elf.SHT_RELA
}

// relocationSize returns the size of an entry of a relocation section of type t.
func relocationSize(t elf.SectionType) int {
	if t == elf.SHT_RELA {
		return elf64RelaSize
	}
	return elf64RelSize
}

// readRelocations returns the entries of data, the contents of a relocation section of type t, in order.
func readRelocations(data []byte, t elf.SectionType, order binary.ByteOrder) ([]relocation, error) {
	size := relocationSize(t)
	if len(data)%size != 0 {
		return nil, errors.New("relocation section has a truncated entry")
	}
	rels := make([]relocation, 0, len(data)/size)
	for off := 0; off < len(data); off += size {
		info := order.Uint64(data[off+8:])
		rels = append(rels, relocation{off: order.Uint64(data[off:]), sym: uint32(info >> 32), typ: uint32(info)}) //nolint:gosec // r_info packs two 32-bit fields
	}
	return rels, nil
}
