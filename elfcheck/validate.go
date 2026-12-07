// Package elfcheck validates that a file is a BPF ELF object that loaders can load.
package elfcheck

import (
	"debug/dwarf"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf/diag"
)

// Validate checks that the ELF at path is a BPF object that loaders can load: cilium/ebpf's LoadCollectionSpec, which
// generated loaders load objects with, reads it, gives each program a type, and finds a program or a struct_ops map. It also checks what
// loaders leave to the kernel and to the programs: the kernel rejects BTF names that aren't C identifiers, and a
// program would read the addresses in a variable without the relocations loaders don't apply.
func Validate(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return diag.Wrap(diag.StageValidate, fmt.Errorf("reading %s as an ELF object: %w", path, err), "")
	}
	defer func() { _ = f.Close() }()

	if err := validateClassAndMachine(f); err != nil {
		return err
	}
	if err := validateDataRelocations(f); err != nil {
		return err
	}
	if err := validateBTFNames(f); err != nil {
		return err
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return diag.Wrap(diag.StageValidate, fmt.Errorf("loaders can't read the object: %w", err),
			"cilium/ebpf, which generated loaders load objects with, rejects the object; if tinybpf built it from Go, "+
				"this is a tinybpf bug, please report it with the Go source")
	}
	return validateSpec(spec)
}

// validateSpec checks that each of spec's programs has a type, which cilium/ebpf gives a program by its section and
// without which its loaders skip the program, and that spec holds a program, or a struct_ops map, which an object of
// struct_ops maps alone, such as a sched_ext scheduler with the kernel's default operations, holds instead.
func validateSpec(spec *ebpf.CollectionSpec) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		if p := spec.Programs[name]; p.Type == ebpf.UnspecifiedProgram {
			errs = append(errs, fmt.Errorf("program %s is in section %s, which names no program type that loaders know, "+
				"so they would skip it", name, p.SectionName))
		}
	}
	if err := diag.WrapErrors(diag.StageValidate, "program types", errs,
		"put a program in the section of its BPF program type, as libbpf names it, such as kprobe/<function>, "+
			"tracepoint/<category>/<event>, or xdp"); err != nil {
		return err
	}
	if len(spec.Programs) > 0 {
		return nil
	}
	for _, m := range spec.Maps {
		if m.Type == ebpf.StructOpsMap {
			return nil
		}
	}
	return diag.Wrap(diag.StageValidate, errors.New("the object holds no programs or struct_ops maps"),
		"verify input IR contains at least one BPF program function section or a bpf.StructOps variable")
}

// dataAddressHint is the hint for variables whose values hold addresses.
const dataAddressHint = "a loader sets a variable's bytes but does not relocate the addresses in them, so a program " +
	"would read an address the kernel never set: use a const for a string, and a fixed-size array, such as [4]byte or " +
	"[2]uint16, for a string or slice"

// validateDataRelocations rejects relocations in a data section, which a variable whose value holds an address, as a
// Go string, slice, or pointer does, needs: loaders set a variable's bytes without applying them. It names each such
// variable, at its Go line when the object's debug information has it.
func validateDataRelocations(f *elf.File) error {
	var named, generated []string
	for _, rel := range f.Sections {
		if (rel.Type != elf.SHT_REL && rel.Type != elf.SHT_RELA) || int(rel.Info) >= len(f.Sections) ||
			!isDataSection(f.Sections[rel.Info].Name) {
			continue
		}
		offsets, err := relocationOffsets(rel)
		if err != nil {
			return diag.Wrap(diag.StageValidate, fmt.Errorf("reading %s: %w", rel.Name, err), "")
		}
		for _, off := range offsets {
			name := variableAt(f, elf.SectionIndex(rel.Info), off)
			if strings.Contains(name, "$") {
				generated = append(generated, name)
			} else {
				named = append(named, name)
			}
		}
	}
	// TinyGo's own data, such as a slice's elements in main$alloc, holds addresses when a variable does; report it
	// only when no variable does.
	if len(named) == 0 {
		named = generated
	}
	if len(named) == 0 {
		return nil
	}
	lines := declLines(f)
	var errs []error
	for _, name := range compactSorted(named) {
		where := ""
		if line, ok := lines[name]; ok {
			where = " (" + line + ")"
		}
		errs = append(errs, fmt.Errorf("variable %s holds an address, as a Go string, slice, or pointer does, which "+
			"loaders do not relocate%s", name, where))
	}
	return diag.WrapErrors(diag.StageValidate, "data relocations", errs, dataAddressHint)
}

// isDataSection reports whether sec holds variables: .data, .bss, .rodata, or one of their named sections, such as
// .rodata.str1.1, where llc places literals.
func isDataSection(sec string) bool {
	return sec == ".data" || sec == ".bss" || sec == ".rodata" ||
		strings.HasPrefix(sec, ".data.") || strings.HasPrefix(sec, ".rodata.")
}

// relocationOffsets returns the offset each relocation in rel, a REL or RELA section, applies to.
func relocationOffsets(rel *elf.Section) ([]uint64, error) {
	data, err := rel.Data()
	if err != nil {
		return nil, err
	}
	size := 16
	if rel.Type == elf.SHT_RELA {
		size = 24
	}
	if len(data)%size != 0 {
		return nil, errors.New("truncated relocation entries")
	}
	offsets := make([]uint64, 0, len(data)/size)
	for i := 0; i < len(data); i += size {
		offsets = append(offsets, binary.LittleEndian.Uint64(data[i:]))
	}
	return offsets, nil
}

// variableAt returns the name of the symbol of section sec that holds offset off, or the section and offset if no
// symbol does.
func variableAt(f *elf.File, sec elf.SectionIndex, off uint64) string {
	syms, _ := f.Symbols()
	for _, sym := range syms {
		if sym.Section == sec && sym.Name != "" && elf.ST_TYPE(sym.Info) == elf.STT_OBJECT &&
			off >= sym.Value && off < sym.Value+sym.Size {
			return sym.Name
		}
	}
	return fmt.Sprintf("%s+%#x", f.Sections[sec].Name, off)
}

// declLines returns the "<file>:<line>", with the file's base name, each package-level variable in f's debug information is declared at, by name.
func declLines(f *elf.File) map[string]string {
	lines := make(map[string]string)
	d, err := rawDWARF(f)
	if err != nil {
		return lines
	}
	r := d.Reader()
	var files []*dwarf.LineFile
	for {
		e, err := r.Next()
		if err != nil || e == nil {
			return lines
		}
		switch e.Tag {
		case dwarf.TagCompileUnit:
			files = nil
			if lr, err := d.LineReader(e); err == nil && lr != nil {
				files = lr.Files()
			}
		case dwarf.TagVariable:
			if name, line, ok := declLine(e, files); ok {
				if _, seen := lines[name]; !seen {
					lines[name] = line
				}
			}
		}
		if e.Tag != dwarf.TagCompileUnit && e.Children {
			r.SkipChildren()
		}
	}
}

// declLine returns the name of the variable e and the "<file>:<line>", with the file's base name, it is declared at,
// with its file from files, its compile unit's, or false if e lacks either.
func declLine(e *dwarf.Entry, files []*dwarf.LineFile) (string, string, bool) {
	name, _ := e.Val(dwarf.AttrName).(string)
	file, _ := e.Val(dwarf.AttrDeclFile).(int64)
	line, _ := e.Val(dwarf.AttrDeclLine).(int64)
	if name == "" || line <= 0 || file < 0 || int(file) >= len(files) || files[file] == nil {
		return "", "", false
	}
	return name, fmt.Sprintf("%s:%d", filepath.Base(files[file].Name), line), true
}

// rawDWARF returns f's debug information from its sections as they are. debug/elf's DWARF applies an object's
// relocations first, which it can't for BPF; llc's relocations in debug sections are against section symbols, whose
// value is 0, so the offsets in place are already the ones they would give.
func rawDWARF(f *elf.File) (*dwarf.Data, error) {
	section := func(name string) []byte {
		s := f.Section(name)
		if s == nil {
			return nil
		}
		data, _ := s.Data()
		return data
	}
	d, err := dwarf.New(section(".debug_abbrev"), nil, nil, section(".debug_info"), section(".debug_line"), nil,
		section(".debug_ranges"), section(".debug_str"))
	if err != nil {
		return nil, err
	}
	for _, name := range []string{".debug_addr", ".debug_line_str", ".debug_str_offsets", ".debug_rnglists"} {
		if data := section(name); data != nil {
			if err := d.AddSection(name, data); err != nil {
				return nil, err
			}
		}
	}
	return d, nil
}

// compactSorted returns names sorted, without repeats.
func compactSorted(names []string) []string {
	slices.Sort(names)
	return slices.Compact(names)
}

// validateClassAndMachine checks for 64-bit class and EM_BPF machine type.
func validateClassAndMachine(f *elf.File) error {
	if f.Class != elf.ELFCLASS64 {
		return diag.Wrap(diag.StageValidate,
			fmt.Errorf("expected ELFCLASS64, got %s", f.Class),
			"use llc with BPF target")
	}
	if f.Machine != elf.EM_BPF {
		return diag.Wrap(diag.StageValidate,
			fmt.Errorf("expected machine %s, got %s", elf.EM_BPF, f.Machine),
			"ensure llc uses -march=bpf")
	}
	return nil
}
