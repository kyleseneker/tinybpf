package object

import (
	"bytes"
	"debug/dwarf"
	"debug/elf"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/progtype"
)

// Validate checks that f is a BPF object that loaders can load, and returns what it holds for them: cilium/ebpf's
// LoadCollectionSpec, which generated loaders load objects with, reads it, gives each program a type, and finds a
// program or a struct_ops map. It also checks what loaders leave to the kernel and to the programs: the kernel rejects
// BTF names that aren't C identifiers and calls of functions through values, no loader finds a function that f neither
// defines nor declares as the kernel's, and a program would read the addresses in a variable without the relocations
// loaders don't apply. It names such a variable at its Go line from the DWARF of debug: f, or the object f was
// rewritten from without it.
func Validate(f, debug *File) (*Contents, error) {
	if err := validateClassAndMachine(f); err != nil {
		return nil, err
	}
	if err := validateDataRelocations(f, debug); err != nil {
		return nil, err
	}
	if err := validateBTFNames(f); err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(f.data))
	if err != nil {
		return nil, fail.Wrap(diag.StageValidate, fmt.Errorf("loaders can't read the object: %w", err),
			"cilium/ebpf, which generated loaders load objects with, rejects the object; if tinybpf built it from Go, "+
				fail.BugHint)
	}
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	if err := validateCalls(spec); err != nil {
		return nil, err
	}
	c, err := contentsOf(f, spec)
	if err != nil {
		return nil, fail.Wrap(diag.StageValidate, err, "")
	}
	return c, nil
}

// validateSpec checks that each of spec's programs has a type, which cilium/ebpf gives a program by its section and
// without which its loaders skip the program, that the section is one of that type's, as cilium/ebpf takes xdp/devmp for
// xdp, and that spec holds a program, or a struct_ops map, which an object of struct_ops maps alone, such as a sched_ext
// scheduler with the kernel's default operations, holds instead.
func validateSpec(spec *ebpf.CollectionSpec) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		switch p := spec.Programs[name]; {
		case p.Type == ebpf.UnspecifiedProgram:
			errs = append(errs, fmt.Errorf("program %s is in section %s, which names no program type that loaders know, "+
				"so they would skip it", name, p.SectionName))
		case progtype.Of(strings.TrimPrefix(p.SectionName, "?")) == "": // which libbpf's names of optional programs have
			errs = append(errs, fmt.Errorf("program %s is in section %s, which names no program type, but which loaders "+
				"take for that of a %s program", name, p.SectionName, p.Type))
		}
	}
	if err := fail.WrapErrors(diag.StageValidate, errs,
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
	return fail.Wrap(diag.StageValidate, errors.New("the object holds no programs or struct_ops maps"),
		"verify input IR contains at least one BPF program function section or a bpf.StructOps variable")
}

// validateCalls rejects what spec's programs, with the functions they call, do that cilium/ebpf reads but no kernel can
// load: a call through a value, and a use of a function that is neither the object's own nor, as a kfunc, declared as the
// kernel's. It names each at its line, when the object's BTF has it.
func validateCalls(spec *ebpf.CollectionSpec) error {
	var errs []error
	var hints []string
	report := func(hint, format string, args ...any) {
		err := fmt.Errorf(format, args...)
		if !slices.ContainsFunc(errs, func(e error) bool { return e.Error() == err.Error() }) {
			errs = append(errs, err)
		}
		if !slices.Contains(hints, hint) {
			hints = append(hints, hint)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		insns := spec.Programs[name].Instructions
		defined := make(map[string]bool)
		for _, ins := range insns {
			defined[ins.Symbol()] = true
		}
		where := ""
		for _, ins := range insns {
			line, ok := ins.Source().(*btf.Line)
			switch {
			case ok:
				where = fmt.Sprintf(" (%s:%d)", filepath.Base(line.FileName()), line.LineNumber())
			case ins.Symbol() != "": // the start of a function without lines
				where = ""
			}
			switch {
			case ins.OpCode.JumpOp() == asm.Call && ins.OpCode.Source() == asm.RegSource:
				report(valueCallHint, "program %s calls a function that it chooses at run time%s", name, where)
			case ins.IsFunctionReference() && ins.Constant == -1 && !defined[ins.Reference()]:
				report(undefinedFunctionHint, "program %s uses function %s, which the object does not define%s", name,
					ins.Reference(), where)
			}
		}
	}
	return fail.WrapErrors(diag.StageValidate, errs, strings.Join(hints, "; "))
}

// valueCallHint is the hint for calls through values that opt could not make direct.
const valueCallHint = "the kernel must know which function each call is of: call each by its name, as in the cases of a " +
	"switch, rather than through a variable that may hold one or another"

// undefinedFunctionHint is the hint for functions that an object uses but does not define.
const undefinedFunctionHint = "a program can use only functions of its own object, BPF helpers, and kfuncs, which C " +
	"declares with __ksym: link the object or module that defines the function"

// dataAddressHint is the hint for variables whose values hold addresses.
const dataAddressHint = "a loader sets a variable's bytes but does not relocate the addresses in them, so a program " +
	"would read an address the kernel never set: use a const for a string, and a fixed-size array, such as [4]byte or " +
	"[2]uint16, for a string or slice"

// validateDataRelocations rejects relocations in a data section of f, which a variable whose value holds an address,
// as a Go string, slice, or pointer does, needs: loaders set a variable's bytes without applying them. It names each
// such variable, at its Go line when debug's DWARF has it.
func validateDataRelocations(f, debug *File) error {
	syms, err := f.symbols()
	if err != nil {
		return fail.Wrap(diag.StageValidate, fmt.Errorf("reading the symbol table: %w", err), "")
	}
	sections := f.elf.Sections
	var holders []string
	for _, rel := range sections {
		if !isRelocation(rel.Type) || int(rel.Info) >= len(sections) || !IsDataSection(sections[rel.Info].Name) {
			continue
		}
		data, err := rel.Data()
		if err != nil {
			return fail.Wrap(diag.StageValidate, fmt.Errorf("reading %s: %w", rel.Name, err), "")
		}
		rels, err := readRelocations(data, rel.Type, f.elf.ByteOrder)
		if err != nil {
			return fail.Wrap(diag.StageValidate, fmt.Errorf("reading %s: %w", rel.Name, err), "")
		}
		for _, r := range rels {
			holders = append(holders, variableAt(syms, sections, elf.SectionIndex(rel.Info), r.off))
		}
	}
	if len(holders) == 0 {
		return nil
	}
	// A compiler's own data, such as the elements of a Go slice, which TinyGo puts in main$alloc, holds addresses when
	// a variable does; report it only when no variable that the debug information declares does.
	lines := debug.declLines()
	declared := slices.DeleteFunc(slices.Clone(holders), func(name string) bool { return lines[name] == "" })
	if len(declared) > 0 {
		holders = declared
	}
	var errs []error
	for _, name := range compactSorted(holders) {
		where := ""
		if line := lines[name]; line != "" {
			where = " (" + line + ")"
		}
		errs = append(errs, fmt.Errorf("variable %s holds an address, as a Go string, slice, or pointer does, which "+
			"loaders do not relocate%s", name, where))
	}
	return fail.WrapErrors(diag.StageValidate, errs, dataAddressHint)
}

// IsDataSection reports whether sec is a section that both libbpf and cilium/ebpf read variables from: .data, .bss,
// .rodata, or one of the named sections of .data and .rodata, such as .rodata.str1.1, where llc places literals.
func IsDataSection(sec string) bool {
	return sec == ".data" || sec == ".bss" || sec == ".rodata" ||
		strings.HasPrefix(sec, ".data.") || strings.HasPrefix(sec, ".rodata.")
}

// variableAt returns the name of the symbol of syms in section sec that holds offset off, or the section and offset
// if no symbol does.
func variableAt(syms []elf.Symbol, sections []*elf.Section, sec elf.SectionIndex, off uint64) string {
	for _, sym := range syms {
		if sym.Section == sec && sym.Name != "" && elf.ST_TYPE(sym.Info) == elf.STT_OBJECT &&
			off >= sym.Value && off < sym.Value+sym.Size {
			return sym.Name
		}
	}
	return fmt.Sprintf("%s+%#x", sections[sec].Name, off)
}

// declLines returns the "<file>:<line>", with the file's base name, each package-level variable in f's debug
// information is declared at, by name.
func (f *File) declLines() map[string]string {
	lines := make(map[string]string)
	d, err := f.rawDWARF()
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
func (f *File) rawDWARF() (*dwarf.Data, error) {
	section := func(name string) []byte {
		data, _ := f.section(name)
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

// validateClassAndMachine checks that f is a relocatable object of 64-bit BPF, in either byte order.
func validateClassAndMachine(f *File) error {
	if f.elf.Class != elf.ELFCLASS64 {
		return fail.Wrap(diag.StageValidate,
			fmt.Errorf("expected ELFCLASS64, got %s", f.elf.Class),
			"use llc with BPF target")
	}
	if f.elf.Machine != elf.EM_BPF {
		return fail.Wrap(diag.StageValidate,
			fmt.Errorf("expected machine %s, got %s", elf.EM_BPF, f.elf.Machine),
			"ensure llc uses -march=bpf")
	}
	if f.elf.Type != elf.ET_REL {
		return fail.Wrap(diag.StageValidate, fmt.Errorf("expected a relocatable object, %s, got %s", elf.ET_REL,
			f.elf.Type), "loaders read the object llc writes, not one a linker made of it")
	}
	return nil
}
