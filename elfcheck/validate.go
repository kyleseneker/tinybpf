// Package elfcheck validates that an output file is a well-formed eBPF ELF object.
package elfcheck

import (
	"debug/elf"
	"fmt"

	"github.com/kyleseneker/tinybpf/diag"
)

// Validate checks that the ELF at path is a well-formed BPF object.
func Validate(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return diag.Wrap(diag.StageValidate, fmt.Errorf("reading %s as an ELF object: %w", path, err), "")
	}
	defer func() { _ = f.Close() }()

	if err := validateClassAndMachine(f); err != nil {
		return err
	}
	if err := validateProgramSections(f); err != nil {
		return err
	}
	if err := validateMapsSection(f); err != nil {
		return err
	}
	if err := validateSymbols(f); err != nil {
		return err
	}
	return validateBTFNames(f)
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

// validateProgramSections checks that the object holds a program, in an executable PROGBITS section with code, or a
// struct_ops map, which an object of struct_ops maps alone holds instead.
func validateProgramSections(f *elf.File) error {
	for _, s := range f.Sections {
		if s.Type == elf.SHT_PROGBITS && s.Size > 0 && ((s.Flags&elf.SHF_EXECINSTR) != 0 || s.Name == ".struct_ops.link") {
			return nil
		}
	}
	return diag.Wrap(diag.StageValidate,
		fmt.Errorf("missing executable program section"),
		"verify input IR contains at least one BPF program function section or a bpf.StructOps variable")
}

// validateMapsSection rejects a .maps section that is incorrectly marked executable.
func validateMapsSection(f *elf.File) error {
	for _, s := range f.Sections {
		if s.Name == ".maps" && (s.Flags&elf.SHF_EXECINSTR) != 0 {
			return diag.Wrap(diag.StageValidate,
				fmt.Errorf(".maps section has executable flag"),
				"map definitions should be data sections, not executable code")
		}
	}
	return nil
}

// validateSymbols checks that the object contains at least one symbol.
func validateSymbols(f *elf.File) error {
	syms, err := f.Symbols()
	if err == nil && len(syms) == 0 {
		return diag.Wrap(diag.StageValidate,
			fmt.Errorf("object contains no symbols"),
			"expected at least one global function symbol for a BPF program")
	}
	return nil
}
