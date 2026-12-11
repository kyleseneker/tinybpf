package transform

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// extractProgramsModule keeps the BPF programs and what they reference, and removes the rest, with LLVM's dead-code
// passes. The programs are opts.Programs, or the exported functions if it is empty, the struct_ops programs, and
// tailCallTargets, those of bpf.ProgArrays. Maps and package main's variables are kept whether or not a program uses
// them, as a loader creates and sets them. A runtime function's body is never kept, so a call to one is left for the
// stages after to rewrite, as panics does a panic's, or to reject, as unsupported does a Go map's. Each function kept
// that is not a program is placed in .text. A program or section the build names for a function the package lacks
// fails it.
func extractProgramsModule(m *ir.Module, opts Options, tailCallTargets []string) error {
	programSet, err := buildProgramSet(m, opts.Programs, tailCallTargets)
	if err != nil {
		return err
	}
	if err := diag.WrapErrors(diag.StageTransform, "extract-programs", unknownSectionFuncs(m, opts.Sections),
		programHint); err != nil {
		return err
	}
	metaByID := metadataByID(m)
	for _, fn := range m.Functions {
		if !programSet[fn.Name] && isRuntimeFuncInModule(fn, metaByID) {
			fn.SetLinkage("available_externally") // elim-avail-extern makes it a declaration
		}
	}
	kept, internal := exportKeptGlobals(m)
	keep := append(slices.Sorted(maps.Keys(programSet)), kept...)
	if err := optModule(m, opts.Opt, "-passes=elim-avail-extern,internalize,globaldce,strip-dead-prototypes",
		"-internalize-public-api-list="+strings.Join(keep, ",")); err != nil {
		return err
	}
	internalizeGlobals(m, internal)
	subprograms := placeSubprograms(m, programSet)
	logProgramSelection(opts.log(), opts.Programs, programSet, subprograms)
	return nil
}

// exportKeptGlobals returns kept, the names of the globals a loader sees whether or not a program uses them: the maps,
// which it creates, the struct_ops variables, which it registers, and package main's variables, which it can set. It
// gives those of them with internal linkage, whose names it returns as internal, external linkage, so that globaldce
// keeps them.
func exportKeptGlobals(m *ir.Module) (kept, internal []string) {
	for _, g := range m.Globals {
		if g.Initializer == "" || !isMapType(g.Type) && g.Section != structOpsSection &&
			(!strings.HasPrefix(g.Name, "main.") || isTinyGoData(g.Name)) {
			continue
		}
		kept = append(kept, g.Name)
		if linkage, ok := strings.CutPrefix(g.Linkage, "internal "); ok {
			g.Linkage = linkage
			g.Modified = true
			internal = append(internal, g.Name)
		}
	}
	return kept, internal
}

// internalizeGlobals gives the globals of m named names back the internal linkage exportKeptGlobals took from them.
func internalizeGlobals(m *ir.Module, names []string) {
	for _, g := range m.Globals {
		if slices.Contains(names, g.Name) {
			g.Linkage = "internal " + g.Linkage
			g.Modified = true
		}
	}
}

// placeSubprograms places each function of m that is not a program, and has no section, in .text, and returns the
// names of those functions.
func placeSubprograms(m *ir.Module, programSet map[string]bool) map[string]bool {
	subprograms := make(map[string]bool)
	for _, fn := range m.Functions {
		if programSet[fn.Name] {
			continue
		}
		subprograms[fn.Name] = true
		if fn.Section == "" {
			fn.Section = ".text"
			fn.Modified = true
		}
	}
	return subprograms
}

// logProgramSelection reports to w, the progress log, the kept programs and subprograms, and the programs it detected.
func logProgramSelection(w io.Writer, programNames []string, programSet, subprograms map[string]bool) {
	programs := slices.Sorted(maps.Keys(programSet))
	if len(programNames) == 0 && len(programSet) > 1 {
		fmt.Fprintf(w, "[transform] auto-detected %d programs: %v (use --program to select explicitly)\n",
			len(programs), programs)
	}
	for _, name := range programs {
		fmt.Fprintf(w, "[transform] keeping program: %s\n", name)
	}
	for _, name := range slices.Sorted(maps.Keys(subprograms)) {
		fmt.Fprintf(w, "[transform] keeping subprogram: %s\n", name)
	}
}

// buildProgramSet resolves which functions to keep based on explicit names or auto-detection. The tail-call targets
// of bpf.ProgArrays are programs either way, as the arrays refer to them: one a build's names leave out would
// otherwise become a subprogram, which a loader cannot put in an array.
func buildProgramSet(m *ir.Module, programNames, tailCallTargets []string) (map[string]bool, error) {
	exported := exportedFuncs(m)
	programSet := make(map[string]bool)
	for _, name := range tailCallTargets {
		programSet[name] = true
	}
	if len(programNames) == 0 {
		for _, name := range exported {
			programSet[name] = true
		}
		if len(programSet) == 0 && !hasStructOps(m) {
			return nil, diag.WrapErrors(diag.StageTransform, "extract-programs",
				[]error{errors.New("the package exports no functions, so it has no programs")}, programHint)
		}
		return programSet, nil
	}
	defined := make(map[string]bool, len(m.Functions))
	for _, fn := range m.Functions {
		defined[fn.Name] = true
	}
	var errs []error
	for _, n := range programNames {
		if !defined[n] {
			errs = append(errs, fmt.Errorf("program %s is not a function of the package; %s", n, exportedList(exported)))
		}
		programSet[n] = true
	}
	// The struct-ops pass made the functions a struct_ops variable holds programs; the config does not list them.
	for _, fn := range m.Functions {
		if strings.HasPrefix(fn.Section, "struct_ops/") {
			programSet[fn.Name] = true
		}
	}
	return programSet, diag.WrapErrors(diag.StageTransform, "extract-programs", errs, programHint)
}

// unknownSectionFuncs returns an error for each function sections maps that m does not define.
func unknownSectionFuncs(m *ir.Module, sections map[string]string) []error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(sections)) {
		if !slices.ContainsFunc(m.Functions, func(fn *ir.Function) bool { return fn.Name == name }) {
			errs = append(errs, fmt.Errorf("section %s is mapped to %s, which is not a function of the program's package",
				sections[name], name))
		}
	}
	return errs
}

// programHint is the hint for errors naming programs.
const programHint = "a program is a function marked //export <name>, which build.programs in tinybpf.json or " +
	"--program <name> names"

// exportedFuncs returns the names of the functions the package exports, which are its programs by default.
func exportedFuncs(m *ir.Module) []string {
	metaByID := metadataByID(m)
	var names []string
	for _, fn := range m.Functions {
		if !isRuntimeFuncInModule(fn, metaByID) && !hasLocalLinkage(fn) {
			names = append(names, fn.Name)
		}
	}
	slices.Sort(names)
	return names
}

// exportedList describes the exported functions names for an error message.
func exportedList(names []string) string {
	if len(names) == 0 {
		return "it exports no functions"
	}
	return "its exported functions are " + strings.Join(names, ", ")
}

// hasLocalLinkage reports whether fn has internal or private linkage, as TinyGo gives non-exported functions.
func hasLocalLinkage(fn *ir.Function) bool {
	rest := strings.TrimPrefix(strings.TrimSpace(fn.Raw), "define ")
	return strings.HasPrefix(rest, "internal ") || strings.HasPrefix(rest, "private ")
}
