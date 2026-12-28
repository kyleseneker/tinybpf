package transform

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/progtype"
)

// extractProgramsModule keeps the BPF programs and what they reference, and removes the rest, with LLVM's dead-code
// passes. The programs are those of programs, the functions variables hold, and those it adds: those opts.Programs names, or
// the exported functions if it names none. Maps and package main's variables are kept whether or not a program uses them,
// as a loader creates and sets them. The only bodies of runtime functions it keeps are those of string comparisons, so a
// call to another is left for the stages after to rewrite, as panics does a panic's, or to reject, as unsupported does a
// Go map's. It places each program in its section, and each other function kept in .text, where one the package exports is
// global, as isGlobalFunc says. A program the build names that the package lacks fails it.
func extractProgramsModule(m *ir.Module, opts Options, programs programSet) error {
	if err := addPrograms(m, slices.Sorted(maps.Keys(opts.Programs)), programs); err != nil {
		return err
	}
	for _, fn := range m.Functions {
		if !programs[fn.Name] && isRuntimeFuncInModule(m, fn) && !isStringComparison(fn.Name) {
			fn.Linkage = "available_externally" // elim-avail-extern makes it a declaration
		}
	}
	exported := exportedFuncs(m)
	kept, internal := exportKeptGlobals(m)
	keep := append(slices.Sorted(maps.Keys(programs)), kept...)
	if err := optModule(m, opts.Opt, "-passes=elim-avail-extern,internalize,globaldce,strip-dead-prototypes",
		"-internalize-public-api-list="+strings.Join(keep, ",")); err != nil {
		return err
	}
	internalizeGlobals(m, internal)
	for _, fn := range m.Functions {
		if !programs[fn.Name] && slices.Contains(exported, fn.Name) {
			fn.Linkage = "weak" // a global function
		}
	}
	subprograms, err := placeFunctions(m, programs, opts.Programs, opts.ProgramType)
	if err != nil {
		return err
	}
	logProgramSelection(opts.log(), len(opts.Programs) == 0, programs, subprograms)
	return nil
}

// exportKeptGlobals returns kept, the names of the globals a loader sees whether or not a program uses them: the maps,
// which it creates, the struct_ops variables, which it registers, the license, and package main's variables, which it can
// set. It gives those of them with internal linkage, whose names it returns as internal, external linkage, so that
// globaldce keeps them.
func exportKeptGlobals(m *ir.Module) (kept, internal []string) {
	for _, g := range m.Globals {
		if g.Initializer == "" || !isMapType(globalTypeName(m, g)) && g.Section != structOpsSection && g.Section != licenseSection &&
			!isMainVariable(g.Name) {
			continue
		}
		kept = append(kept, g.Name)
		if linkage, ok := strings.CutPrefix(g.Linkage, "internal "); ok {
			g.Linkage = linkage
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
		}
	}
}

// logProgramSelection reports to w, the progress log, the kept programs and subprograms, and the programs it detected,
// if detected.
func logProgramSelection(w io.Writer, detected bool, programSet, subprograms map[string]bool) {
	programs := slices.Sorted(maps.Keys(programSet))
	if detected && len(programSet) > 1 {
		fmt.Fprintf(w, "[transform] auto-detected %d programs: %v\n", len(programs), programs)
	}
	for _, name := range programs {
		fmt.Fprintf(w, "[transform] keeping program: %s\n", name)
	}
	for _, name := range slices.Sorted(maps.Keys(subprograms)) {
		fmt.Fprintf(w, "[transform] keeping subprogram: %s\n", name)
	}
}

// placeFunctions places each program of m in its section, the one sections maps it to or the one it has, and each
// other function in .text, and returns the names of those other functions. It fails for a program without a section, or
// in one that is not of programType, if it is set, and for another function in a section of its own, which a loader would
// take for a program.
func placeFunctions(m *ir.Module, programs programSet, sections map[string]string,
	programType string) (map[string]bool, error) {
	subprograms := make(map[string]bool)
	var errs []error
	for _, fn := range m.Functions {
		switch {
		case programs[fn.Name]:
			if err := assignProgramSection(fn, sections[fn.Name], programType); err != nil {
				errs = append(errs, fmt.Errorf("%w%s", err, goLine(funcLoc(m, fn))))
			}
		case fn.Section == "" || fn.Section == ".text":
			fn.Section = ".text"
			subprograms[fn.Name] = true
		default:
			errs = append(errs, fmt.Errorf("function %s is in section %s, but it is no program%s", fn.Name, fn.Section,
				goLine(funcLoc(m, fn))))
		}
	}
	return subprograms, fail.WrapErrors(diag.StageTransform, errs,
		"a program's section, such as kprobe/<function> or xdp, comes from Config.Programs, which a bpf.ProgArray's "+
			"programs need too; a struct_ops program is a function that a bpf.StructOps variable holds, and needs one only "+
			"to be sleepable, struct_ops.s/<name>; a function that is no program stays in .text")
}

// assignProgramSection places program fn in sec, the section it is mapped to, or keeps the section it has, as a
// struct_ops program does, which a bpf.StructOps variable must hold. It fails for one not of programType, if it is set.
func assignProgramSection(fn *ir.Function, sec, programType string) error {
	switch {
	case fn.Section == "" && sec == "":
		return fmt.Errorf("program %s has no section", fn.Name)
	case fn.Section == "" && progtype.IsStructOps(sec):
		return fmt.Errorf("program %s is mapped to section %s, but no bpf.StructOps variable holds it", fn.Name, sec)
	case fn.Section == "":
		fn.Section = sec
	case sec != "" && sec != fn.Section:
		return fmt.Errorf("program %s is in section %s, so it cannot be mapped to %s", fn.Name, fn.Section, sec)
	}
	if programType != "" && !progtype.Matches(fn.Section, programType) {
		return fmt.Errorf("program %s is in section %s, which is not of Config.ProgramType %q", fn.Name, fn.Section,
			programType)
	}
	return nil
}

// addPrograms adds to programs, as programSet.add does, the functions names names, or, if it is empty, those the
// package exports. A name that is not an exported function fails, as does a package without programs, unless it
// has a struct_ops variable, which needs none.
func addPrograms(m *ir.Module, names []string, programs programSet) error {
	exported := exportedFuncs(m)
	if len(names) == 0 {
		names = exported
		if len(names) == 0 && len(programs) == 0 && !hasStructOps(m) {
			return fail.WrapErrors(diag.StageTransform, []error{errors.New("the package exports no functions, so it has no programs")}, programHint)
		}
	}
	defined := m.FunctionsByName()
	var errs []error
	for _, name := range names {
		fn := defined[name]
		if fn == nil || !slices.Contains(exported, name) {
			errs = append(errs, fmt.Errorf("program %s is not an exported function of the package; %s", name,
				exportedList(exported)))
			continue
		}
		if _, err := programs.add(fn); err != nil {
			errs = append(errs, fmt.Errorf("%w%s", err, goLine(funcLoc(m, fn))))
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, programHint)
}

// programHint is the hint for errors naming programs.
const programHint = "a program is a function marked //export <name>, which Config.Programs names"

// exportedFuncs returns the names of the functions the package exports, which are its programs by default.
func exportedFuncs(m *ir.Module) []string {
	var names []string
	for _, fn := range m.Functions {
		if !isRuntimeFuncInModule(m, fn) && !hasLocalLinkage(fn) {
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
	return fn.Linkage == "internal" || fn.Linkage == "private"
}
