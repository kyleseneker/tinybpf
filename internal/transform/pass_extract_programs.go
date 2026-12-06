package transform

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// extractProgramsModule keeps the BPF programs and the user functions they reference, and removes the rest. The
// programs are programNames, or the exported functions if it is empty, and the tail-call targets of bpf.ProgArrays.
func extractProgramsModule(m *ir.Module, programNames, tailCallTargets []string, verbose bool, w io.Writer) error {
	programSet, err := buildProgramSet(m, programNames, tailCallTargets)
	if err != nil {
		return err
	}
	subprograms := collectSubprograms(m, programSet)
	logProgramSelection(w, programNames, programSet, subprograms, verbose)
	applyProgramSelection(m, programSet, subprograms)
	markRuntimeGlobalsRemoved(m)
	return nil
}

// logProgramSelection reports, in verbose mode, the kept programs and subprograms, and the programs it detected.
func logProgramSelection(w io.Writer, programNames []string, programSet, subprograms map[string]bool, verbose bool) {
	if !verbose {
		return
	}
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

// applyProgramSelection places subprograms in .text and removes functions that are neither programs nor subprograms.
func applyProgramSelection(m *ir.Module, programSet, subprograms map[string]bool) {
	for _, fn := range m.Functions {
		switch {
		case programSet[fn.Name]:
		case subprograms[fn.Name]:
			if fn.Section == "" {
				fn.Section = ".text"
				fn.Modified = true
			}
		default:
			fn.Removed = true
		}
	}
	for i := range m.Entries {
		entry := &m.Entries[i]
		if entry.Kind == ir.TopFunction && entry.Function != nil && entry.Function.Removed {
			entry.Removed = true
		}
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

// reGlobalRef matches an @-reference to a global symbol, quoted or bare.
var reGlobalRef = regexp.MustCompile(`@(?:"([^"]+)"|([-a-zA-Z$._][-a-zA-Z$._0-9]*))`)

// collectSubprograms returns the non-runtime functions reachable from programs or user globals.
func collectSubprograms(m *ir.Module, programs map[string]bool) map[string]bool {
	metaByID := metadataByID(m)
	byName := make(map[string]*ir.Function, len(m.Functions))
	for _, fn := range m.Functions {
		byName[fn.Name] = fn
	}
	subprograms := make(map[string]bool)
	queue := make([]string, 0, len(programs))
	for name := range programs {
		queue = append(queue, name)
	}
	visit := func(text string) {
		for _, mat := range reGlobalRef.FindAllStringSubmatch(text, -1) {
			ref := mat[1] + mat[2]
			fn, ok := byName[ref]
			if !ok || programs[ref] || subprograms[ref] || isRuntimeFuncInModule(fn, metaByID) {
				continue
			}
			subprograms[ref] = true
			queue = append(queue, ref)
		}
	}
	for _, g := range m.Globals {
		if !isRuntimeGlobal(g.Name) {
			visit(g.Initializer)
		}
	}
	for len(queue) > 0 {
		fn := byName[queue[0]]
		queue = queue[1:]
		if fn == nil {
			continue
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				visit(inst.Raw)
			}
		}
	}
	return subprograms
}

// markRuntimeGlobalsRemoved flags runtime-internal globals for removal.
func markRuntimeGlobalsRemoved(m *ir.Module) {
	for _, g := range m.Globals {
		if strings.HasPrefix(g.Name, "runtime.") || g.Name == ".string" ||
			strings.HasPrefix(g.Name, "__bpf_core_") {
			g.Modified = true
			markGlobalRemoved(m, g)
		}
	}
}

// markGlobalRemoved flags the module entry associated with the given global as removed.
func markGlobalRemoved(m *ir.Module, g *ir.Global) {
	for i := range m.Entries {
		if m.Entries[i].Global == g {
			m.Entries[i].Removed = true
			break
		}
	}
}
