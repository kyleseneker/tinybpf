package transform

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// initializersHint is the hint for package variables that would be set when the program starts.
const initializersHint = "TinyGo computes a package's variables at build time only if it can compute all of them, " +
	"and otherwise sets them all when the program starts, which a BPF program never does. An initializer that calls " +
	"a BPF helper or computes with an address, such as uintptr(unsafe.Pointer(&x)), defers its whole package: give " +
	"the variables values TinyGo can compute, or compute them in the program"

// initializersModule fails the build when runtime.initAll still runs package initializers, naming each package
// variable they set at its Go line. TinyGo leaves there the initializers it could not run at build time, and
// extract-programs removes runtime.initAll, so the variables would read zero.
func initializersModule(m *ir.Module) error {
	byName := make(map[string]*ir.Function, len(m.Functions))
	for _, fn := range m.Functions {
		byName[fn.Name] = fn
	}
	initAll := byName["runtime.initAll"]
	if initAll == nil {
		return nil
	}
	globals := make(map[string]bool, len(m.Globals))
	for _, g := range m.Globals {
		if !isRuntimeGlobal(g.Name) {
			globals[g.Name] = true
		}
	}
	metaByID := metadataByID(m)
	var errs []error
	named := make(map[string]bool)
	for _, fn := range reachableFunctions(initAll, byName) {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				g := storedGlobal(fn, inst)
				if !globals[g] || named[g] {
					continue
				}
				named[g] = true
				errs = append(errs, fmt.Errorf("setting %s when the program starts is not supported in BPF programs%s",
					goVarName(g), inParens(sourceLoc(metaByID, inst.Raw))))
			}
		}
	}
	if len(errs) == 0 {
		for _, callee := range callees(initAll) {
			errs = append(errs, fmt.Errorf("package %s's initializers, which run when the program starts, are not "+
				"supported in BPF programs", strings.TrimSuffix(callee, ".init")))
		}
	}
	return diag.WrapErrors(diag.StageTransform, "initializers", errs, initializersHint)
}

// reachableFunctions returns root and the functions defined in byName that it calls, directly or not, in the order
// it reaches them.
func reachableFunctions(root *ir.Function, byName map[string]*ir.Function) []*ir.Function {
	seen := map[string]bool{root.Name: true}
	reached := []*ir.Function{root}
	for i := 0; i < len(reached); i++ {
		for _, name := range callees(reached[i]) {
			if fn := byName[name]; fn != nil && !seen[name] {
				seen[name] = true
				reached = append(reached, fn)
			}
		}
	}
	return reached
}

// callees returns the names of the functions fn calls directly, in order, without repeats.
func callees(fn *ir.Function) []string {
	ir.EnsureBlocks(fn)
	var names []string
	seen := make(map[string]bool)
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.Kind != ir.InstCall {
				continue
			}
			mat := reGlobalRef.FindStringSubmatch(inst.Call.Callee)
			if mat == nil || !strings.HasPrefix(inst.Call.Callee, "@") {
				continue
			}
			if name := mat[1] + mat[2]; !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return names
}

// storedGlobal returns the global that inst, an instruction of fn, stores to, directly or through getelementptrs, or
// "" if inst is not a store or stores elsewhere, such as to a local variable.
func storedGlobal(fn *ir.Function, inst *ir.Instruction) string {
	ptr := storePointer(inst.Raw)
	for range 64 {
		switch {
		case strings.HasPrefix(ptr, "@"), strings.HasPrefix(ptr, "getelementptr"):
			if mat := reGlobalRef.FindStringSubmatch(ptr); mat != nil {
				return mat[1] + mat[2]
			}
			return ""
		case strings.HasPrefix(ptr, "%"):
			def := findSSADef(fn.Blocks, reLocalRef.FindString(ptr))
			if def == nil || def.Kind != ir.InstGEP {
				return ""
			}
			ptr = def.GEP.Base
		default:
			return ""
		}
	}
	return ""
}

// reLocalRef matches a local value's name at the start of an operand, quoted or bare.
var reLocalRef = regexp.MustCompile(`^%(?:"[^"]*"|[-a-zA-Z$._0-9]+)`)

// storePointer returns the pointer operand of the store instruction text raw, such as "@main.x" or "%3", or "" if raw
// is not a store.
func storePointer(raw string) string {
	body, ok := strings.CutPrefix(strings.TrimSpace(raw), "store ")
	if !ok {
		return ""
	}
	body = strings.TrimPrefix(body, "atomic ")
	body = strings.TrimPrefix(body, "volatile ")
	ops := splitAggregate(body)
	if len(ops) < 2 {
		return ""
	}
	ptr, ok := strings.CutPrefix(ops[1], "ptr ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(ptr)
}

// goVarName returns the Go name of the package variable whose symbol is sym: "count" for main.count, and "pkg.count"
// for example.com/pkg.count.
func goVarName(sym string) string {
	if name, ok := strings.CutPrefix(sym, "main."); ok {
		return name
	}
	return sym[strings.LastIndexByte(sym, '/')+1:]
}
