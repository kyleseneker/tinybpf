package transform

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// unsupportedHint is the hint for the Go constructs that BPF programs cannot have.
const unsupportedHint = "BPF programs have no Go runtime: use a bpf.Map for a Go map, a fixed-size array " +
	"for a slice that grows, and a [N]byte compared byte by byte for a string; docs/writing-go-for-ebpf.md lists " +
	"what is supported"

// goConstruct is a Go construct that TinyGo compiles to a use of the runtime, which BPF programs do not have.
type goConstruct struct {
	name   string
	plural bool
}

// sentence returns the error for a use of c in the program's own code.
func (c goConstruct) sentence() string {
	verb := "is"
	if c.plural {
		verb = "are"
	}
	return c.name + " " + verb + " not supported in BPF programs"
}

// goConstructs maps the prefix of a symbol that TinyGo's code refers to, to the Go construct it compiles to it.
var goConstructs = []struct {
	prefix    string
	construct goConstruct
}{
	{"runtime.hashmap", goConstruct{"Go maps", true}},
	{"runtime.sliceAppend", goConstruct{"append", false}},
	{"runtime.setupDeferFrame", deferConstruct},
	{"runtime.destroyDeferFrame", deferConstruct},
	{"runtime.stringEqual", goConstruct{"comparing strings", false}},
	{"runtime.stringLess", goConstruct{"comparing strings", false}},
	{"runtime.stringConcat", goConstruct{"concatenating strings", false}},
	{"runtime.stringFromBytes", goConstruct{"converting a byte slice to a string", false}},
	{"runtime.stringToBytes", goConstruct{"converting a string to a byte slice", false}},
	{"runtime.stringFromRunes", goConstruct{"converting a rune slice to a string", false}},
	{"runtime.stringToRunes", goConstruct{"converting a string to a rune slice", false}},
	{"runtime.stringFromUnicode", goConstruct{"converting a rune to a string", false}},
	{"runtime.stringNext", goConstruct{"ranging over a string", false}},
	{"runtime.print", goConstruct{"print and println", true}},
	{"runtime.chan", goConstruct{"channels", true}},
	{"runtime.tryChanSelect", goConstruct{"select", false}},
	{"runtime.chanSelect", goConstruct{"select", false}},
	{"runtime.typeAssert", goConstruct{"interfaces", true}},
	{"runtime.interface", goConstruct{"interfaces", true}},
	{"reflect/types.", goConstruct{"interfaces", true}},
}

// deferConstruct is the construct of TinyGo's defer frames.
var deferConstruct = goConstruct{"defer", false}

// runtimeSizedAlloc is the construct of a runtime.alloc call whose size is not a constant.
var runtimeSizedAlloc = goConstruct{"make or new of a size known only at run time", false}

// constructOf returns the Go construct that a reference to sym is compiled from, or sym itself if it is not one that
// tinybpf knows.
func constructOf(sym string) goConstruct {
	for _, c := range goConstructs {
		if strings.HasPrefix(sym, c.prefix) {
			return c.construct
		}
	}
	return goConstruct{name: sym}
}

// unsupportedModule fails the build at each use of a Go construct that BPF programs cannot have, such as a Go map,
// append, or defer, naming the construct and its source line. TinyGo compiles one to a call to a runtime function,
// which extract-programs removes, or, for an interface, to a reference to a type's descriptor, so the build would
// fail later with an error about the IR. The runtime calls that later passes rewrite, panics and allocations of a
// constant size, are left to them.
func unsupportedModule(m *ir.Module) error {
	defined := definedSymbols(m)
	metaByID := metadataByID(m)
	var graph *callGraph
	var reports []unsupportedReport
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for i := range block.Instructions {
				c, frame, ok := unsupportedUse(block.Instructions, i, defined)
				if !ok {
					continue
				}
				if graph == nil {
					graph = newCallGraph(m)
				}
				r := describeUse(fn, instLoc(metaByID, block.Instructions, i), c, graph, metaByID)
				r.frame = frame
				reports = append(reports, r)
			}
		}
	}
	return diag.WrapErrors(diag.StageTransform, "unsupported", selectReports(reports), unsupportedHint)
}

// unsupportedReport is the error for one use of an unsupported construct. A use in the program's own code has the
// key of its function and construct, and a use in a library, that of the call into the library that leads to it.
type unsupportedReport struct {
	key, msg, loc string
	// library reports a use in a library, of which one per key is kept.
	library bool
	// frame reports TinyGo's setup or run of a function's defers, which is dropped for the defer's own line.
	frame bool
}

// selectReports returns the errors of reports, in source order, without repeats: the first of a library's reports
// with one key, and a defer frame's report only if its function has no report of the defer itself.
func selectReports(reports []unsupportedReport) []error {
	hasUse := make(map[string]bool)
	for _, r := range reports {
		hasUse[r.key] = hasUse[r.key] || !r.frame
	}
	var kept []unsupportedReport
	seenKey, seenMsg := make(map[string]bool), make(map[string]bool)
	for _, r := range reports {
		if r.frame && hasUse[r.key] || r.library && seenKey[r.key] || seenMsg[r.msg] {
			continue
		}
		seenKey[r.key], seenMsg[r.msg] = true, true
		kept = append(kept, r)
	}
	slices.SortStableFunc(kept, func(a, b unsupportedReport) int { return compareLocs(a.loc, b.loc) })
	errs := make([]error, len(kept))
	for i, r := range kept {
		errs[i] = errors.New(r.msg)
	}
	return errs
}

// compareLocs orders "<file>:<line>" locations by file, then line, with an empty location last.
func compareLocs(a, b string) int {
	if a == "" || b == "" {
		return strings.Compare(b, a)
	}
	fileA, lineA, _ := strings.Cut(a, ":")
	fileB, lineB, _ := strings.Cut(b, ":")
	if c := strings.Compare(fileA, fileB); c != 0 {
		return c
	}
	return atoiOrZero(lineA) - atoiOrZero(lineB)
}

// instLoc returns the source location of insts[i], or, if it has none or is at line 0, as TinyGo puts some of the
// calls it makes, that of the nearest instruction before it, or after it, that has one.
func instLoc(metaByID map[int]*ir.MetadataNode, insts []*ir.Instruction, i int) string {
	valid := func(j int) string {
		if loc := sourceLoc(metaByID, insts[j].Raw); loc != "" && !strings.HasSuffix(loc, ":0") {
			return loc
		}
		return ""
	}
	for j := i; j >= 0; j-- {
		if loc := valid(j); loc != "" {
			return loc
		}
	}
	for j := i + 1; j < len(insts); j++ {
		if loc := valid(j); loc != "" {
			return loc
		}
	}
	return ""
}

// definedSymbols returns the names the module defines or declares and does not remove.
func definedSymbols(m *ir.Module) map[string]bool {
	defined := make(map[string]bool)
	for _, fn := range m.Functions {
		if !fn.Removed {
			defined[fn.Name] = true
		}
	}
	for i := range m.Entries {
		e := m.Entries[i]
		switch {
		case e.Removed:
		case e.Kind == ir.TopGlobal && e.Global != nil:
			defined[e.Global.Name] = true
		case e.Kind == ir.TopDeclare && e.Declare != nil && !isRuntimeSymbol(e.Declare.Name):
			defined[e.Declare.Name] = true
		case e.Kind == ir.TopComment:
			// The parser keeps a global with a quoted name, such as TinyGo's @"main$string", as a comment.
			if mat := reGlobalDef.FindStringSubmatch(e.Raw); mat != nil {
				defined[mat[1]+mat[2]] = true
			}
		}
	}
	return defined
}

// reGlobalDef matches the definition of a global at the start of a line, with a quoted or bare name.
var reGlobalDef = regexp.MustCompile(`^\s*@(?:"([^"]+)"|([-a-zA-Z$._][-a-zA-Z$._0-9]*))\s*=`)

// isRuntimeSymbol reports whether name is a symbol of TinyGo's runtime or of the standard library's internal packages.
func isRuntimeSymbol(name string) bool {
	return strings.HasPrefix(name, "runtime.") || strings.HasPrefix(name, "internal/")
}

// unsupportedUse returns the Go construct of the first unsupported symbol that insts[i] refers to: one the module
// does not define, or a type descriptor. A panic path, and an allocation of a constant size, are supported. It also
// reports whether the use is TinyGo's setup of the function's defers, at its first line, or their run, at a return,
// rather than a defer's own line.
func unsupportedUse(insts []*ir.Instruction, i int, defined map[string]bool) (c goConstruct, frame, ok bool) {
	inst := insts[i]
	text := strings.TrimSpace(inst.Raw)
	switch {
	case text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#dbg_") ||
		isAbortCall(inst) || isRuntimePanicCall(insts, i):
		return goConstruct{}, false, false
	case strings.HasPrefix(inst.SSAName, "%defer.next"):
		return deferConstruct, false, true
	case unquotedCallee(inst) == "runtime.alloc":
		if isDecimal(strings.TrimPrefix(firstCommaArg(inst.Call.Args), "i64 ")) {
			return goConstruct{}, false, false
		}
		return runtimeSizedAlloc, false, true
	}
	for _, mat := range reGlobalRef.FindAllStringSubmatch(text, -1) {
		sym := mat[1] + mat[2]
		if strings.HasPrefix(sym, "reflect/types.") || !defined[sym] && !strings.HasPrefix(sym, "llvm.") {
			c := constructOf(sym)
			return c, c == deferConstruct, true
		}
	}
	return goConstruct{}, false, false
}

// isDecimal reports whether s is a non-empty string of decimal digits.
func isDecimal(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// describeUse returns the report of a use of c, at loc, in fn. A use in a library function is reported at the call in
// the program's own code that leads to it.
func describeUse(fn *ir.Function, loc string, c goConstruct, graph *callGraph,
	metaByID map[int]*ir.MetadataNode) unsupportedReport {
	if isUserFunc(fn.Name) {
		return unsupportedReport{key: fn.Name + "\x00" + c.name, msg: c.sentence() + inParens(loc), loc: loc}
	}
	boundary, call, ok := graph.userCall(fn.Name)
	var callLoc string
	switch {
	case !ok:
		// A function only a variable refers to, such as one a library's package-level variable holds.
		boundary = fn.Name
	case isGeneratedFunc(boundary):
		// TinyGo writes a function, such as an interface method's dispatcher, for the program's own code.
		callLoc = sourceLoc(metaByID, call.inst.Raw)
		return unsupportedReport{key: call.caller.Name + "\x00" + c.name, msg: c.sentence() + inParens(callLoc),
			loc: callLoc}
	default:
		callLoc = sourceLoc(metaByID, call.inst.Raw)
	}
	msg := fmt.Sprintf("%s is not supported in BPF programs: it needs %s", boundary, c.name)
	if loc != "" {
		msg += " at " + loc
	}
	return unsupportedReport{key: boundary + "\x00" + callLoc, msg: msg + inParens(callLoc), loc: callLoc,
		library: true}
}

// inParens returns " (s)", or "" for an empty s.
func inParens(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

// isUserFunc reports whether the function named name is the program's own code: a program, or a function or method
// of package main.
func isUserFunc(name string) bool {
	return strings.HasPrefix(strings.TrimLeft(name, "(*"), "main.") || !strings.ContainsAny(name, "./")
}

// isGeneratedFunc reports whether the function named name is one that TinyGo writes for the program's own code, such
// as the dispatcher of an interface's method.
func isGeneratedFunc(name string) bool {
	return strings.HasPrefix(name, "interface:") || strings.Contains(name, "$invoke") ||
		strings.Contains(name, "$thunk") || strings.Contains(name, "$bound")
}

// callGraph records, for each function, the instructions of other functions that refer to it.
type callGraph struct {
	callers map[string][]callSite
}

// callSite is an instruction of caller that refers to a function.
type callSite struct {
	caller *ir.Function
	inst   *ir.Instruction
}

// newCallGraph returns the call graph of m's functions that are not removed.
func newCallGraph(m *ir.Module) *callGraph {
	funcs := make(map[string]bool, len(m.Functions))
	for _, fn := range m.Functions {
		if !fn.Removed {
			funcs[fn.Name] = true
		}
	}
	g := &callGraph{callers: make(map[string][]callSite)}
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				for _, mat := range reGlobalRef.FindAllStringSubmatch(inst.Raw, -1) {
					if name := mat[1] + mat[2]; funcs[name] && name != fn.Name {
						g.callers[name] = append(g.callers[name], callSite{caller: fn, inst: inst})
					}
				}
			}
		}
	}
	return g
}

// userCall returns the nearest call from the program's own code that leads to the function named name: the function
// it calls, which is not the program's own, and the call.
func (g *callGraph) userCall(name string) (string, callSite, bool) {
	visited := map[string]bool{name: true}
	for queue := []string{name}; len(queue) > 0; queue = queue[1:] {
		for _, site := range g.callers[queue[0]] {
			if isUserFunc(site.caller.Name) {
				return queue[0], site, true
			}
			if !visited[site.caller.Name] {
				visited[site.caller.Name] = true
				queue = append(queue, site.caller.Name)
			}
		}
	}
	return "", callSite{}, false
}
