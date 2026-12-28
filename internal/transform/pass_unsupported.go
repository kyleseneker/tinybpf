package transform

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// unsupportedHint is the hint for the Go constructs that BPF programs cannot have.
const unsupportedHint = "BPF programs have no Go runtime: use a bpf.Map for a Go map, a fixed-size array " +
	"for a slice that grows, and a string of a constant number of bytes, such as string(b[:16]); " +
	"docs/writing-go-for-ebpf.md lists what is supported"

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
	{"runtime.stringConcat", goConstruct{"concatenating strings", false}},
	{stringFromBytesCallee, goConstruct{"a string that copies a number of bytes known only at run time", false}},
	{stringToBytesCallee, goConstruct{"a byte slice that copies a string of a length known only at run time", false}},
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
// constant size, are left to them. So does each use of a variable of startup, one that is set when the program starts,
// which a BPF program never does, or, if it maps to false, one that may be.
func unsupportedModule(m *ir.Module, startup map[string]bool) error {
	defined := definedSymbols(m)
	var graph *callGraph
	var reports []unsupportedReport
	for _, fn := range m.Functions {
		for b, block := range fn.Blocks {
			for i := range block.Instructions {
				c, frame, ok := unsupportedUse(block.Instructions, i, defined, startup)
				if !ok {
					continue
				}
				if graph == nil {
					graph = newCallGraph(m)
				}
				r := describeUse(m, fn, instLoc(m, fn.Blocks[:b+1], i), c, graph)
				r.frame = frame
				reports = append(reports, r)
			}
		}
	}
	return fail.WrapErrors(diag.StageTransform, selectReports(reports), unsupportedHint)
}

// unsupportedReport is the error for one use of an unsupported construct. A use in the program's own code has the
// key of its function and construct, and a use in a library, that of the call into the library that leads to it.
type unsupportedReport struct {
	key, msg, loc string
	// library reports a use in a library, of which one per key is kept.
	library bool
	// uncalled reports a use in a library function that no call of the program's leads to.
	uncalled bool
	// frame reports TinyGo's setup or run of a function's defers, which is dropped for the defer's own line.
	frame bool
}

// selectReports returns the errors of reports, in source order, without repeats: the first of a library's reports
// with one key, that of a library function that no call of the program's leads to only if there is no other, since it
// comes with what the others name, and a defer frame's only if its function has no report of the defer itself.
func selectReports(reports []unsupportedReport) []error {
	hasUse, hasCalled := make(map[string]bool), false
	for _, r := range reports {
		hasUse[r.key] = hasUse[r.key] || !r.frame
		hasCalled = hasCalled || !r.uncalled
	}
	var kept []unsupportedReport
	seenKey, seenMsg := make(map[string]bool), make(map[string]bool)
	for _, r := range reports {
		if r.frame && hasUse[r.key] || r.library && seenKey[r.key] || r.uncalled && hasCalled || seenMsg[r.msg] {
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

// instLoc returns the source location of the i-th instruction of the last of blocks, a function of m's up to it, or, if
// it has none or is at line 0, as TinyGo puts some of the calls it makes, that of the nearest instruction of the block
// before it, or after it, that has one. For a block without any, as TinyGo makes of a loop over a string, it is the last
// line of the block before.
func instLoc(m *ir.Module, blocks []*ir.BasicBlock, i int) string {
	insts := blocks[len(blocks)-1].Instructions
	valid := func(j int) string {
		if loc := sourceLoc(m, insts[j]); loc != "" && !strings.HasSuffix(loc, ":0") {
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
	if len(blocks) == 1 {
		return ""
	}
	blocks = blocks[:len(blocks)-1]
	insts = blocks[len(blocks)-1].Instructions
	last := ""
	for j := range insts {
		if loc := valid(j); loc != "" && (last == "" || compareLocs(loc, last) > 0) {
			last = loc
		}
	}
	return cmp.Or(last, instLoc(m, blocks, 0))
}

// definedSymbols returns the names the module defines or declares and does not remove.
func definedSymbols(m *ir.Module) map[string]bool {
	defined := make(map[string]bool)
	for _, fn := range m.Functions {
		defined[fn.Name] = true
	}
	for i := range m.Entries {
		e := m.Entries[i]
		switch {
		case e.Kind == ir.TopGlobal && e.Global != nil:
			defined[e.Global.Name] = true
		case e.Kind == ir.TopDeclare && e.Declare != nil && !isRuntimeSymbol(e.Declare.Name):
			defined[e.Declare.Name] = true
		}
	}
	return defined
}

// unsupportedUse returns the Go construct of the first unsupported symbol that insts[i] refers to: one the module
// does not define, a type descriptor, or a variable of startup. A panic path, and an allocation of a constant size, are
// supported. It also reports whether the use is TinyGo's setup of the function's defers, at its first line, or their run,
// at a return, rather than a defer's own line.
func unsupportedUse(insts []*ir.Instruction, i int, defined, startup map[string]bool) (c goConstruct, frame, ok bool) {
	inst := insts[i]
	switch {
	case inst.DebugRecord() || inst.CalleeName() == "abort" || isRuntimePanicCall(insts, i):
		return goConstruct{}, false, false
	case strings.HasPrefix(inst.SSAName, "%defer.next"):
		return deferConstruct, false, true
	case isAllocCall(inst):
		if _, ok := constantAllocSize(inst); ok {
			return goConstruct{}, false, false
		}
		return runtimeSizedAlloc, false, true
	}
	for _, sym := range ir.GlobalRefs(inst.String()) {
		if isSet, ok := startup[sym]; ok {
			which := "may be"
			if isSet {
				which = "is"
			}
			return goConstruct{goVarName(sym) + ", which " + which + " set when the program starts,", false}, false, true
		}
		if pkg, _ := symbolPackage(sym); pkg == "reflect/types" || !defined[sym] && !isLLVMName(sym) {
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

// describeUse returns the report of a use of c, at loc, in fn, a function of m. A use in a library function is
// reported at the call in the program's own code that leads to it.
func describeUse(m *ir.Module, fn *ir.Function, loc string, c goConstruct, graph *callGraph) unsupportedReport {
	if isUserFunc(fn.Name) {
		return unsupportedReport{key: fn.Name + "\x00" + c.name, msg: c.sentence() + goLine(loc), loc: loc}
	}
	boundary, call, ok := graph.userCall(fn.Name)
	var callLoc string
	switch {
	case !ok:
		// A function only a variable refers to, such as one a library's package-level variable holds.
		boundary = fn.Name
	case isGeneratedFunc(boundary):
		// TinyGo writes a function, such as an interface method's dispatcher, for the program's own code.
		callLoc = sourceLoc(m, call.inst)
		return unsupportedReport{key: call.caller.Name + "\x00" + c.name, msg: c.sentence() + goLine(callLoc),
			loc: callLoc}
	default:
		callLoc = sourceLoc(m, call.inst)
	}
	msg := fmt.Sprintf("%s is not supported in BPF programs: it needs %s", boundary, c.name)
	if loc != "" {
		msg += " at " + loc
	}
	return unsupportedReport{key: boundary + "\x00" + callLoc, msg: msg + goLine(callLoc), loc: callLoc,
		library: true, uncalled: !ok}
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
	funcs := m.FunctionsByName()
	g := &callGraph{callers: make(map[string][]callSite)}
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				for _, name := range ir.GlobalRefs(inst.String()) {
					if funcs[name] != nil && name != fn.Name {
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
