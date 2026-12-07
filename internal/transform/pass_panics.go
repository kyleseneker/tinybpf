package transform

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// panicCallee is the function a panic path calls once the panics pass rewrites it. It is opaque and noreturn, so opt
// keeps the branch that leads to it; a path that ended in a bare unreachable would be undefined behavior, which opt
// deletes along with the check that guards it, such as a bounds check or the condition of an explicit panic.
const panicCallee = "tinybpf.panic"

// panicDeclare declares panicCallee. cold tells opt the path is rarely taken.
const panicDeclare = "declare void @tinybpf.panic() noreturn nounwind cold"

// reDbgSuffix matches the debug location attached to an instruction.
var reDbgSuffix = regexp.MustCompile(`, !dbg !\d+\s*$`)

// panicsModule rewrites each panic path, a call to a TinyGo runtime panic function or to abort before unreachable,
// to call panicCallee, which the post-opt pass turns into a return of 0 from the program: a panic, including an
// index out of range or a division by zero, ends the program. It marks alwaysinline each subprogram that can panic,
// so that opt inlines every panic path into a program, since a subprogram cannot end the program that called it.
//
// Nil checks are the exception. Their panic calls are removed and the unreachable left, so opt assumes the pointer
// is not nil and deletes the check, as C has none: the verifier already rejects dereferencing a pointer it cannot
// prove is not nil, such as a map lookup's result, and computing a field's address from a kernel pointer for
// bpf_probe_read_kernel must not end the program, which could leave a reference such as a reserved ring buffer
// record unreleased.
func panicsModule(m *ir.Module) error {
	noInline := noInlineAttrRefs(m)
	metaByID := metadataByID(m)
	var errs []error
	total := 0
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		n, first := rewritePanicPaths(fn)
		if n == 0 {
			continue
		}
		total += n
		if fn.Section != ".text" {
			continue
		}
		if noInline[fn.AttrRef] || hasAttr(fn.Attrs, "noinline") {
			errs = append(errs, fmt.Errorf("function %s can panic%s and is marked noinline", fn.Name,
				atSource(metaByID, first)))
			continue
		}
		if !hasAttr(fn.Attrs, "alwaysinline") {
			fn.AddAttribute("alwaysinline")
		}
	}
	if total > 0 {
		addPanicDeclare(m)
	}
	return diag.WrapErrors(diag.StageTransform, "panics", errs,
		"remove //go:noinline from the function: a panic ends the program, so a function that can panic is inlined "+
			"into the programs that call it")
}

// rewritePanicPaths replaces fn's panic calls with calls to panicCallee, returning how many it replaced and the
// first one's original text.
func rewritePanicPaths(fn *ir.Function) (int, string) {
	ir.EnsureBlocks(fn)
	count, first, modified := 0, "", false
	for _, block := range fn.Blocks {
		kept := block.Instructions[:0]
		for i, inst := range block.Instructions {
			switch {
			case isRuntimePanicCall(block.Instructions, i) && unquotedCallee(inst) == nilPanicCallee:
				modified = true
				continue
			case isAbortCall(inst) || isRuntimePanicCall(block.Instructions, i):
				if count == 0 {
					first = inst.Raw
				}
				count++
				inst = &ir.Instruction{
					Kind: ir.InstOther,
					Raw:  "  call void @" + panicCallee + "()" + reDbgSuffix.FindString(inst.Raw),
				}
			}
			kept = append(kept, inst)
		}
		block.Instructions = kept
	}
	if count > 0 || modified {
		fn.Modified = true
	}
	return count, first
}

// nilPanicCallee is the TinyGo runtime function a failed nil check calls.
const nilPanicCallee = "runtime.nilPanic"

// addPanicDeclare adds panicDeclare to m unless it is already declared.
func addPanicDeclare(m *ir.Module) {
	for _, e := range m.Entries {
		if !e.Removed && e.Kind == ir.TopDeclare && e.Declare != nil && e.Declare.Name == panicCallee {
			return
		}
	}
	decl := &ir.Declare{Name: panicCallee, RetType: "void", Raw: panicDeclare}
	entry := ir.TopLevelEntry{Kind: ir.TopDeclare, Raw: panicDeclare, Declare: decl}
	if at := findFirstFuncEntry(m); at >= 0 {
		m.Entries = append(m.Entries[:at+1], m.Entries[at:]...)
		m.Entries[at] = entry
	} else {
		m.Entries = append(m.Entries, entry)
	}
}

// isPanicCall reports whether inst calls panicCallee.
func isPanicCall(inst *ir.Instruction) bool {
	if inst.Kind == ir.InstCall && inst.Call != nil {
		return inst.Call.Callee == "@"+panicCallee
	}
	return strings.Contains(inst.Raw, "call void @"+panicCallee+"(")
}

// isRuntimePanicCall reports whether insts[i] is a runtime call followed by `unreachable` (a panic path).
func isRuntimePanicCall(insts []*ir.Instruction, i int) bool {
	inst := insts[i]
	if inst.Kind != ir.InstCall || inst.Call == nil {
		return false
	}
	if !strings.HasPrefix(unquotedCallee(inst), "runtime.") {
		return false
	}
	for _, next := range insts[i+1:] {
		s := strings.TrimSpace(next.Raw)
		if strings.HasPrefix(s, "#dbg_") || s == "" {
			continue
		}
		return isUnreachable(next)
	}
	return false
}

// isAbortCall reports whether an instruction is `call void @abort()`.
func isAbortCall(inst *ir.Instruction) bool {
	if inst.Kind == ir.InstCall && inst.Call != nil && inst.Call.Callee == "@abort" {
		return true
	}
	return isAbortCallLine(inst.Raw)
}

// isAbortCallLine reports whether a raw IR line is a direct call to @abort.
// Matches `call void @abort()` with optional leading whitespace, tail/musttail
// prefixes, and trailing attributes or debug metadata.
func isAbortCallLine(line string) bool {
	s := strings.TrimSpace(line)
	for _, pfx := range []string{"tail ", "notail ", "musttail "} {
		if strings.HasPrefix(s, pfx) {
			s = s[len(pfx):]
			break
		}
	}
	if !strings.HasPrefix(s, "call ") {
		return false
	}
	rest := strings.TrimSpace(s[len("call "):])
	if !strings.HasPrefix(rest, "void ") {
		return false
	}
	rest = strings.TrimSpace(rest[len("void "):])
	return strings.HasPrefix(rest, "@abort(")
}

// noInlineAttrRefs returns the attribute group references, such as "#3", whose groups contain noinline or optnone.
func noInlineAttrRefs(m *ir.Module) map[string]bool {
	refs := map[string]bool{}
	for _, ag := range m.AttrGroups {
		if hasAttr(ag.Body, "noinline") || hasAttr(ag.Body, "optnone") {
			refs["#"+ag.ID] = true
		}
	}
	return refs
}

// reDbgRef matches the debug location reference attached to an instruction.
var reDbgRef = regexp.MustCompile(`!dbg !(\d+)`)

// atSource returns " at <file>:<line>" for the debug location attached to the instruction text inst, or "" if it has
// none that resolves to a file.
func atSource(metaByID map[int]*ir.MetadataNode, inst string) string {
	if loc := sourceLoc(metaByID, inst); loc != "" {
		return " at " + loc
	}
	return ""
}

// sourceLoc returns "<file>:<line>" for the debug location attached to the instruction text inst, or "" if it has
// none that resolves to a file. Code opt inlined from the bpf package, such as a map's Lookup, is located where it was
// inlined, in the program's code.
func sourceLoc(metaByID map[int]*ir.MetadataNode, inst string) string {
	mat := reDbgRef.FindStringSubmatch(inst)
	if mat == nil {
		return ""
	}
	loc := metaByID[atoiOrZero(mat[1])]
	for range 16 {
		if loc == nil || loc.Kind != "DILocation" {
			return ""
		}
		at := loc.Fields["inlinedAt"]
		if at == "" || !isBPFPackageFunc(locSubprogram(metaByID, loc)) {
			break
		}
		loc = metaByID[parseMetaID(at)]
	}
	scope := loc.Fields["scope"]
	for range 16 {
		node := metaByID[atoiOrZero(strings.TrimPrefix(scope, "!"))]
		if node == nil {
			return ""
		}
		if file := node.Fields["file"]; file != "" && node.Kind != "DIFile" {
			f := metaByID[atoiOrZero(strings.TrimPrefix(file, "!"))]
			if f == nil || f.Fields["filename"] == "" {
				return ""
			}
			return f.Fields["filename"] + ":" + loc.Fields["line"]
		}
		scope = node.Fields["scope"]
	}
	return ""
}

// locSubprogram returns the DISubprogram that encloses loc, a DILocation, or nil.
func locSubprogram(metaByID map[int]*ir.MetadataNode, loc *ir.MetadataNode) *ir.MetadataNode {
	scope := loc.Fields["scope"]
	for range 16 {
		node := metaByID[parseMetaID(scope)]
		if node == nil || node.Kind == "DISubprogram" {
			return node
		}
		scope = node.Fields["scope"]
	}
	return nil
}

// isBPFPackageFunc reports whether sp, a DISubprogram, is a function or method of the bpf package, by its Go name or
// the name map-btf makes a BTF identifier of.
func isBPFPackageFunc(sp *ir.MetadataNode) bool {
	if sp == nil {
		return false
	}
	name := sp.Fields["name"] + " " + sp.Fields["linkageName"]
	return strings.Contains(name, bpfPackage+".") || strings.Contains(name, btfIdentifier(bpfPackage)+"_")
}

// atoiOrZero returns s as an int, or 0 if it is not a decimal number.
func atoiOrZero(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
