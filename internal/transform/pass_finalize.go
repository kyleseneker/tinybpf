package transform

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

const (
	bpfStackLimit      = 512
	stackWarnThreshold = 384
)

var allocaSizeRe = regexp.MustCompile(`alloca \[(\d+) x i8\]`)

// finalizeModule adds a GPL license if missing and removes unreferenced definitions.
func finalizeModule(m *ir.Module, w io.Writer) {
	stripKfuncPrefixModule(m)
	addLicenseModule(m)
	cleanupModule(m)
}

// PostOptScrub runs the post-opt passes on m: relax atomic adds whose results
// opt left unused, then end each panic path with a return of 0 and replace any
// other unreachable terminator with a default return. It is exported for use by
// package pipeline after the opt stage.
func PostOptScrub(m *ir.Module, w io.Writer) error {
	relaxUnusedAtomicAddsModule(m)
	return rewriteUnreachableModule(m, w)
}

// rewriteUnreachableModule ends each panic path, a call to panicCallee, with a
// return of 0 from its program, strips @llvm.trap calls, and replaces any other
// unreachable terminator with a default ret for the enclosing function's return
// type; the BPF llc backend rejects all three. It fails if a panic path is left
// in a subprogram, which opt did not inline into a program: the subprogram
// could not end the program that called it.
func rewriteUnreachableModule(m *ir.Module, w io.Writer) error {
	metaByID := metadataByID(m)
	var errs []error
	total, panics := 0, 0
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		n, p, first := rewriteUnreachableInFunction(fn)
		total += n
		panics += p
		if p > 0 && fn.Section == ".text" {
			errs = append(errs, fmt.Errorf("function %s can panic%s, but it is not inlined into a program, so a "+
				"panic could not end the program", fn.Name, atSource(metaByID, first)))
		}
	}
	removeTrapDeclare(m)
	removePanicDeclare(m)
	if len(errs) > 0 {
		return diag.WrapErrors(diag.StageOpt, "post-opt scrub", errs,
			"a function whose address is taken, such as a callback, is not inlined; check the condition that panics "+
				"before the call and return instead")
	}
	if panics > 0 && w != nil {
		fmt.Fprintf(w, "[opt-scrub] %d panic path(s) end their program with a return of 0\n", panics)
	}
	if other := total - panics; other > 0 && w != nil {
		fmt.Fprintf(w, "[opt-scrub] replaced %d unreachable terminator(s) with a default return\n", other)
	}
	return nil
}

// rewriteUnreachableInFunction removes panicCallee and @llvm.trap calls and
// replaces unreachable instructions with default ret instructions in fn's
// blocks. It returns the number of rewrites, how many were panic paths, and the
// first panic call's text.
func rewriteUnreachableInFunction(fn *ir.Function) (int, int, string) {
	ir.EnsureBlocks(fn)
	count, panics, first := 0, 0, ""
	retStmt := defaultRetForType(fn.RetType)
	for _, block := range fn.Blocks {
		kept := block.Instructions[:0]
		for _, inst := range block.Instructions {
			if isPanicCall(inst) {
				if panics == 0 {
					first = inst.Raw
				}
				panics++
				continue
			}
			if isTrapCall(inst) {
				count++
				continue
			}
			if isUnreachable(inst) {
				indent := leadingWhitespace(inst.Raw)
				inst.Raw = indent + retStmt
				inst.Modified = true
				count++
			}
			kept = append(kept, inst)
		}
		block.Instructions = kept
	}
	if count > 0 || panics > 0 {
		fn.Modified = true
	}
	return count, panics, first
}

// removePanicDeclare marks the declaration of panicCallee as removed.
func removePanicDeclare(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if !e.Removed && e.Kind == ir.TopDeclare && e.Declare != nil && e.Declare.Name == panicCallee {
			e.Removed = true
		}
	}
}

// removeTrapDeclare marks `declare void @llvm.trap()` as removed.
func removeTrapDeclare(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed || e.Kind != ir.TopDeclare || e.Declare == nil {
			continue
		}
		if e.Declare.Name == "llvm.trap" {
			e.Removed = true
		}
	}
}

// isTrapCall reports whether inst is a call to @llvm.trap.
func isTrapCall(inst *ir.Instruction) bool {
	if inst.Kind == ir.InstCall && inst.Call != nil && inst.Call.Callee == "@llvm.trap" {
		return true
	}
	return isTrapCallLine(inst.Raw)
}

// isTrapCallLine reports whether a raw IR line is a direct call to @llvm.trap.
func isTrapCallLine(line string) bool {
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
	return strings.HasPrefix(rest, "@llvm.trap(")
}

// isUnreachable reports whether inst is an unreachable terminator.
func isUnreachable(inst *ir.Instruction) bool {
	s := strings.TrimSpace(inst.Raw)
	return s == "unreachable" || strings.HasPrefix(s, "unreachable ") || strings.HasPrefix(s, "unreachable,")
}

// leadingWhitespace returns the leading whitespace characters of line.
func leadingWhitespace(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// defaultRetForType returns a ret instruction for the given LLVM return type.
func defaultRetForType(retType string) string {
	if isAggregateType(retType) {
		return "ret " + retType + " zeroinitializer"
	}
	switch retType {
	case "", "void":
		return "ret void"
	case "ptr":
		return "ret ptr null"
	case "float", "double", "half":
		return "ret " + retType + " 0.0"
	default:
		return "ret " + retType + " 0"
	}
}

// kernelKfuncName translates a Go kfunc symbol like `main.bpfKfuncBpfTaskFromPid`
// to the kernel kfunc symbol `bpf_task_from_pid`. Callers pass the full Go
// symbol including the `main.` package prefix.
func kernelKfuncName(goName string) string {
	name := strings.TrimPrefix(goName, "main.")
	name = strings.TrimPrefix(name, "bpfKfunc")
	return camelToSnake(name)
}

// stripKfuncPrefixModule renames kfunc declarations and call sites from
// @main.bpfKfuncXxx to the kernel kfunc name (CamelCase -> snake_case), and
// strips the trailing TinyGo context pointer (ptr undef) from kfunc call
// arguments. The naming convention: a Go function `bpfKfuncBpfTaskFromPid`
// maps to the kernel kfunc `bpf_task_from_pid`.
func stripKfuncPrefixModule(m *ir.Module) {
	var renames []mapRename
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed || e.Kind != ir.TopDeclare || e.Declare == nil {
			continue
		}
		if !strings.HasPrefix(e.Declare.Name, "main.bpfKfunc") {
			continue
		}
		oldName := e.Declare.Name
		newName := kernelKfuncName(oldName)
		renames = append(renames, mapRename{
			oldRef: "@" + oldName,
			newRef: "@" + newName,
		})
		e.Declare.Name = newName
	}
	if len(renames) == 0 {
		return
	}
	applyRenames(m, renames)
	applyKfuncRenames(m, renames)
}

// applyKfuncRenames strips the trailing TinyGo context pointer from kfunc call arguments.
func applyKfuncRenames(m *ir.Module, renames []mapRename) {
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Kind != ir.InstCall || inst.Call == nil {
					continue
				}
				for _, r := range renames {
					if inst.Call.Callee == r.newRef {
						inst.Call.Args = stripTrailingUndef(inst.Call.Args)
						inst.Modified = true
					}
				}
			}
		}
	}
}

// addLicenseModule inserts a GPL license global if one is not already present.
func addLicenseModule(m *ir.Module) {
	for _, g := range m.Globals {
		if g.Section == "license" {
			return
		}
	}
	for _, e := range m.Entries {
		if e.Global != nil && strings.Contains(e.Raw, `section "license"`) {
			return
		}
	}
	newGlobal := &ir.Global{
		Name:        "_license",
		Linkage:     "global",
		Type:        "[4 x i8]",
		Initializer: `c"GPL\00"`,
		Section:     "license",
		Align:       1,
		Modified:    true,
	}
	m.Globals = append(m.Globals, newGlobal)

	insertIdx := findFirstFuncEntry(m)
	entry := ir.TopLevelEntry{
		Kind:   ir.TopGlobal,
		Global: newGlobal,
	}

	if insertIdx >= 0 {
		blankEntry := ir.TopLevelEntry{Kind: ir.TopBlank, Raw: ""}
		m.Entries = append(m.Entries[:insertIdx+2], m.Entries[insertIdx:]...)
		m.Entries[insertIdx] = entry
		m.Entries[insertIdx+1] = blankEntry
	} else {
		m.Entries = append(m.Entries, entry)
	}
}

// cleanupModule removes unreferenced declares, globals, and attribute groups, then compacts entries.
func cleanupModule(m *ir.Module) {
	identRefs := buildModuleIdentRefs(m)
	removeUnreferencedDeclares(m, identRefs)
	removeUnreferencedGlobals(m, identRefs)
	removeUnusedAttrGroups(m)
	markOrphanedAttrCommentsInModule(m)
	compactModuleEntries(m)
}

// removeUnreferencedDeclares marks declare entries as removed if no other entry references them.
func removeUnreferencedDeclares(m *ir.Module, identRefs map[string][]int) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed {
			continue
		}
		if e.Declare != nil && e.Declare.Removed {
			e.Removed = true
			continue
		}
		if e.Kind == ir.TopDeclare && e.Declare != nil {
			name := "@" + e.Declare.Name
			if !identReferencedElsewhere(identRefs, name, i) {
				e.Removed = true
				if i > 0 && isAttrComment(m.Entries[i-1]) {
					m.Entries[i-1].Removed = true
				}
			}
		}
	}
}

// removeUnreferencedGlobals marks non-section globals as removed if no other entry references them.
func removeUnreferencedGlobals(m *ir.Module, identRefs map[string][]int) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed || e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		if e.Global.Section != "" || strings.Contains(e.Raw, " section ") {
			continue
		}
		name := "@" + e.Global.Name
		if !identReferencedElsewhere(identRefs, name, i) {
			e.Removed = true
		}
	}
}

// removeUnusedAttrGroups marks attribute groups as removed if no active entry references their ID.
func removeUnusedAttrGroups(m *ir.Module) {
	usedAttrs := collectUsedAttrIDsFromModule(m)
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed || e.Kind != ir.TopAttrGroup || e.AttrGroup == nil {
			continue
		}
		if !usedAttrs[e.AttrGroup.ID] {
			e.Removed = true
		}
	}
}

// buildModuleIdentRefs scans all entries and builds a map of @-identifier to entry indices.
func buildModuleIdentRefs(m *ir.Module) map[string][]int {
	refs := make(map[string][]int)
	for i, e := range m.Entries {
		if e.Removed {
			continue
		}
		for _, line := range entryTextLines(e) {
			for pos := 0; pos < len(line); pos++ {
				if line[pos] != '@' {
					continue
				}
				if pos+1 < len(line) && line[pos+1] == '"' {
					if end := strings.IndexByte(line[pos+2:], '"'); end >= 0 {
						ident := "@" + line[pos+2:pos+2+end]
						refs[ident] = append(refs[ident], i)
						pos += end + 2
					}
					continue
				}
				j := pos + 1
				for j < len(line) && isIdentCharByte(line[j]) {
					j++
				}
				if j > pos+1 {
					ident := line[pos:j]
					refs[ident] = append(refs[ident], i)
					pos = j - 1
				}
			}
		}
	}
	return refs
}

// identReferencedElsewhere reports whether name appears in any entry other than defIdx.
func identReferencedElsewhere(refs map[string][]int, name string, defIdx int) bool {
	for _, idx := range refs[name] {
		if idx != defIdx {
			return true
		}
	}
	return false
}

// isAttrComment reports whether the entry is a "; Function Attrs:" comment.
func isAttrComment(e ir.TopLevelEntry) bool {
	return !e.Removed && e.Kind == ir.TopComment &&
		strings.Contains(e.Raw, "; Function Attrs:")
}

// collectUsedAttrIDsFromModule returns the set of attribute group IDs (#N) referenced by active entries.
func collectUsedAttrIDsFromModule(m *ir.Module) map[string]bool {
	used := make(map[string]bool)
	for _, e := range m.Entries {
		if e.Removed || e.Kind == ir.TopAttrGroup {
			continue
		}
		for _, line := range entryTextLines(e) {
			for pos := range len(line) {
				if line[pos] != '#' {
					continue
				}
				j := pos + 1
				for j < len(line) && line[j] >= '0' && line[j] <= '9' {
					j++
				}
				if j > pos+1 {
					used[line[pos+1:j]] = true
				}
			}
		}
	}
	return used
}

// markOrphanedAttrCommentsInModule removes "; Function Attrs:" comments not followed by a function or declare.
func markOrphanedAttrCommentsInModule(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed || !isAttrComment(*e) {
			continue
		}
		hasTarget := false
		for j := i + 1; j < len(m.Entries); j++ {
			if m.Entries[j].Removed {
				continue
			}
			if m.Entries[j].Kind == ir.TopBlank {
				continue
			}
			if m.Entries[j].Kind == ir.TopFunction || m.Entries[j].Kind == ir.TopDeclare {
				hasTarget = true
			}
			break
		}
		if !hasTarget {
			e.Removed = true
		}
	}
}

// compactModuleEntries removes flagged entries and collapses consecutive blank lines.
func compactModuleEntries(m *ir.Module) {
	n := 0
	prevBlank := false
	for _, e := range m.Entries {
		if e.Removed {
			continue
		}
		blank := e.Kind == ir.TopBlank
		if blank && prevBlank {
			continue
		}
		m.Entries[n] = e
		n++
		prevBlank = blank
	}
	m.Entries = m.Entries[:n]
	for len(m.Entries) > 0 && m.Entries[len(m.Entries)-1].Kind == ir.TopBlank {
		m.Entries = m.Entries[:len(m.Entries)-1]
	}
	m.Entries = append(m.Entries, ir.TopLevelEntry{Kind: ir.TopBlank, Raw: ""})
}

// warnStackUsage estimates per-function stack usage from alloca instructions
// and warns when it approaches the 512-byte BPF stack limit.
func warnStackUsage(m *ir.Module, w io.Writer) {
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		var total int64
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Kind != ir.InstAlloca || inst.Alloca == nil {
					continue
				}
				// Extract array size from types like "[16 x i8]"
				if locs := allocaSizeRe.FindStringSubmatch(inst.Raw); locs != nil {
					n, err := strconv.ParseInt(locs[1], 10, 64)
					if err == nil {
						total += n
					}
				}
			}
		}
		if total >= stackWarnThreshold {
			fmt.Fprintf(w, "[transform] %s: estimated stack usage ~%d bytes (BPF limit is %d); consider reducing local variable size or using map storage\n",
				fn.Name, total, bpfStackLimit)
		}
	}
}
