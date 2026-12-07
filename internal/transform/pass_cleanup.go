package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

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
