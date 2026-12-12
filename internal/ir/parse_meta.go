package ir

import (
	"strconv"
	"strings"
)

// parseMetadataNode parses a numbered metadata definition into a MetadataNode.
func parseMetadataNode(line, trimmed string, id int) *MetadataNode {
	mn := &MetadataNode{
		ID:  id,
		Raw: line,
	}

	eqIdx := strings.IndexByte(trimmed, '=')
	if eqIdx < 0 {
		return mn
	}
	rhs := strings.TrimSpace(trimmed[eqIdx+1:])

	if strings.HasPrefix(rhs, "distinct ") {
		mn.Distinct = true
		rhs = strings.TrimSpace(rhs[9:])
	}

	if strings.HasPrefix(rhs, "!{") {
		mn.Tuple = parseTupleRefs(rhs)
		if mn.Tuple == nil {
			mn.Tuple = []string{}
		}
		return mn
	}

	if strings.HasPrefix(rhs, "!DI") || strings.HasPrefix(rhs, "!DW") {
		parenIdx := strings.IndexByte(rhs, '(')
		if parenIdx > 1 {
			mn.Kind = rhs[1:parenIdx]
		}
		mn.Fields, mn.order, mn.quoted = parseDIFields(rhs)
	}

	return mn
}

// parseNamedMetadata parses a named metadata node into a NamedMetadata.
func parseNamedMetadata(trimmed string) *NamedMetadata {
	nm := &NamedMetadata{}
	eqIdx := strings.IndexByte(trimmed, '=')
	if eqIdx < 0 {
		return nm
	}
	nm.Name = strings.TrimSpace(trimmed[1:eqIdx])
	rhs := strings.TrimSpace(trimmed[eqIdx+1:])
	if strings.HasPrefix(rhs, "!{") {
		nm.Refs = parseTupleRefs(rhs)
	}
	return nm
}

// parseTupleRefs returns the operands of a tuple, such as !{!0, null, !"a, b"}, or nil if s is none or has none.
func parseTupleRefs(s string) []string {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return nil
	}
	end := closeBracket(s, start)
	if end < 0 {
		return nil
	}
	return SplitOperands(s[start+1 : end])
}

// metadataID returns the number of the metadata node that s, such as !42 or a definition !42 = ..., starts with a
// reference to, and the rest of s after the reference, or -1 and s if s starts with none.
func metadataID(s string) (int, string) {
	end := 1
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if s == "" || s[0] != '!' || end == 1 {
		return -1, s
	}
	n, err := strconv.Atoi(s[1:end])
	if err != nil {
		return -1, s
	}
	return n, s[end:]
}

// parseDIFields extracts a DI node's fields along with their source order and quoting.
func parseDIFields(s string) (fields map[string]string, order []string, quoted map[string]bool) {
	parenIdx := strings.IndexByte(s, '(')
	if parenIdx < 0 {
		return nil, nil, nil
	}
	closeIdx := closeBracket(s, parenIdx)
	if closeIdx < 0 {
		return nil, nil, nil
	}
	body := s[parenIdx+1 : closeIdx]
	return splitDIKeyValues(body)
}

// splitDIKeyValues splits comma-separated "key: value" pairs into a map, unquoting string values.
func splitDIKeyValues(body string) (fields map[string]string, order []string, quoted map[string]bool) {
	fields = make(map[string]string)
	quoted = make(map[string]bool)
	for _, kv := range SplitOperands(body) {
		colonIdx := strings.IndexByte(kv, ':')
		if colonIdx <= 0 {
			continue
		}
		key := strings.TrimSpace(kv[:colonIdx])
		val := strings.TrimSpace(kv[colonIdx+1:])
		isQuoted := strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`) && len(val) >= 2
		if isQuoted {
			val = val[1 : len(val)-1]
		}
		quoted[key] = isQuoted
		if _, dup := fields[key]; !dup {
			order = append(order, key)
		}
		fields[key] = val
	}
	return fields, order, quoted
}

// parseAttachments returns the metadata attachments of s, a global, function, or instruction line, such as !dbg !5 in
// "store i32 0, ptr %p, !dbg !5", and where the first starts in s, or len(s) if s has none. An attachment is a
// metadata kind and a node, outside brackets and quoted text.
func parseAttachments(s string) (Attachments, int) {
	var as Attachments
	first := len(s)
	prev, prevStart := "", 0
	for i := 0; i < len(s); {
		if c := s[i]; c == ' ' || c == '\t' || c == ',' {
			i++
			continue
		}
		start := i
		i += wordEnd(s[i:])
		tok := strings.TrimSuffix(s[start:i], ",")
		if id, rest := metadataID(tok); id >= 0 && rest == "" && isMetadataKind(prev) {
			as = append(as, MetaAttach{Key: prev[1:], Value: tok})
			first = min(first, prevStart)
			tok = ""
		}
		prev, prevStart = tok, start
	}
	return as, first
}

// isMetadataKind reports whether s is a metadata kind as an attachment names it, such as !dbg or
// !llvm.preserve.access.index.
func isMetadataKind(s string) bool {
	if len(s) < 2 || s[0] != '!' || s[1] >= '0' && s[1] <= '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !IsIdentChar(s[i]) {
			return false
		}
	}
	return true
}
