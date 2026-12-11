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
	inner := extractBraced(s, '{', '}')
	if strings.TrimSpace(inner) == "" {
		return nil
	}
	return splitDIPairs(inner)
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
	closeIdx := strings.LastIndexByte(s, ')')
	if closeIdx <= parenIdx {
		return nil, nil, nil
	}
	body := s[parenIdx+1 : closeIdx]
	return splitDIKeyValues(body)
}

// splitDIKeyValues splits comma-separated "key: value" pairs into a map, unquoting string values.
func splitDIKeyValues(body string) (fields map[string]string, order []string, quoted map[string]bool) {
	fields = make(map[string]string)
	quoted = make(map[string]bool)
	for _, kv := range splitDIPairs(body) {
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

// splitDIPairs splits on commas, respecting nested delimiters and quoted strings.
func splitDIPairs(body string) []string {
	var pairs []string
	depth := 0
	inQuote := false
	start := 0
	for i := range len(body) {
		c := body[i]
		if c == '"' && (i == 0 || body[i-1] != '\\') {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		switch c {
		case '(', '{':
			depth++
		case ')', '}':
			depth--
		case ',':
			if depth == 0 {
				pairs = append(pairs, strings.TrimSpace(body[start:i]))
				start = i + 1
			}
		}
	}
	if f := strings.TrimSpace(body[start:]); f != "" {
		pairs = append(pairs, f)
	}
	return pairs
}

// extractBraced returns the content between the first open and last close delimiter in s.
func extractBraced(s string, open, close byte) string {
	openIdx := strings.IndexByte(s, open)
	if openIdx < 0 {
		return ""
	}
	closeIdx := strings.LastIndexByte(s, close)
	if closeIdx <= openIdx {
		return ""
	}
	return s[openIdx+1 : closeIdx]
}
