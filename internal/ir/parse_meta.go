package ir

import (
	"fmt"
	"strconv"
	"strings"
)

// parseMetadataNode parses body, what follows "!N = " in a numbered metadata definition, into node id: a tuple, such
// as !{!1, null}, or a specialized node, such as !DIBasicType(name: "int") or !DIExpression(DW_OP_deref), either one
// distinct. Anything else is an error.
func parseMetadataNode(body string, id int) (*MetadataNode, error) {
	mn := &MetadataNode{ID: id}
	rest, distinct := strings.CutPrefix(body, "distinct ")
	mn.Distinct = distinct
	open := strings.IndexAny(rest, "{(")
	if !strings.HasPrefix(rest, "!") || open < 0 || closeBracket(rest, open) != len(rest)-1 {
		return nil, fmt.Errorf("tinybpf does not read this metadata: %s", body)
	}
	if open == 1 && rest[1] == '{' {
		mn.Tuple = parseTupleRefs(rest)
		if mn.Tuple == nil {
			mn.Tuple = []string{}
		}
		return mn, nil
	}
	mn.Kind = rest[1:open]
	if identEnd(mn.Kind, 0) != len(mn.Kind) || rest[open] != '(' {
		return nil, fmt.Errorf("tinybpf does not read this metadata: %s", body)
	}
	args := rest[open+1 : len(rest)-1]
	if mn.Fields, mn.order, mn.quoted = splitDIKeyValues(args); len(mn.Fields) == 0 {
		mn.Fields, mn.order, mn.quoted, mn.Args = nil, nil, nil, args
	}
	return mn, nil
}

// parseNamedMetadata parses trimmed, a named metadata definition such as !llvm.dbg.cu = !{!0}, into a NamedMetadata.
// Anything else is an error.
func parseNamedMetadata(trimmed string) (*NamedMetadata, error) {
	name, tuple, ok := strings.Cut(trimmed, " = ")
	if !ok || len(name) < 2 || identEnd(name, 1) != len(name) || !strings.HasPrefix(tuple, "!{") ||
		closeBracket(tuple, 1) != len(tuple)-1 {
		return nil, fmt.Errorf("tinybpf does not read this line: %s", trimmed)
	}
	return &NamedMetadata{Name: name[1:], Refs: parseTupleRefs(tuple)}, nil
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

// splitDIKeyValues splits body, comma-separated "key: value" pairs, into a map, unquoting string values, or returns
// nil if an operand of body is not such a pair.
func splitDIKeyValues(body string) (fields map[string]string, order []string, quoted map[string]bool) {
	fields = make(map[string]string)
	quoted = make(map[string]bool)
	for _, kv := range SplitOperands(body) {
		colonIdx := strings.IndexByte(kv, ':')
		key := strings.TrimSpace(kv[:max(colonIdx, 0)])
		if key == "" || identEnd(key, 0) != len(key) {
			return nil, nil, nil
		}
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
	for start, end := nextWord(s, 0); start < len(s); start, end = nextWord(s, end) {
		word := s[start:end]
		if id, rest := metadataID(word); id >= 0 && rest == "" && isMetadataKind(prev) {
			as = append(as, MetaAttach{Key: prev[1:], Value: word})
			first = min(first, prevStart)
			word = ""
		}
		prev, prevStart = word, start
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
