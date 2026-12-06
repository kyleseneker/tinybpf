package ir

import (
	"fmt"
	"strconv"
	"strings"
)

// Parse reads LLVM IR text and returns a structured Module.
func Parse(input string) (*Module, error) {
	lines := strings.Split(input, "\n")
	m := &Module{}
	p := &parser{lines: lines, mod: m}
	if err := p.parseModule(); err != nil {
		return nil, err
	}
	return m, nil
}

type parser struct {
	lines []string
	pos   int
	mod   *Module
}

// atEnd reports whether all input lines have been consumed.
func (p *parser) atEnd() bool {
	return p.pos >= len(p.lines)
}

// peek returns the current line without advancing.
func (p *parser) peek() string {
	if p.atEnd() {
		return ""
	}
	return p.lines[p.pos]
}

// advance returns the current line and moves to the next.
func (p *parser) advance() string {
	line := p.lines[p.pos]
	p.pos++
	return line
}

// parseModule iterates over all lines and dispatches each to the appropriate parser.
func (p *parser) parseModule() error {
	for !p.atEnd() {
		line := p.peek()
		trimmed := strings.TrimSpace(line)

		if p.parseHeader(line, trimmed) {
			p.advance()
			continue
		}
		switch {
		case trimmed == "":
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopBlank, Raw: line})
			p.advance()

		case strings.HasPrefix(trimmed, ";"):
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopComment, Raw: line})
			p.advance()

		case strings.HasPrefix(trimmed, "%") && strings.Contains(trimmed, "= type"):
			td := p.parseTypeDef(line, trimmed)
			p.mod.TypeDefs = append(p.mod.TypeDefs, td)
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopTypeDef, Raw: line, TypeDef: td})
			p.advance()

		case strings.HasPrefix(trimmed, "@"):
			p.handleGlobalLine(line, trimmed)
			p.advance()

		case strings.HasPrefix(trimmed, "declare "):
			d := parseDeclare(line, trimmed)
			p.mod.Declares = append(p.mod.Declares, d)
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopDeclare, Raw: line, Declare: d})
			p.advance()

		case strings.HasPrefix(trimmed, "define "):
			fn, err := p.parseFunction()
			if err != nil {
				return err
			}
			p.mod.Functions = append(p.mod.Functions, fn)
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopFunction, Function: fn})

		case strings.HasPrefix(trimmed, "attributes #"):
			ag := parseAttrGroup(line, trimmed)
			p.mod.AttrGroups = append(p.mod.AttrGroups, ag)
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopAttrGroup, Raw: line, AttrGroup: ag})
			p.advance()

		case strings.HasPrefix(trimmed, "!"):
			p.handleMetadataLine(line, trimmed)
			p.advance()

		default:
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopComment, Raw: line})
			p.advance()
		}
	}
	return nil
}

// parseHeader records line, whose text is trimmed, if it is one of the module's header lines: its source file name,
// data layout, triple, or module-level inline assembly. It reports whether it is.
func (p *parser) parseHeader(line, trimmed string) bool {
	var kind TopLevelKind
	switch {
	case strings.HasPrefix(trimmed, "source_filename"):
		kind, p.mod.SourceFilename = TopSourceFilename, extractQuoted(trimmed)
	case strings.HasPrefix(trimmed, "target datalayout"):
		kind, p.mod.DataLayout = TopDataLayout, extractQuoted(trimmed)
	case strings.HasPrefix(trimmed, "target triple"):
		kind, p.mod.Triple = TopTriple, extractQuoted(trimmed)
	case strings.HasPrefix(trimmed, "module asm "):
		kind = TopModuleAsm
	default:
		return false
	}
	p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: kind, Raw: line})
	return true
}

// handleGlobalLine processes a line starting with "@" as a global variable or comment.
func (p *parser) handleGlobalLine(line, trimmed string) {
	if !strings.Contains(trimmed, "=") || strings.HasPrefix(trimmed, "@llvm.") {
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopComment, Raw: line})
		return
	}
	g := parseGlobal(line, trimmed)
	if g != nil {
		p.mod.Globals = append(p.mod.Globals, g)
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopGlobal, Raw: line, Global: g})
	} else {
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopComment, Raw: line})
	}
}

// handleMetadataLine processes a line starting with "!" as metadata or a comment.
func (p *parser) handleMetadataLine(line, trimmed string) {
	if !strings.Contains(trimmed, "=") {
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopComment, Raw: line})
		return
	}
	id := extractMetadataID(trimmed)
	if id >= 0 {
		mn := parseMetadataNode(line, trimmed, id)
		p.mod.MetadataNodes = append(p.mod.MetadataNodes, mn)
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopMetadata, Raw: line, Metadata: mn})
	} else {
		nm := parseNamedMetadata(line, trimmed)
		p.mod.NamedMetadata = append(p.mod.NamedMetadata, nm)
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopNamedMetadata, Raw: line, NamedMetadata: nm})
	}
}

// parseTypeDef parses a named struct type definition into a TypeDef node.
func (p *parser) parseTypeDef(line, trimmed string) *TypeDef {
	td := &TypeDef{Raw: line}
	eqIdx := strings.Index(trimmed, " = type")
	if eqIdx > 0 {
		td.Name = trimmed[:eqIdx]
	}
	braceStart := strings.IndexByte(trimmed, '{')
	braceEnd := strings.LastIndexByte(trimmed, '}')
	if braceStart >= 0 && braceEnd > braceStart {
		body := trimmed[braceStart+1 : braceEnd]
		td.Fields = splitStructFields(body)
	}
	return td
}

// parseGlobal parses a module-level global definition, returning nil if the line is not a valid global.
func parseGlobal(line, trimmed string) *Global {
	if len(trimmed) < 2 || trimmed[0] != '@' {
		return nil
	}
	nameEnd := identEnd(trimmed, 1)
	if nameEnd >= len(trimmed) {
		return nil
	}
	name := unquoteIdent(trimmed[1:nameEnd])

	rest := strings.TrimSpace(trimmed[nameEnd:])
	if !strings.HasPrefix(rest, "=") {
		return nil
	}
	rest = strings.TrimSpace(rest[1:])

	g := &Global{Name: name, Raw: line}

	g.Linkage, g.Type, g.Initializer = parseGlobalBody(rest)
	g.Section = extractSection(line)
	g.Align = extractAlign(line)
	g.Metadata = extractMetaAttachments(line)
	return g
}

// parseGlobalBody extracts the linkage, type, and initializer from the right-hand side of a global definition.
func parseGlobalBody(rest string) (linkage, typeName, init string) {
	linkage, rest = consumeLinkage(rest)

	if strings.HasPrefix(rest, "zeroinitializer") {
		return linkage, "", "zeroinitializer"
	}

	typeEnd := findTypeEnd(rest)
	if typeEnd > 0 {
		typeName = strings.TrimSpace(rest[:typeEnd])
		rest = strings.TrimSpace(rest[typeEnd:])
	}

	switch {
	case strings.HasPrefix(rest, "{"):
		braceEnd := findMatchingBrace(rest, '{', '}')
		if braceEnd > 0 {
			init = rest[:braceEnd+1]
		}
	case strings.HasPrefix(rest, "["):
		bracketEnd := findMatchingBrace(rest, '[', ']')
		if bracketEnd > 0 {
			init = rest[:bracketEnd+1]
		}
	case strings.HasPrefix(rest, "zeroinitializer"):
		init = "zeroinitializer"
	case strings.HasPrefix(rest, `c"`):
		qEnd := strings.Index(rest[2:], `"`)
		if qEnd >= 0 {
			init = rest[:qEnd+3]
		}
	default:
		// A declaration, such as an extern variable, has no initializer: a comma or nothing follows its type.
		if commaIdx := strings.IndexByte(rest, ','); commaIdx >= 0 {
			init = strings.TrimSpace(rest[:commaIdx])
		} else {
			init = strings.TrimSpace(rest)
		}
	}

	return linkage, typeName, init
}

// linkageQualifiers are tokens that may appear before "global" or "constant" in a linkage prefix.
var linkageQualifiers = map[string]bool{
	"private": true, "internal": true, "external": true,
	"linkonce_odr": true, "weak_odr": true, "available_externally": true,
	"unnamed_addr": true, "local_unnamed_addr": true,
}

// consumeLinkage strips a recognized linkage prefix from s, returning the linkage and the remainder.
func consumeLinkage(s string) (string, string) {
	var consumed []string
	rest := s
	for {
		spaceIdx := strings.IndexByte(rest, ' ')
		if spaceIdx < 0 {
			break
		}
		token := rest[:spaceIdx]
		if token == "global" || token == "constant" {
			consumed = append(consumed, token)
			rest = rest[spaceIdx+1:]
			return strings.Join(consumed, " "), rest
		}
		if !linkageQualifiers[token] {
			break
		}
		consumed = append(consumed, token)
		rest = rest[spaceIdx+1:]
	}
	// Check for "global" or "constant" as the last token without trailing space
	for _, kw := range []string{"global", "constant"} {
		if rest == kw || strings.HasPrefix(rest, kw+" ") {
			consumed = append(consumed, kw)
			rest = strings.TrimPrefix(rest, kw)
			rest = strings.TrimPrefix(rest, " ")
			return strings.Join(consumed, " "), rest
		}
	}
	return "", s
}

// findTypeEnd returns the byte offset where the leading type token in s ends.
func findTypeEnd(s string) int {
	if len(s) == 0 {
		return 0
	}
	if s[0] == '%' {
		return identEnd(s, 1)
	}
	if s[0] == '[' {
		brEnd := findMatchingBrace(s, '[', ']')
		if brEnd >= 0 {
			return brEnd + 1
		}
	}
	if s[0] == '{' {
		brEnd := findMatchingBrace(s, '{', '}')
		if brEnd >= 0 {
			return brEnd + 1
		}
	}
	if strings.HasPrefix(s, "<{") {
		if brEnd := findMatchingBrace(s, '<', '>'); brEnd >= 0 {
			return brEnd + 1
		}
	}
	types := []string{"i8", "i16", "i32", "i64", "i128", "ptr", "void", "float", "double"}
	for _, t := range types {
		if strings.HasPrefix(s, t) && (len(s) == len(t) || !isIdentChar(s[len(t)])) {
			return len(t)
		}
	}
	return 0
}

// findMatchingBrace returns the index of the closing delimiter that matches s[0], or -1.
func findMatchingBrace(s string, open, close byte) int {
	if len(s) == 0 || s[0] != open {
		return -1
	}
	depth := 0
	quoted := false
	for i := range len(s) {
		switch c := s[i]; {
		case c == '"':
			// Strings such as c"a}b" can hold either brace; LLVM escapes a quote in one as \22.
			quoted = !quoted
		case quoted:
		case c == open:
			depth++
		case c == close:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// parseDeclare parses a function declaration line into a Declare node.
func parseDeclare(line, trimmed string) *Declare {
	d := &Declare{Raw: line}
	atIdx := strings.IndexByte(trimmed, '@')
	if atIdx < 0 {
		d.Name = ""
		return d
	}
	d.RetType = strings.TrimSpace(trimmed[len("declare "):atIdx])
	nameStart := atIdx + 1
	nameEnd := identEnd(trimmed, nameStart)
	d.Name = unquoteIdent(trimmed[nameStart:nameEnd])
	if nameEnd < len(trimmed) && trimmed[nameEnd] == '(' {
		parenEnd := strings.LastIndexByte(trimmed, ')')
		if parenEnd > nameEnd {
			d.Params = trimmed[nameEnd+1 : parenEnd]
		}
	}
	return d
}

// parseFunction parses a function definition and its body into a Function node.
func (p *parser) parseFunction() (*Function, error) {
	line := p.advance()
	trimmed := strings.TrimSpace(line)
	fn := &Function{Raw: line}

	atIdx := strings.IndexByte(trimmed, '@')
	if atIdx < 0 {
		return nil, fmt.Errorf("line %d: define without function name: %s", p.pos, trimmed)
	}
	fn.RetType = extractDefineRetType(trimmed)
	nameStart := atIdx + 1
	nameEnd := nameStart
	if nameStart < len(trimmed) && trimmed[nameStart] == '"' {
		closeQuote := strings.IndexByte(trimmed[nameStart+1:], '"')
		if closeQuote < 0 {
			return nil, fmt.Errorf("line %d: unterminated quoted function name: %s", p.pos, trimmed)
		}
		fn.Name = trimmed[nameStart+1 : nameStart+1+closeQuote]
		nameEnd = nameStart + closeQuote + 2
	} else {
		for nameEnd < len(trimmed) && isIdentChar(trimmed[nameEnd]) {
			nameEnd++
		}
		fn.Name = trimmed[nameStart:nameEnd]
	}

	if nameEnd < len(trimmed) && trimmed[nameEnd] == '(' {
		parenEnd := findCloseParen(trimmed, nameEnd)
		if parenEnd > nameEnd {
			fn.Params = trimmed[nameEnd+1 : parenEnd]
			fn.Attrs = strings.TrimSpace(trimmed[parenEnd+1:])
		}
	}

	fn.Section = extractSection(trimmed)
	fn.AttrRef = extractAttrRef(fn.Attrs)
	fn.Metadata = extractMetaAttachments(trimmed)

	depth := strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
	if depth > 0 {
		p.parseFunctionBody(fn, depth)
	}

	return fn, nil
}

// parseFunctionBody parses the body lines of a function definition into basic blocks.
func (p *parser) parseFunctionBody(fn *Function, depth int) {
	var curBlock *BasicBlock
	for !p.atEnd() && depth > 0 {
		bline := p.advance()
		fn.BodyRaw = append(fn.BodyRaw, bline)
		btrimmed := strings.TrimSpace(bline)

		depth += strings.Count(btrimmed, "{") - strings.Count(btrimmed, "}")

		if depth <= 0 {
			break
		}

		if btrimmed == "" || strings.HasPrefix(btrimmed, ";") || strings.HasPrefix(btrimmed, "#dbg_") {
			if curBlock != nil {
				curBlock.Instructions = append(curBlock.Instructions, &Instruction{
					Kind: InstOther,
					Raw:  bline,
				})
			}
			continue
		}

		if isLabel(btrimmed) {
			label := btrimmed[:len(btrimmed)-1]
			curBlock = &BasicBlock{Label: label}
			fn.Blocks = append(fn.Blocks, curBlock)
			continue
		}

		inst := parseInstruction(bline, btrimmed)
		if curBlock == nil {
			curBlock = &BasicBlock{Label: ""}
			fn.Blocks = append(fn.Blocks, curBlock)
		}
		curBlock.Instructions = append(curBlock.Instructions, inst)
	}
}

// parseAttrGroup parses an attribute group definition into an AttrGroup node.
func parseAttrGroup(line, trimmed string) *AttrGroup {
	ag := &AttrGroup{Raw: line}
	rest := strings.TrimPrefix(trimmed, "attributes #")
	idEnd := 0
	for idEnd < len(rest) && rest[idEnd] >= '0' && rest[idEnd] <= '9' {
		idEnd++
	}
	ag.ID = rest[:idEnd]
	braceStart := strings.IndexByte(trimmed, '{')
	braceEnd := strings.LastIndexByte(trimmed, '}')
	if braceStart >= 0 && braceEnd > braceStart {
		ag.Body = trimmed[braceStart+1 : braceEnd]
	}
	return ag
}

// extractQuoted returns the first double-quoted value found in line.
func extractQuoted(line string) string {
	idx := strings.Index(line, `"`)
	if idx < 0 {
		return ""
	}
	end := strings.Index(line[idx+1:], `"`)
	if end < 0 {
		return ""
	}
	return line[idx+1 : idx+1+end]
}

// extractSection returns the section name from a 'section "name"' clause, or empty.
func extractSection(line string) string {
	const marker = `section "`
	idx := strings.Index(line, marker)
	if idx < 0 {
		return ""
	}
	start := idx + len(marker)
	end := strings.IndexByte(line[start:], '"')
	if end < 0 {
		return ""
	}
	return line[start : start+end]
}

// extractAlign returns the alignment value from an 'align N' clause, or 0.
func extractAlign(line string) int {
	const marker = "align "
	idx := strings.LastIndex(line, marker)
	if idx < 0 {
		return 0
	}
	start := idx + len(marker)
	end := start
	for end < len(line) && line[end] >= '0' && line[end] <= '9' {
		end++
	}
	if end == start {
		return 0
	}
	n, _ := strconv.Atoi(line[start:end])
	return n
}

// extractMetaAttachments scans a line for !key !N metadata attachments and returns them.
func extractMetaAttachments(line string) []MetaAttach {
	var attachments []MetaAttach
	pos := 0
	for pos < len(line) {
		idx := strings.Index(line[pos:], "!")
		if idx < 0 {
			break
		}
		absIdx := pos + idx
		if absIdx > 0 && line[absIdx-1] == '"' {
			pos = absIdx + 1
			continue
		}
		if absIdx+1 < len(line) && line[absIdx+1] >= '0' && line[absIdx+1] <= '9' {
			pos = absIdx + 1
			continue
		}
		if absIdx+1 >= len(line) {
			break
		}
		ma, keyEnd, ok := tryParseMetaAttach(line, absIdx)
		if ok {
			attachments = append(attachments, ma)
		}
		pos = keyEnd
	}
	return attachments
}

// tryParseMetaAttach attempts to parse a "!key !N" metadata attachment starting at absIdx.
func tryParseMetaAttach(line string, absIdx int) (MetaAttach, int, bool) {
	keyStart := absIdx + 1
	keyEnd := keyStart
	for keyEnd < len(line) && (isIdentChar(line[keyEnd]) || line[keyEnd] == '.') {
		keyEnd++
	}
	if keyEnd >= len(line) || keyEnd == keyStart {
		return MetaAttach{}, keyEnd, false
	}
	key := line[keyStart:keyEnd]
	rest := strings.TrimSpace(line[keyEnd:])
	if !strings.HasPrefix(rest, "!") {
		return MetaAttach{}, keyEnd, false
	}
	valEnd := 1
	for valEnd < len(rest) && rest[valEnd] >= '0' && rest[valEnd] <= '9' {
		valEnd++
	}
	if valEnd <= 1 {
		return MetaAttach{}, keyEnd, false
	}
	return MetaAttach{Key: key, Value: rest[:valEnd]}, keyEnd, true
}

// extractAttrRef returns the first #N attribute group reference found in attrs, or empty.
func extractAttrRef(attrs string) string {
	for i := range len(attrs) {
		if attrs[i] == '#' {
			end := i + 1
			for end < len(attrs) && attrs[end] >= '0' && attrs[end] <= '9' {
				end++
			}
			if end > i+1 {
				return attrs[i:end]
			}
		}
	}
	return ""
}

// extractDefineRetType extracts the return type from a define line, skipping linkage keywords.
func extractDefineRetType(line string) string {
	atIdx := strings.IndexByte(line, '@')
	if atIdx < 0 {
		return ""
	}
	rest := strings.TrimSpace(line[len("define "):atIdx])
	for rest != "" {
		tok := rest[:balancedEnd(rest, 0, ' ')]
		name, _, _ := strings.Cut(tok, "(")
		if !definePrefixes[name] {
			break
		}
		rest = strings.TrimSpace(rest[len(tok):])
		if name == "align" || name == "cc" {
			_, rest, _ = strings.Cut(rest, " ")
			rest = strings.TrimSpace(rest)
		}
	}
	if rest == "" {
		return ""
	}
	if strings.ContainsRune("{[<", rune(rest[0])) {
		return rest[:balancedEnd(rest, 0, 0)]
	}
	return strings.Fields(rest)[0]
}

// definePrefixes are the keywords and return attributes that can come before a define's return type.
var definePrefixes = map[string]bool{
	"private": true, "internal": true, "available_externally": true, "linkonce": true, "weak": true, "common": true,
	"appending": true, "extern_weak": true, "linkonce_odr": true, "weak_odr": true, "external": true,
	"dso_local": true, "dso_preemptable": true, "default": true, "hidden": true, "protected": true,
	"dllimport": true, "dllexport": true, "local_unnamed_addr": true,
	"ccc": true, "fastcc": true, "coldcc": true, "cc": true,
	"noundef": true, "zeroext": true, "signext": true, "inreg": true, "noalias": true, "nonnull": true,
	"dereferenceable": true, "dereferenceable_or_null": true, "align": true, "range": true, "nofpclass": true,
}

// balancedEnd returns the end of the text in s that starts at i and runs to stop (or the end of s) outside any
// brackets, or, with stop 0, to the end of the bracketed group that starts at i.
func balancedEnd(s string, i int, stop byte) int {
	depth := 0
	for j := i; j < len(s); j++ {
		switch c := s[j]; {
		case c == '(' || c == '[' || c == '{' || c == '<':
			depth++
		case c == ')' || c == ']' || c == '}' || c == '>':
			depth--
			if depth == 0 && stop == 0 {
				return j + 1
			}
		case c == stop && depth == 0:
			return j
		}
	}
	return len(s)
}

// findCloseParen returns the index of the closing ')' matching s[openIdx], or -1.
func findCloseParen(s string, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// isLabel reports whether trimmed is a basic block label (e.g. "entry:").
func isLabel(trimmed string) bool {
	if len(trimmed) < 2 || trimmed[len(trimmed)-1] != ':' {
		return false
	}
	name := trimmed[:len(trimmed)-1]
	if len(name) == 0 {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') &&
			(r < '0' || r > '9') && r != '_' && r != '.' && r != '-' {
			return false
		}
	}
	return true
}

// isIdentChar reports whether c is a valid LLVM identifier character.
func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '.'
}

// identEnd returns the end of the identifier at s[start], just after its @ or % sigil. A quoted name, such as
// @"github.com/kyleseneker/tinybpf/bpf.MapLookupElem", ends after its closing quote. It returns start if there is
// no identifier.
func identEnd(s string, start int) int {
	if start < len(s) && s[start] == '"' {
		if end := strings.IndexByte(s[start+1:], '"'); end >= 0 {
			return start + end + 2
		}
		return start
	}
	end := start
	for end < len(s) && isIdentChar(s[end]) {
		end++
	}
	return end
}

// unquoteIdent strips the quotes from a quoted identifier name.
func unquoteIdent(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// QuoteIdent returns name as it must appear after an @ or % sigil: bare when every character may appear in a bare
// identifier, and quoted otherwise.
func QuoteIdent(name string) string {
	for i := range len(name) {
		if !isIdentChar(name[i]) {
			return `"` + name + `"`
		}
	}
	return name
}

// extractMetadataID returns the numeric ID from "!N = ..." or -1 if the line is not a numbered metadata definition.
func extractMetadataID(line string) int {
	if len(line) < 2 || line[0] != '!' || line[1] < '0' || line[1] > '9' {
		return -1
	}
	n := int(line[1] - '0')
	i := 2
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		n = n*10 + int(line[i]-'0')
		i++
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i < len(line) && line[i] == '=' {
		return n
	}
	return -1
}

// splitStructFields splits the body of a struct type into individual field type strings.
func splitStructFields(body string) []string {
	var fields []string
	depth := 0
	start := 0
	for i := range len(body) {
		switch body[i] {
		case '[', '{', '(':
			depth++
		case ']', '}', ')':
			depth--
		case ',':
			if depth == 0 {
				f := strings.TrimSpace(body[start:i])
				if f != "" {
					fields = append(fields, f)
				}
				start = i + 1
			}
		}
	}
	if f := strings.TrimSpace(body[start:]); f != "" {
		fields = append(fields, f)
	}
	return fields
}
