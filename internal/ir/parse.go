package ir

import (
	"fmt"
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
			td := parseTypeDef(trimmed)
			p.mod.TypeDefs = append(p.mod.TypeDefs, td)
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopTypeDef, Raw: line, TypeDef: td})
			p.advance()

		case strings.HasPrefix(trimmed, "@"):
			p.handleGlobalLine(line, trimmed)
			p.advance()

		case strings.HasPrefix(trimmed, "declare "):
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopDeclare, Raw: line, Declare: parseDeclare(trimmed)})
			p.advance()

		case strings.HasPrefix(trimmed, "define "):
			fn, err := p.parseFunction()
			if err != nil {
				return err
			}
			p.mod.Functions = append(p.mod.Functions, fn)
			p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopFunction, Function: fn})

		case strings.HasPrefix(trimmed, "attributes #"):
			ag := parseAttrGroup(trimmed)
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
		kind = TopSourceFilename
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
		nm := parseNamedMetadata(trimmed)
		p.mod.NamedMetadata = append(p.mod.NamedMetadata, nm)
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopNamedMetadata, Raw: line, NamedMetadata: nm})
	}
}

// parseTypeDef parses a named type's definition, such as %main.event = type { i32, ptr }.
func parseTypeDef(trimmed string) *TypeDef {
	name, body, _ := strings.Cut(trimmed, " = type ")
	t, _ := ParseType(body)
	return &TypeDef{Name: name, Type: t}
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

	g := &Global{Name: name}

	g.Linkage, g.Type, g.Initializer = parseGlobalBody(rest)
	g.Section = extractQuoted(clause(line, "section"))
	g.Align = Align(line)
	g.Metadata, _ = parseAttachments(line)
	return g
}

// parseGlobalBody extracts the linkage, type, and initializer from the right-hand side of a global definition. A
// declaration, such as an extern variable, has no initializer: a comma or nothing follows its type.
func parseGlobalBody(rest string) (linkage, typeName, init string) {
	linkage, rest = consumeLinkage(rest)
	end := typeEnd(rest)
	typeName = rest[:end]
	if rest = strings.TrimSpace(rest[end:]); rest != "" && rest[0] != ',' {
		init = SplitOperands(rest)[0]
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

// parseDeclare parses a function declaration line into a Declare node.
func parseDeclare(trimmed string) *Declare {
	d := &Declare{}
	atIdx := strings.IndexByte(trimmed, '@')
	if atIdx < 0 {
		d.Name = ""
		return d
	}
	ret := trimmed[len("declare "):atIdx]
	end := prefixEnd(ret)
	d.RetAttrs, d.RetType = strings.TrimSpace(ret[:end]), strings.TrimSpace(ret[end:])
	nameStart := atIdx + 1
	nameEnd := identEnd(trimmed, nameStart)
	d.Name = unquoteIdent(trimmed[nameStart:nameEnd])
	if nameEnd < len(trimmed) && trimmed[nameEnd] == '(' {
		if parenEnd := closeBracket(trimmed, nameEnd); parenEnd > nameEnd {
			d.Params = trimmed[nameEnd+1 : parenEnd]
			d.Attrs = strings.TrimSpace(trimmed[parenEnd+1:])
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
	nameEnd := identEnd(trimmed, nameStart)
	if nameEnd == nameStart {
		return nil, fmt.Errorf("line %d: define without function name: %s", p.pos, trimmed)
	}
	fn.Name = unquoteIdent(trimmed[nameStart:nameEnd])

	if nameEnd < len(trimmed) && trimmed[nameEnd] == '(' {
		parenEnd := closeBracket(trimmed, nameEnd)
		if parenEnd > nameEnd {
			fn.Params = trimmed[nameEnd+1 : parenEnd]
			fn.Attrs = strings.TrimSpace(trimmed[parenEnd+1:])
		}
	}

	fn.Section = extractQuoted(clause(trimmed, "section"))
	fn.AttrRef = extractAttrRef(fn.Attrs)
	fn.Metadata, _ = parseAttachments(trimmed)

	if !strings.HasSuffix(trimmed, "{") {
		return nil, fmt.Errorf("line %d: define without a body: %s", p.pos, trimmed)
	}
	if !p.parseFunctionBody(fn) {
		return nil, fmt.Errorf("function %s has no closing }", Ref(fn.Name))
	}
	return fn, nil
}

// parseFunctionBody parses the body lines of a function definition into basic blocks, up to the line that closes it,
// and reports whether it found that line.
func (p *parser) parseFunctionBody(fn *Function) bool {
	var curBlock *BasicBlock
	for !p.atEnd() {
		bline := p.advance()
		btrimmed := strings.TrimSpace(bline)
		if btrimmed == "}" {
			return true
		}

		if btrimmed == "" || strings.HasPrefix(btrimmed, ";") || strings.HasPrefix(btrimmed, "#dbg_") {
			if curBlock != nil {
				curBlock.Instructions = append(curBlock.Instructions, &Instruction{Raw: bline})
			}
			continue
		}

		if label, comment, ok := blockLabel(btrimmed); ok {
			curBlock = &BasicBlock{Label: label, Comment: comment}
			fn.Blocks = append(fn.Blocks, curBlock)
			continue
		}

		inst := ParseInstruction(bline)
		if curBlock == nil {
			curBlock = &BasicBlock{Label: ""}
			fn.Blocks = append(fn.Blocks, curBlock)
		}
		curBlock.Instructions = append(curBlock.Instructions, inst)
	}
	return false
}

// parseAttrGroup parses an attribute group definition into an AttrGroup node.
func parseAttrGroup(trimmed string) *AttrGroup {
	ag := &AttrGroup{}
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

// extractAttrRef returns the first attribute group reference, such as #3, in attrs, or "".
func extractAttrRef(attrs string) string {
	for _, w := range Words(attrs) {
		if len(w) > 1 && w[0] == '#' && strings.Trim(w[1:], "0123456789") == "" {
			return w
		}
	}
	return ""
}

// extractDefineRetType returns the return type of line, a define line, after the keywords and attributes before it.
func extractDefineRetType(line string) string {
	atIdx := strings.IndexByte(line, '@')
	if atIdx < 0 {
		return ""
	}
	rest := line[len("define "):atIdx]
	rest = rest[prefixEnd(rest):]
	return rest[:typeEnd(rest)]
}

// blockLabel returns the label that trimmed, a line of a function body, starts a block with, as LLVM writes it before
// the colon, such as entry, 5, or "a b", what follows the colon, which may be a comment, as in "5:    ; preds = %4",
// and whether trimmed starts a block.
func blockLabel(trimmed string) (label, comment string, ok bool) {
	end := identEnd(trimmed, 0)
	if end == 0 || end >= len(trimmed) || trimmed[end] != ':' {
		return "", "", false
	}
	if rest := strings.TrimSpace(trimmed[end+1:]); rest != "" && rest[0] != ';' {
		return "", "", false
	}
	return trimmed[:end], trimmed[end+1:], true
}

// extractMetadataID returns the numeric ID from "!N = ..." or -1 if the line is not a numbered metadata definition.
func extractMetadataID(line string) int {
	id, rest := metadataID(line)
	if id >= 0 && strings.HasPrefix(strings.TrimLeft(rest, " \t"), "=") {
		return id
	}
	return -1
}
