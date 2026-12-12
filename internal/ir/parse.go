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

// parseModule iterates over all lines and dispatches each to the appropriate parser. A line it does not read, or reads
// only in part, is an error.
func (p *parser) parseModule() error {
	for !p.atEnd() {
		line := p.peek()
		if err := p.parseTopLevel(line, strings.TrimSpace(line)); err != nil {
			return err
		}
	}
	return nil
}

// parseTopLevel parses the module-level line, whose text is trimmed, at the parser's position, and the function body
// that follows it if it starts one. An error names the line it is about.
func (p *parser) parseTopLevel(line, trimmed string) error {
	switch {
	case strings.HasPrefix(trimmed, "define "):
		fn, err := p.parseFunction()
		if err != nil {
			return err
		}
		p.mod.Functions = append(p.mod.Functions, fn)
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopFunction, Function: fn})
		return nil
	case trimmed == "module asm" || strings.HasPrefix(trimmed, "module asm "):
		return p.parseModuleAsm()
	}
	if err := p.parseLine(line, trimmed); err != nil {
		return fmt.Errorf("line %d: %w", p.pos+1, err)
	}
	p.advance()
	return nil
}

// parseLine parses line, a module-level line other than a define, whose text is trimmed.
func (p *parser) parseLine(line, trimmed string) error {
	if p.parseHeader(line, trimmed) {
		return nil
	}
	switch {
	case trimmed == "":
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopBlank, Raw: line})

	case strings.HasPrefix(trimmed, ";"), strings.HasPrefix(trimmed, "@llvm."):
		// LLVM's own globals, such as @llvm.used, pass through unread, as comments do.
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopComment, Raw: line})

	case strings.HasPrefix(trimmed, "%") && strings.Contains(trimmed, "= type"):
		td, err := parseTypeDef(trimmed)
		if err != nil {
			return err
		}
		p.mod.TypeDefs = append(p.mod.TypeDefs, td)
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopTypeDef, Raw: line, TypeDef: td})

	case strings.HasPrefix(trimmed, "@"):
		g, err := parseGlobal(line, trimmed)
		if err != nil {
			return err
		}
		p.mod.Globals = append(p.mod.Globals, g)
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopGlobal, Raw: line, Global: g})

	case strings.HasPrefix(trimmed, "declare "):
		d := parseDeclare(trimmed)
		if d.Name == "" {
			return fmt.Errorf("declare without a function name: %s", trimmed)
		}
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopDeclare, Raw: line, Declare: d})

	case strings.HasPrefix(trimmed, "attributes #"):
		ag, err := parseAttrGroup(trimmed)
		if err != nil {
			return err
		}
		p.mod.AttrGroups = append(p.mod.AttrGroups, ag)
		p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopAttrGroup, Raw: line, AttrGroup: ag})

	case strings.HasPrefix(trimmed, "!") && strings.Contains(trimmed, "="):
		p.handleMetadataLine(line, trimmed)

	default:
		return fmt.Errorf("tinybpf does not read this line: %s", trimmed)
	}
	return nil
}

// parseHeader records line, whose text is trimmed, if it is one of the module's header lines: its source file name,
// data layout, or triple. It reports whether it is.
func (p *parser) parseHeader(line, trimmed string) bool {
	var kind TopLevelKind
	switch {
	case strings.HasPrefix(trimmed, "source_filename"):
		kind = TopSourceFilename
	case strings.HasPrefix(trimmed, "target datalayout"):
		kind, p.mod.DataLayout = TopDataLayout, extractQuoted(trimmed)
	case strings.HasPrefix(trimmed, "target triple"):
		kind, p.mod.Triple = TopTriple, extractQuoted(trimmed)
	default:
		return false
	}
	p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: kind, Raw: line})
	return true
}

// parseModuleAsm parses module-level inline assembly at the parser's position: module asm and its strings, which
// LLVM 23 writes one to a line after it, and earlier versions on its line. Anything but a string is an error.
func (p *parser) parseModuleAsm() error {
	at := p.pos + 1
	text := p.advance()
	for !p.atEnd() && strings.HasPrefix(strings.TrimSpace(p.peek()), `"`) {
		text += "\n" + p.advance()
	}
	strs := Words(strings.TrimPrefix(strings.TrimSpace(text), "module asm"))
	for _, w := range strs {
		if len(w) < 2 || w[0] != '"' || w[len(w)-1] != '"' {
			return fmt.Errorf("line %d: tinybpf does not read this module asm: %s", at, w)
		}
	}
	if len(strs) == 0 {
		return fmt.Errorf("line %d: module asm without a string", at)
	}
	p.mod.Entries = append(p.mod.Entries, TopLevelEntry{Kind: TopModuleAsm, Raw: text})
	return nil
}

// handleMetadataLine processes a line starting with "!" as metadata or a comment.
func (p *parser) handleMetadataLine(line, trimmed string) {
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

// parseTypeDef parses a named type's definition, such as %main.event = type { i32, ptr }, or %t = type opaque.
func parseTypeDef(trimmed string) (*TypeDef, error) {
	name, body, _ := strings.Cut(trimmed, " = type ")
	if body == "opaque" {
		return &TypeDef{Name: name}, nil
	}
	t, err := ParseType(body)
	if err != nil {
		return nil, fmt.Errorf("type %s: %w", name, err)
	}
	return &TypeDef{Name: name, Type: t}, nil
}

// parseGlobal parses trimmed, a module-level line that starts with @, as a global variable's definition or
// declaration, such as @main.x = global i32 0. An alias or ifunc is an error, as is any line whose type is not one.
func parseGlobal(line, trimmed string) (*Global, error) {
	nameEnd := identEnd(trimmed, 1)
	rest, ok := strings.CutPrefix(strings.TrimSpace(trimmed[nameEnd:]), "=")
	if nameEnd == 1 || !ok {
		return nil, fmt.Errorf("tinybpf does not read this line: %s", trimmed)
	}
	g := &Global{Name: unquoteIdent(trimmed[1:nameEnd])}
	g.Linkage, g.Type, g.Initializer = parseGlobalBody(strings.TrimSpace(rest))
	if _, err := ParseType(g.Type); err != nil {
		return nil, fmt.Errorf("global %s: %w", Ref(g.Name), err)
	}
	g.Section = extractQuoted(clause(line, "section"))
	g.Align = Align(line)
	g.Metadata, _ = parseAttachments(line)
	return g, nil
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
	fn, err := parseDefine(strings.TrimSpace(p.advance()))
	if err != nil {
		return nil, fmt.Errorf("line %d: %w", p.pos, err)
	}
	if err := p.parseFunctionBody(fn); err != nil {
		return nil, err
	}
	return fn, nil
}

// parseDefine parses trimmed, a function definition's first line, which LLVM's grammar has as
// define [linkage] [preemption] [visibility] [DLL storage] [cconv] [return attributes] <type> @<name>(<params>)
// [unnamed_addr] [function attributes] [section "<name>"] [comdat, align, gc, prefix, prologue, personality]
// [!<kind> !<N>]... {
// A clause tinybpf does not read, such as comdat or personality, is an error.
func parseDefine(trimmed string) (*Function, error) {
	rest := strings.TrimPrefix(trimmed, "define ")
	at := strings.IndexByte(rest, '@')
	if at < 0 || identEnd(rest, at+1) == at+1 {
		return nil, fmt.Errorf("define without function name: %s", trimmed)
	}
	nameEnd := identEnd(rest, at+1)
	fn := &Function{Name: unquoteIdent(rest[at+1 : nameEnd])}
	head := rest[:at]
	if word, after, _ := strings.Cut(head, " "); linkages[word] {
		fn.Linkage, head = word, after
	}
	retStart := prefixEnd(head)
	retEnd := retStart + typeEnd(head[retStart:])
	fn.RetAttrs, fn.RetType = strings.TrimSpace(head[:retStart]), head[retStart:retEnd]
	paramsEnd := -1
	if nameEnd < len(rest) && rest[nameEnd] == '(' {
		paramsEnd = closeBracket(rest, nameEnd)
	}
	if fn.RetType == "" || strings.TrimSpace(head[retEnd:]) != "" || paramsEnd < 0 {
		return nil, fmt.Errorf("tinybpf does not read this line: %s", trimmed)
	}
	fn.Params = rest[nameEnd+1 : paramsEnd]
	tail, ok := strings.CutSuffix(strings.TrimSpace(rest[paramsEnd+1:]), "{")
	if !ok {
		return nil, fmt.Errorf("define without a body: %s", trimmed)
	}
	if !parseDefineTail(fn, tail) {
		return nil, fmt.Errorf("tinybpf does not read this line: %s", trimmed)
	}
	return fn, nil
}

// linkages are the linkage types an LLVM function definition can have.
var linkages = map[string]bool{
	"private": true, "internal": true, "available_externally": true, "linkonce": true, "weak": true, "common": true,
	"appending": true, "extern_weak": true, "linkonce_odr": true, "weak_odr": true, "external": true,
}

// parseDefineTail parses tail, what follows a define line's parameter list up to its body's brace, into fn's
// attributes, section, and metadata attachments. It reports whether tail has nothing else.
func parseDefineTail(fn *Function, tail string) bool {
	var first int
	fn.Metadata, first = parseAttachments(tail)
	if len(Words(tail[first:])) != 2*len(fn.Metadata) {
		return false
	}
	tail = tail[:first]
	for start, end := nextWord(tail, 0); start < len(tail); start, end = nextWord(tail, end) {
		switch word, _, _ := strings.Cut(tail[start:end], "("); word {
		case "section":
			nameStart, nameEnd := nextWord(tail, end)
			name := tail[nameStart:nameEnd]
			if len(name) < 2 || name[0] != '"' || name[len(name)-1] != '"' || strings.TrimSpace(tail[nameEnd:]) != "" {
				return false
			}
			fn.Attrs, fn.Section = strings.TrimSpace(tail[:start]), name[1:len(name)-1]
			return true
		case "partition", "comdat", "align", "gc", "prefix", "prologue", "personality":
			return false
		}
	}
	fn.Attrs = strings.TrimSpace(tail)
	return true
}

// parseFunctionBody parses the body lines of a function definition into basic blocks, up to the line that closes it.
// An instruction it does not read, or reads only in part, is an error, as is a body with no closing line.
func (p *parser) parseFunctionBody(fn *Function) error {
	var curBlock *BasicBlock
	for !p.atEnd() {
		bline := p.advance()
		btrimmed := strings.TrimSpace(bline)
		if btrimmed == "}" {
			return nil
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

		at := p.pos
		for opensBracket(bline) && !p.atEnd() { // a switch's cases, one to a line
			bline += "\n" + p.advance()
		}
		inst := ParseInstruction(bline)
		if err := inst.check(); err != nil {
			return fmt.Errorf("line %d: %w", at, err)
		}
		if curBlock == nil {
			curBlock = &BasicBlock{Label: ""}
			fn.Blocks = append(fn.Blocks, curBlock)
		}
		curBlock.Instructions = append(curBlock.Instructions, inst)
	}
	return fmt.Errorf("function %s has no closing }", Ref(fn.Name))
}

// parseAttrGroup parses an attribute group's definition, such as attributes #0 = { nounwind }.
func parseAttrGroup(trimmed string) (*AttrGroup, error) {
	rest := strings.TrimPrefix(trimmed, "attributes #")
	idEnd := 0
	for idEnd < len(rest) && rest[idEnd] >= '0' && rest[idEnd] <= '9' {
		idEnd++
	}
	braceStart := strings.IndexByte(trimmed, '{')
	braceEnd := strings.LastIndexByte(trimmed, '}')
	if idEnd == 0 || braceStart < 0 || braceEnd < braceStart {
		return nil, fmt.Errorf("tinybpf does not read this line: %s", trimmed)
	}
	return &AttrGroup{ID: rest[:idEnd], Body: trimmed[braceStart+1 : braceEnd]}, nil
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
