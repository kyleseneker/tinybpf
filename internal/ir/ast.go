// Package ir provides a lightweight AST and round-trip parser for the subset of LLVM IR that TinyGo emits.
package ir

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Module is the top-level AST for a parsed .ll file.
type Module struct {
	Entries []TopLevelEntry

	DataLayout string
	Triple     string

	TypeDefs      []*TypeDef
	Globals       []*Global
	Functions     []*Function
	AttrGroups    []*AttrGroup
	MetadataNodes []*MetadataNode
	NamedMetadata []*NamedMetadata

	meta *metaIndex // built on first use
}

// metaIndex holds a module's metadata nodes by number, and those LLVM unifies by their text, with the next free
// number.
type metaIndex struct {
	byID   map[int]*MetadataNode
	byText map[string]*MetadataNode
	next   int
}

// Meta returns m's metadata node that ref, such as !42, refers to, or nil if ref refers to none, as null, a string,
// or an inline tuple do.
func (m *Module) Meta(ref string) *MetadataNode {
	id, rest := metadataID(strings.TrimSpace(ref))
	if id < 0 || rest != "" {
		return nil
	}
	return m.metaIndex().byID[id]
}

// Tuple returns the operands of the tuple ref gives, by reference, such as !7, or inline, such as !{!1, null}, and
// whether ref gives one.
func (m *Module) Tuple(ref string) ([]string, bool) {
	ref = strings.TrimSpace(ref)
	if strings.HasPrefix(ref, "!{") {
		return parseTupleRefs(ref), true
	}
	mn := m.Meta(ref)
	if mn == nil || mn.Tuple == nil {
		return nil, false
	}
	return mn.Tuple, true
}

// AddMetadata adds node, a metadata node such as !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed), after
// m's others and returns a reference to it, such as !42. LLVM makes one node of uniqued nodes with the same text, so
// if m has one with node's text, AddMetadata returns a reference to it instead. It panics if node is not a node
// tinybpf reads, which only a bug in its caller gives it.
func (m *Module) AddMetadata(node string) string {
	x := m.metaIndex()
	if mn := x.byText[node]; mn != nil && mn.body() == node {
		return mn.Ref()
	}
	mn, err := parseMetadataNode(node, x.next)
	if err != nil {
		panic("ir: AddMetadata: " + err.Error())
	}
	m.appendMetadata(mn)
	return mn.Ref()
}

// CopyMetadata adds a copy of mn, a node of m, after m's others and returns it, for its caller to change without
// changing what else refers to mn. Until then the two are one node to LLVM, unless mn is distinct.
func (m *Module) CopyMetadata(mn *MetadataNode) *MetadataNode {
	c := *mn
	c.ID = m.metaIndex().next
	c.Fields, c.quoted = maps.Clone(mn.Fields), maps.Clone(mn.quoted)
	c.Tuple, c.order = slices.Clone(mn.Tuple), slices.Clone(mn.order)
	m.appendMetadata(&c)
	return &c
}

// appendMetadata adds mn, whose number is the next free one, after m's other nodes.
func (m *Module) appendMetadata(mn *MetadataNode) {
	m.MetadataNodes = append(m.MetadataNodes, mn)
	m.Entries = append(m.Entries, TopLevelEntry{Kind: TopMetadata, Metadata: mn})
	m.metaIndex().add(mn)
}

// metaIndex returns m's metadata index, building it from m's nodes on first use.
func (m *Module) metaIndex() *metaIndex {
	if m.meta == nil {
		m.meta = &metaIndex{byID: make(map[int]*MetadataNode, len(m.MetadataNodes)), byText: map[string]*MetadataNode{}}
		for _, mn := range m.MetadataNodes {
			m.meta.add(mn)
		}
	}
	return m.meta
}

// add indexes mn, and by its text too, in place of a node changed since it had that text, unless mn is distinct.
func (x *metaIndex) add(mn *MetadataNode) {
	x.byID[mn.ID] = mn
	x.next = max(x.next, mn.ID+1)
	if mn.Distinct {
		return
	}
	if text := mn.body(); x.byText[text] == nil || x.byText[text].body() != text {
		x.byText[text] = mn
	}
}

// GlobalsByName returns m's globals by name.
func (m *Module) GlobalsByName() map[string]*Global {
	byName := make(map[string]*Global, len(m.Globals))
	for _, g := range m.Globals {
		byName[g.Name] = g
	}
	return byName
}

// FunctionsByName returns m's function definitions by name.
func (m *Module) FunctionsByName() map[string]*Function {
	byName := make(map[string]*Function, len(m.Functions))
	for _, fn := range m.Functions {
		byName[fn.Name] = fn
	}
	return byName
}

// AddDeclaration adds decl, a function declaration such as "declare void @llvm.trap()", to m before its first
// function or declaration, unless m declares or defines that function already. It panics if decl is not a declaration
// tinybpf reads, which only a bug in its caller gives it.
func (m *Module) AddDeclaration(decl string) {
	d, err := parseDeclare(decl)
	if err != nil {
		panic("ir: AddDeclaration: " + err.Error())
	}
	for _, e := range m.Entries {
		if e.Declare != nil && e.Declare.Name == d.Name || e.Function != nil && e.Function.Name == d.Name {
			return
		}
	}
	m.insertBeforeCode(TopLevelEntry{Kind: TopDeclare, Declare: d})
}

// AddGlobal adds def, a global variable's definition such as "@x = global i32 0", to m before its first function or
// declaration. It panics if def is not a definition tinybpf reads, which only a bug in its caller gives it.
func (m *Module) AddGlobal(def string) {
	g, err := parseGlobal(def)
	if err != nil {
		panic("ir: AddGlobal: " + err.Error())
	}
	m.Globals = append(m.Globals, g)
	m.insertBeforeCode(TopLevelEntry{Kind: TopGlobal, Global: g})
}

// AddTypeDef adds def, a named type's definition such as "%main.event = type { i32, ptr }", to m before its first
// function or declaration. It panics if def is not a definition tinybpf reads, which only a bug in its caller gives it.
func (m *Module) AddTypeDef(def string) {
	td, err := parseTypeDef(def)
	if err != nil {
		panic("ir: AddTypeDef: " + err.Error())
	}
	m.TypeDefs = append(m.TypeDefs, td)
	m.insertBeforeCode(TopLevelEntry{Kind: TopTypeDef, TypeDef: td})
}

// SetEntryText makes m's i-th entry the one text is, parsed into the node the entry holds, so that m's lists of nodes
// hold it still, or returns an error if text is not one entry of its kind.
func (m *Module) SetEntryText(i int, text string) error {
	parsed, err := Parse(text)
	if err != nil {
		return err
	}
	e := &m.Entries[i]
	if len(parsed.Entries) != 1 || parsed.Entries[0].Kind != e.Kind {
		return fmt.Errorf("tinybpf does not read this as one entry of its kind: %s", text)
	}
	p := parsed.Entries[0]
	switch e.Kind {
	case TopTypeDef:
		*e.TypeDef = *p.TypeDef
	case TopGlobal:
		*e.Global = *p.Global
	case TopDeclare:
		*e.Declare = *p.Declare
	case TopFunction:
		*e.Function = *p.Function
	case TopAttrGroup:
		*e.AttrGroup = *p.AttrGroup
	case TopMetadata:
		*e.Metadata = *p.Metadata
	case TopNamedMetadata:
		*e.NamedMetadata = *p.NamedMetadata
	case TopDataLayout:
		m.DataLayout = parsed.DataLayout
	case TopTriple:
		m.Triple = parsed.Triple
	default:
		e.Raw = p.Raw
	}
	return nil
}

// insertBeforeCode inserts e before m's first function or declaration, or after its last entry if it has none.
func (m *Module) insertBeforeCode(e TopLevelEntry) {
	at := len(m.Entries)
	for i, x := range m.Entries {
		if x.Kind == TopDeclare || x.Kind == TopFunction {
			at = i
			break
		}
	}
	m.Entries = slices.Insert(m.Entries, at, e)
}

// TypeDefsByName returns m's named struct types by name, such as %main.event, as types refer to them.
func (m *Module) TypeDefsByName() map[string]*TypeDef {
	byName := make(map[string]*TypeDef, len(m.TypeDefs))
	for _, td := range m.TypeDefs {
		byName[td.Name] = td
	}
	return byName
}

// TopLevelKind identifies the kind of a top-level module entry.
type TopLevelKind int

const (
	TopComment TopLevelKind = iota
	TopBlank
	TopSourceFilename
	TopDataLayout
	TopTriple
	TopTypeDef
	TopGlobal
	TopDeclare
	TopFunction
	TopAttrGroup
	TopMetadata
	TopNamedMetadata
	TopModuleAsm
)

// TopLevelEntry is a single top-level item, in source order, and is written from the node it holds.
type TopLevelEntry struct {
	Kind          TopLevelKind
	Raw           string // the text of an entry without a node: a comment, blank line, source file name, or module asm
	TypeDef       *TypeDef
	Global        *Global
	Declare       *Declare
	Function      *Function
	AttrGroup     *AttrGroup
	Metadata      *MetadataNode
	NamedMetadata *NamedMetadata
}

// TypeDef is a named type's definition, such as %main.event = type { i32, ptr }.
type TypeDef struct {
	Name string // such as %main.event
	Type *Type  // the type it names, or nil for an opaque type or one tinybpf does not read
}

// Global represents a module-level global definition: @name = ...
type Global struct {
	Name        string      // without leading @
	Linkage     string      // "global", "internal global", "constant", "private unnamed_addr global", etc.
	Type        string      // e.g. "%main.event", "[4 x i8]", "i64"
	Initializer string      // "{ i32 27, ... }", "zeroinitializer", `c"GPL\00"`, "42", etc.
	Section     string      // ".maps", "license", ".data", etc. (empty if none)
	Align       int         // 0 if unspecified
	Metadata    Attachments // !dbg !N, etc.
	Attrs       string      // the attribute group it refers to, such as #0 (empty if none)
}

// Declare represents a function declaration: declare retType @name(params)
type Declare struct {
	Name     string
	Metadata Attachments // !dbg !N after declare, a prototype's debug info, as clang gives a kfunc's
	RetAttrs string      // the words before the return type, such as noalias nonnull
	RetType  string
	Params   string // raw parameter list text
	Attrs    string // what follows the parameter list, before any section, such as #0
	Section  string // section name if present, such as .ksyms
}

// Function represents a function definition: the parts of its define line, and its body, from which it is written.
type Function struct {
	Name     string
	Linkage  string        // such as internal, or "" for LLVM's default, external
	RetAttrs string        // the words between the linkage and the return type, such as dso_local, hidden, or noundef
	RetType  string        // such as i32 or void
	Params   string        // the parameter list's text
	Attrs    string        // what follows the parameter list, before any section: unnamed_addr and function attributes, such as #4
	Section  string        // section name if present
	Metadata Attachments   // !dbg !N on the define line
	Blocks   []*BasicBlock // the body
}

// BasicBlock represents a labeled block of instructions.
type BasicBlock struct {
	Label        string // as LLVM writes it before the colon, such as entry, 5, or "a b"; "" for an unlabeled entry
	Comment      string // what follows the label's colon on its line, as written, such as "    ; preds = %4"
	Instructions []*Instruction
}

// Instruction represents a single IR instruction, or debug record, within a basic block. It is written from its
// fields, by the grammar of its opcode: a call from Call, and any other from the fields its opcode has.
type Instruction struct {
	SSAName   string      // the local value it defines, such as %4, or "" if it defines none
	Op        string      // the opcode, such as load or call, or a debug record's kind, such as #dbg_value
	Flags     []string    // the words between the opcode and its operands, such as nuw nsw, inbounds, or atomic volatile
	Pred      string      // a comparison's predicate, such as ult, or an atomicrmw's operation, such as add
	Type      string      // a load's, getelementptr's, or alloca's element type, or a cast's result type
	Operands  []Operand   // its operands, or a debug record's arguments; a call's are its Call's
	Blocks    []string    // the blocks a br, switch, or phi names, such as %entry: a phi's are its Operands' blocks
	Indices   []string    // an extractvalue's or insertvalue's indices, such as 0
	SyncScope string      // an atomic instruction's sync scope, such as singlethread, or "" for the system's
	Ordering  string      // an atomic instruction's ordering, such as seq_cst, or a cmpxchg's two, such as seq_cst monotonic
	Align     int         // a memory instruction's alignment, or 0 if it names none
	Call      *CallInst   // the call's fields, if Op is call
	Metadata  Attachments // trailing !dbg !N, !llvm.preserve.access.index !N
}

// CallInst holds parsed fields for a call instruction.
type CallInst struct {
	RetAttrs string // what comes before the return type: fast-math flags, calling convention, and attributes
	RetType  string // return type, e.g. "i64", "ptr", "void"
	Callee   string // the called function's name, e.g. "main.bpfGetCurrentPidTgid", or the called value if Indirect
	Indirect bool   // the call is through a value, such as %fp or inttoptr (i64 35 to ptr), not to a function by name
	Args     []Operand
	Attrs    string // what follows the argument list: function attributes and operand bundles, such as #6
	Tail     string // the call's marker, such as tail or musttail
}

// Arg returns c's argument i, such as ptr nonnull @counts, or the zero Operand if c has no argument i.
func (c *CallInst) Arg(i int) Operand {
	if i < len(c.Args) {
		return c.Args[i]
	}
	return Operand{}
}

// Operand is a value an instruction uses, as LLVM writes it: its type, a call argument's attributes, and the value.
type Operand struct {
	Type  string // such as i64 or ptr
	Attrs string // a call argument's attributes, such as noundef nonnull
	Value string // such as %0, @main.x, 42, null, or a constant expression
}

// String returns o as LLVM writes it, such as ptr nonnull @counts, or !12 for a debug record's metadata.
func (o Operand) String() string {
	var parts []string
	for _, part := range []string{o.Type, o.Attrs, o.Value} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, " ")
}

// joinOperands returns ops as LLVM writes a list of them, such as ptr %ctx, i64 8.
func joinOperands(ops []Operand) string {
	return strings.Join(operandTexts(ops), ", ")
}

// operandTexts returns each of ops as LLVM writes it.
func operandTexts(ops []Operand) []string {
	text := make([]string, len(ops))
	for i, op := range ops {
		text[i] = op.String()
	}
	return text
}

// SetText makes inst the instruction line is, parsed.
func (inst *Instruction) SetText(line string) {
	*inst = *ParseInstruction(line)
}

// String returns inst's text, as it is written without its indentation, such as "%0 = load i32, ptr %p, align 4".
func (inst *Instruction) String() string {
	var b strings.Builder
	writeInstruction(&b, inst)
	return b.String()
}

// DebugRecord reports whether inst is a debug record, such as #dbg_value(ptr %x, !12, !DIExpression(), !15), which
// LLVM keeps beside the instruction that follows it.
func (inst *Instruction) DebugRecord() bool {
	return strings.HasPrefix(inst.Op, "#dbg_")
}

// CalleeName returns the name of the function inst calls directly, such as "main.bpfGetCurrentPidTgid", or "" if inst
// is not a direct call.
func (inst *Instruction) CalleeName() string {
	if inst.Call == nil || inst.Call.Indirect {
		return ""
	}
	return inst.Call.Callee
}

// Values returns the values inst uses: its operands', a call's arguments' and the value it calls, if it calls one
// indirectly, such as %0, @main.x, or 42.
func (inst *Instruction) Values() []string {
	var values []string
	ops := inst.Operands
	if inst.Call != nil {
		ops = inst.Call.Args
		if inst.Call.Indirect {
			values = append(values, inst.Call.Callee)
		}
	}
	for _, op := range ops {
		values = append(values, op.Value)
	}
	return values
}

// ReplaceValue replaces each use of old, a value such as %context, by inst with new, such as undef.
func (inst *Instruction) ReplaceValue(old, new string) {
	ops := inst.Operands
	if inst.Call != nil {
		ops = inst.Call.Args
		if inst.Call.Indirect && inst.Call.Callee == old {
			inst.Call.Callee = new
		}
	}
	for i := range ops {
		if ops[i].Value == old {
			ops[i].Value = new
		}
	}
}

// Attachments are the metadata attached to a global, function, or instruction, such as !dbg !42.
type Attachments []MetaAttach

// Get returns the reference attached as key, such as !42 for dbg, or "" if none is.
func (a Attachments) Get(key string) string {
	for _, ma := range a {
		if ma.Key == key {
			return ma.Value
		}
	}
	return ""
}

// MetaAttach represents a metadata attachment like !dbg !42.
type MetaAttach struct {
	Key   string // "dbg", "llvm.preserve.access.index", etc.
	Value string // "!42"
}

// AttrGroup represents an attribute group definition: attributes #N = { ... }
type AttrGroup struct {
	ID   string // "0", "4", etc. (the number after #)
	Body string // everything inside the braces
}

// MetadataNode represents a numbered metadata definition: !N = ...
type MetadataNode struct {
	ID       int               // numeric ID
	Kind     string            // a specialized node's kind, such as DICompositeType, or "" for a tuple
	Distinct bool              // true for "!N = distinct !..." definitions
	Fields   map[string]string // a specialized node's key: value operands: "name" -> "main.bpfCoreTaskStruct"
	Args     string            // a specialized node's operands as written, if they are not key: value pairs, as DIExpression's are
	Tuple    []string          // a tuple's operands, such as !1 and null for !{!1, null}; nil for any other node

	order  []string        // field keys in source order
	quoted map[string]bool // keys whose values were (or must be) double-quoted
}

// Ref returns a reference to mn, such as !42.
func (mn *MetadataNode) Ref() string {
	return "!" + strconv.Itoa(mn.ID)
}

// SetString sets a quoted string field (name, linkageName, filename, ...).
func (mn *MetadataNode) SetString(key, value string) {
	mn.setField(key, value, true)
}

// SetValue sets an unquoted field (metadata refs, integers, DW_* and DIFlag* enums).
func (mn *MetadataNode) SetValue(key, value string) {
	mn.setField(key, value, false)
}

// DeleteField removes a field if present.
func (mn *MetadataNode) DeleteField(key string) {
	if _, ok := mn.Fields[key]; !ok {
		return
	}
	delete(mn.Fields, key)
	delete(mn.quoted, key)
	for i, k := range mn.order {
		if k == key {
			mn.order = append(mn.order[:i], mn.order[i+1:]...)
			break
		}
	}
}

// setField sets a field with the given quoting, preserving field order.
func (mn *MetadataNode) setField(key, value string, quoted bool) {
	if mn.Fields == nil {
		mn.Fields = make(map[string]string)
	}
	if mn.quoted == nil {
		mn.quoted = make(map[string]bool)
	}
	if _, ok := mn.Fields[key]; !ok {
		mn.order = append(mn.order, key)
	}
	mn.Fields[key] = value
	mn.quoted[key] = quoted
}

// NamedMetadata represents a named metadata node: !llvm.dbg.cu = !{!0}
type NamedMetadata struct {
	Name string // e.g. "llvm.dbg.cu"
	Refs []string
}

// ParamList returns fn's parameters, each its type, attributes, and name.
func (fn *Function) ParamList() []string {
	return SplitOperands(fn.Params)
}

// AttrRef returns the attribute group fn's define line refers to, such as #4, or "" if it refers to none.
func (fn *Function) AttrRef() string {
	for _, w := range Words(fn.Attrs) {
		if isAttrGroupRef(w) {
			return w
		}
	}
	return ""
}

// isAttrGroupRef reports whether w is a reference to an attribute group, such as #4.
func isAttrGroupRef(w string) bool {
	return len(w) > 1 && w[0] == '#' && strings.Trim(w[1:], "0123456789") == ""
}
