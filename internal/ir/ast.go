// Package ir provides a lightweight AST and round-trip parser for the subset of LLVM IR that TinyGo emits.
package ir

import (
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
// if m has one with node's text, unchanged since it was parsed or added, AddMetadata returns a reference to it
// instead.
func (m *Module) AddMetadata(node string) string {
	x := m.metaIndex()
	if mn := x.byText[node]; mn != nil && !mn.Modified {
		return mn.Ref()
	}
	line := "!" + strconv.Itoa(x.next) + " = " + node
	mn := parseMetadataNode(line, line, x.next)
	m.MetadataNodes = append(m.MetadataNodes, mn)
	m.Entries = append(m.Entries, TopLevelEntry{Kind: TopMetadata, Raw: line, Metadata: mn})
	x.add(mn)
	return mn.Ref()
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
	if _, text, ok := strings.Cut(mn.Raw, "="); ok && !mn.Distinct {
		text = strings.TrimSpace(text)
		if prev := x.byText[text]; prev == nil || prev.Modified {
			x.byText[text] = mn
		}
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
// function or declaration, unless m declares or defines that function already.
func (m *Module) AddDeclaration(decl string) {
	d := parseDeclare(decl)
	for _, e := range m.Entries {
		if e.Declare != nil && e.Declare.Name == d.Name || e.Function != nil && e.Function.Name == d.Name {
			return
		}
	}
	m.insertBeforeCode(TopLevelEntry{Kind: TopDeclare, Raw: decl, Declare: d})
}

// AddGlobal adds def, a global variable's definition such as "@x = global i32 0", to m before its first function or
// declaration, or returns an error if def is not one.
func (m *Module) AddGlobal(def string) error {
	g, err := parseGlobal(def, def)
	if err != nil {
		return err
	}
	m.Globals = append(m.Globals, g)
	m.insertBeforeCode(TopLevelEntry{Kind: TopGlobal, Raw: def, Global: g})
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

// TopLevelEntry preserves a single top-level item in source order.
type TopLevelEntry struct {
	Kind          TopLevelKind
	Raw           string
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
	Modified    bool
}

// Declare represents a function declaration: declare retType @name(params)
type Declare struct {
	Name     string
	RetAttrs string // the words before the return type, such as noalias nonnull
	RetType  string
	Params   string // raw parameter list text
	Attrs    string // what follows the parameter list, such as #0
	Modified bool
}

// Function represents a function definition with its body.
type Function struct {
	Name     string
	RetType  string
	Params   string
	Attrs    string        // everything between ) and { on the define line (attrs, section, metadata)
	AttrRef  string        // "#4" style attribute group reference
	Section  string        // section name if present
	Metadata Attachments   // !dbg !N on the define line
	Blocks   []*BasicBlock // the body, from which the function is written
	Raw      string        // original define line
}

// BasicBlock represents a labeled block of instructions.
type BasicBlock struct {
	Label        string // as LLVM writes it before the colon, such as entry, 5, or "a b"; "" for an unlabeled entry
	Comment      string // what follows the label's colon on its line, as written, such as "    ; preds = %4"
	Instructions []*Instruction
}

// Instruction represents a single IR instruction within a basic block.
type Instruction struct {
	SSAName  string      // "%4" if this is an SSA assignment (empty otherwise)
	Op       string      // the opcode, such as "load" or "call", or "" for a blank line, comment, or debug record
	Operands string      // what follows the opcode, without metadata attachments, such as "i32, ptr %p, align 4"
	Call     *CallInst   // the call's fields, if Op is call
	GEP      *GEPInst    // the getelementptr's fields, if Op is getelementptr
	Alloca   *AllocaInst // the alloca's fields, if Op is alloca
	Metadata Attachments // trailing !dbg !N, !llvm.preserve.access.index !N
	Raw      string      // always preserved
	Modified bool
}

// CallInst holds parsed fields for a call instruction.
type CallInst struct {
	RetAttrs string // what comes before the return type: fast-math flags, calling convention, and attributes
	RetType  string // return type, e.g. "i64", "ptr", "void"
	Callee   string // the called function's name, e.g. "main.bpfGetCurrentPidTgid", or the called value if Indirect
	Indirect bool   // the call is through a value, such as %fp or inttoptr (i64 35 to ptr), not to a function by name
	Args     string // raw argument list text
	Attrs    string // what follows the argument list: function attributes and operand bundles, such as #6
	Tail     string // the call's marker, such as tail or musttail
}

// Arg returns c's argument i, such as "ptr nonnull @counts", or "" if c has no argument i.
func (c *CallInst) Arg(i int) string {
	if args := SplitOperands(c.Args); i < len(args) {
		return args[i]
	}
	return ""
}

// SetText makes inst the instruction line is, parsed, so its fields and its text agree.
func (inst *Instruction) SetText(line string) {
	*inst = *ParseInstruction(line)
}

// CalleeName returns the name of the function inst calls directly, such as "main.bpfGetCurrentPidTgid", or "" if inst
// is not a direct call.
func (inst *Instruction) CalleeName() string {
	if inst.Call == nil || inst.Call.Indirect {
		return ""
	}
	return inst.Call.Callee
}

// GEPInst holds parsed fields for a getelementptr instruction.
type GEPInst struct {
	Inbounds bool
	Flags    string   // extra flags like "nuw" after inbounds
	BaseType string   // element type, e.g. "%main.bpfCoreTaskStruct", "i8"
	PtrType  string   // pointer operand type, e.g. "ptr"
	Base     string   // pointer operand, e.g. "%task", "@main.events"
	Indices  []string // index operands as raw strings: ["i32 0", "i32 1"]
}

// AllocaInst holds parsed fields for an alloca instruction.
type AllocaInst struct {
	Type  string // allocated type, e.g. "[16 x i8]", "%main.bpfCoreTaskStruct"
	Align int    // 0 if unspecified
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
	ID       string // "0", "4", etc. (the number after #)
	Body     string // everything inside the braces
	Modified bool
}

// MetadataNode represents a numbered metadata definition: !N = ...
type MetadataNode struct {
	ID       int               // numeric ID
	Kind     string            // "DICompositeType", "DIDerivedType", "DIBasicType", "" (for tuples)
	Distinct bool              // true for "!N = distinct !..." definitions
	Fields   map[string]string // parsed key-value fields: "name" -> "main.bpfCoreTaskStruct"
	Tuple    []string          // a tuple's operands, such as !1 and null for !{!1, null}; nil for any other node
	Raw      string
	Modified bool

	order  []string        // field keys in source order
	quoted map[string]bool // keys whose values were (or must be) double-quoted
}

// Ref returns a reference to mn, such as !42.
func (mn *MetadataNode) Ref() string {
	return "!" + strconv.Itoa(mn.ID)
}

// SetString sets a quoted string field (name, linkageName, filename, ...) and marks the node modified.
func (mn *MetadataNode) SetString(key, value string) {
	mn.setField(key, value, true)
}

// SetValue sets an unquoted field (metadata refs, integers, DW_* and DIFlag* enums) and marks the node modified.
func (mn *MetadataNode) SetValue(key, value string) {
	mn.setField(key, value, false)
}

// DeleteField removes a field if present and marks the node modified.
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
	mn.Modified = true
}

// setField sets a field with the given quoting, preserving field order, and marks the node modified.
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
	mn.Modified = true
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

// AddAttribute adds a function attribute, such as alwaysinline, to fn's define line, after its other attributes.
func (fn *Function) AddAttribute(attr string) {
	at := sectionInsertPos(fn.Raw)
	if tail := paramListEnd(fn.Raw); tail >= 0 {
		if i := strings.Index(fn.Raw[tail:], ` section "`); i >= 0 && tail+i < at {
			at = tail + i
		}
	}
	fn.Raw = strings.TrimRight(fn.Raw[:at], " \t") + " " + attr + " " + strings.TrimLeft(fn.Raw[at:], " \t")
	fn.Attrs = strings.TrimSpace(fn.Attrs + " " + attr)
}

// linkages are the linkage types an LLVM function definition can have.
var linkages = []string{
	"private", "internal", "available_externally", "linkonce", "weak", "common", "appending", "extern_weak",
	"linkonce_odr", "weak_odr", "external",
}

// SetLinkage gives fn the linkage named, or LLVM's default, external, if it is "".
func (fn *Function) SetLinkage(linkage string) {
	rest, ok := strings.CutPrefix(fn.Raw, "define ")
	if !ok {
		return
	}
	if word, after, ok := strings.Cut(rest, " "); ok && slices.Contains(linkages, word) {
		rest = after
	}
	if linkage != "" {
		rest = linkage + " " + rest
	}
	fn.Raw = "define " + rest
}
