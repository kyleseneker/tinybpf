// Package ir provides a lightweight AST and round-trip parser for the subset of LLVM IR that TinyGo emits.
package ir

import (
	"slices"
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
	Removed       bool
}

// TypeDef represents a named struct type: %name = type { fields... }
type TypeDef struct {
	Name     string   // e.g. "%main.event"
	Fields   []string // raw field types: ["i32", "i32", "ptr"]
	Raw      string
	Modified bool
}

// Global represents a module-level global definition: @name = ...
type Global struct {
	Name        string       // without leading @
	Linkage     string       // "global", "internal global", "constant", "private unnamed_addr global", etc.
	Type        string       // e.g. "%main.event", "[4 x i8]", "i64"
	Initializer string       // "{ i32 27, ... }", "zeroinitializer", `c"GPL\00"`, "42", etc.
	Section     string       // ".maps", "license", ".data", etc. (empty if none)
	Align       int          // 0 if unspecified
	Metadata    []MetaAttach // !dbg !N, etc.
	Raw         string
	Modified    bool
}

// Declare represents a function declaration: declare retType @name(params)
type Declare struct {
	Name     string
	RetType  string
	Params   string // raw parameter list text
	Raw      string
	Modified bool
}

// Function represents a function definition with its body.
type Function struct {
	Name     string
	RetType  string
	Params   string
	Attrs    string       // everything between ) and { on the define line (attrs, section, metadata)
	AttrRef  string       // "#4" style attribute group reference
	Section  string       // section name if present
	Metadata []MetaAttach // !dbg !N on the define line
	Blocks   []*BasicBlock
	Raw      string // original define line
	BodyRaw  []string
	Modified bool
}

// BasicBlock represents a labeled block of instructions.
type BasicBlock struct {
	Label        string
	Instructions []*Instruction
}

// InstKind classifies instructions into those we parse structurally and
// those we treat as opaque.
type InstKind int

const (
	InstOther  InstKind = iota // opaque: load, store, br, icmp, phi, etc.
	InstCall                   // call/invoke with parsed callee and args
	InstGEP                    // getelementptr with parsed base type and indices
	InstAlloca                 // alloca with parsed type and alignment
)

// Instruction represents a single IR instruction within a basic block.
type Instruction struct {
	SSAName  string       // "%4" if this is an SSA assignment (empty otherwise)
	Kind     InstKind     // determines which sub-struct is populated
	Call     *CallInst    // non-nil when Kind == InstCall
	GEP      *GEPInst     // non-nil when Kind == InstGEP
	Alloca   *AllocaInst  // non-nil when Kind == InstAlloca
	Metadata []MetaAttach // trailing !dbg !N, !llvm.preserve.access.index !N
	Raw      string       // always preserved
	Modified bool
}

// CallInst holds parsed fields for a call instruction.
type CallInst struct {
	RetType string // return type, e.g. "i64", "ptr", "void"
	Callee  string // e.g. "@main.bpfGetCurrentPidTgid", "inttoptr (i64 35 to ptr)"
	Args    string // raw argument list text
	Tail    string // calling convention, attributes before the callee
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

// MetaAttach represents a metadata attachment like !dbg !42.
type MetaAttach struct {
	Key   string // "dbg", "llvm.preserve.access.index", etc.
	Value string // "!42"
}

// AttrGroup represents an attribute group definition: attributes #N = { ... }
type AttrGroup struct {
	ID       string // "0", "4", etc. (the number after #)
	Body     string // everything inside the braces
	Raw      string
	Modified bool
}

// MetadataNode represents a numbered metadata definition: !N = ...
type MetadataNode struct {
	ID       int               // numeric ID
	Kind     string            // "DICompositeType", "DIDerivedType", "DIBasicType", "" (for tuples)
	Distinct bool              // true for "!N = distinct !..." definitions
	Fields   map[string]string // parsed key-value fields: "name" -> "main.bpfCoreTaskStruct"
	Tuple    []string          // for "!N = !{!1, !2}" nodes, the raw references
	Raw      string
	Modified bool

	order  []string        // field keys in source order
	quoted map[string]bool // keys whose values were (or must be) double-quoted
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
	Raw  string
}

// ParamList returns fn's parameters, each its type, attributes, and name.
func (fn *Function) ParamList() []string {
	return splitStructFields(fn.Params)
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

// EnsureBlocks populates fn.Blocks from fn.BodyRaw when Blocks is empty.
// This allows code that constructs a Function with only BodyRaw (e.g. tests)
// to work with block-based transforms.
func EnsureBlocks(fn *Function) {
	if len(fn.Blocks) > 0 || len(fn.BodyRaw) == 0 {
		return
	}
	var curBlock *BasicBlock
	for _, bline := range fn.BodyRaw {
		trimmed := strings.TrimSpace(bline)

		depth := strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		if depth < 0 && trimmed == "}" {
			break
		}

		if trimmed == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "#dbg_") {
			if curBlock != nil {
				curBlock.Instructions = append(curBlock.Instructions, &Instruction{
					Kind: InstOther,
					Raw:  bline,
				})
			}
			continue
		}

		if isLabel(trimmed) {
			label := trimmed[:len(trimmed)-1]
			curBlock = &BasicBlock{Label: label}
			fn.Blocks = append(fn.Blocks, curBlock)
			continue
		}

		inst := parseInstruction(bline, trimmed)
		if curBlock == nil {
			curBlock = &BasicBlock{Label: ""}
			fn.Blocks = append(fn.Blocks, curBlock)
		}
		curBlock.Instructions = append(curBlock.Instructions, inst)
	}
}
