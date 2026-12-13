package ir

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Serialize converts a Module back to LLVM IR text.
func Serialize(m *Module) string {
	var b strings.Builder
	b.Grow(estimateSize(m))

	for i, entry := range m.Entries {
		if i > 0 {
			b.WriteByte('\n')
		}
		serializeEntry(&b, m, &entry)
	}
	return b.String()
}

// EntryText returns the text of m's i-th entry, as Serialize writes it.
func (m *Module) EntryText(i int) string {
	var b strings.Builder
	serializeEntry(&b, m, &m.Entries[i])
	return b.String()
}

// estimateSize returns a rough byte count for pre-allocating the output buffer.
func estimateSize(m *Module) int {
	n := 0
	for _, e := range m.Entries {
		n += len(e.Raw) + 80
		if e.Function != nil {
			for _, block := range e.Function.Blocks {
				n += len(block.Label) + len(block.Comment) + 2
				n += 64 * len(block.Instructions)
			}
		}
	}
	return n
}

// serializeEntry writes a single top-level entry from the node it holds, or its text if it holds none.
func serializeEntry(b *strings.Builder, m *Module, entry *TopLevelEntry) {
	switch entry.Kind {
	case TopDataLayout:
		fmt.Fprintf(b, `target datalayout = "%s"`, m.DataLayout)
	case TopTriple:
		fmt.Fprintf(b, `target triple = "%s"`, m.Triple)
	case TopTypeDef:
		serializeTypeDef(b, entry.TypeDef)
	case TopGlobal:
		serializeGlobal(b, entry.Global)
	case TopDeclare:
		serializeDeclare(b, entry.Declare)
	case TopFunction:
		serializeFunction(b, entry.Function)
	case TopAttrGroup:
		serializeAttrGroup(b, entry.AttrGroup)
	case TopMetadata:
		serializeMetadata(b, entry.Metadata)
	case TopNamedMetadata:
		serializeNamedMetadata(b, entry.NamedMetadata)
	default:
		b.WriteString(entry.Raw)
	}
}

// serializeTypeDef writes a named type's definition.
func serializeTypeDef(b *strings.Builder, td *TypeDef) {
	if td.Type == nil {
		b.WriteString(td.Name + " = type opaque")
		return
	}
	b.WriteString(td.Name + " = type " + td.Type.String())
}

// serializeNamedMetadata writes a named metadata definition, such as !llvm.dbg.cu = !{!0}.
func serializeNamedMetadata(b *strings.Builder, nm *NamedMetadata) {
	fmt.Fprintf(b, "!%s = !{%s}", nm.Name, strings.Join(nm.Refs, ", "))
}

// serializeGlobal writes a global variable's definition.
func serializeGlobal(b *strings.Builder, g *Global) {
	fmt.Fprintf(b, "%s = %s", Ref(g.Name), g.Linkage)
	if g.Type != "" {
		b.WriteByte(' ')
		b.WriteString(g.Type)
	}
	if g.Initializer != "" {
		b.WriteByte(' ')
		b.WriteString(g.Initializer)
	}
	if g.Section != "" {
		fmt.Fprintf(b, `, section "%s"`, g.Section)
	}
	if g.Align > 0 {
		fmt.Fprintf(b, ", align %d", g.Align)
	}
	for _, ma := range g.Metadata {
		fmt.Fprintf(b, ", !%s %s", ma.Key, ma.Value)
	}
	if g.Attrs != "" {
		b.WriteString(" " + g.Attrs)
	}
}

// serializeDeclare writes a function declaration.
func serializeDeclare(b *strings.Builder, d *Declare) {
	b.WriteString("declare ")
	for _, ma := range d.Metadata {
		fmt.Fprintf(b, "!%s %s ", ma.Key, ma.Value)
	}
	if d.RetAttrs != "" {
		b.WriteString(d.RetAttrs + " ")
	}
	fmt.Fprintf(b, "%s %s(%s)", d.RetType, Ref(d.Name), d.Params)
	if d.Attrs != "" {
		b.WriteString(" " + d.Attrs)
	}
	if d.Section != "" {
		fmt.Fprintf(b, ` section "%s"`, d.Section)
	}
}

// serializeFunction writes a function definition: its define line, then its blocks.
func serializeFunction(b *strings.Builder, fn *Function) {
	b.WriteString("define ")
	for _, words := range []string{fn.Linkage, fn.RetAttrs} {
		if words != "" {
			b.WriteString(words + " ")
		}
	}
	fmt.Fprintf(b, "%s %s(%s)", fn.RetType, Ref(fn.Name), fn.Params)
	if fn.Attrs != "" {
		b.WriteString(" " + fn.Attrs)
	}
	if fn.Section != "" {
		fmt.Fprintf(b, ` section "%s"`, fn.Section)
	}
	for _, ma := range fn.Metadata {
		fmt.Fprintf(b, " !%s %s", ma.Key, ma.Value)
	}
	b.WriteString(" {")
	for i, block := range fn.Blocks {
		if block.Label != "" {
			if i > 0 {
				b.WriteByte('\n')
			}
			fmt.Fprintf(b, "\n%s:%s", block.Label, block.Comment)
		}
		for _, inst := range block.Instructions {
			b.WriteString("\n  ")
			if inst.DebugRecord() {
				b.WriteString("  ")
			}
			writeInstruction(b, inst)
		}
	}
	b.WriteString("\n}")
}

// writeInstruction writes inst without its indentation: a call from Call, a debug record from its kind and
// arguments, and any other instruction by the grammar of its opcode.
func writeInstruction(b *strings.Builder, inst *Instruction) {
	if inst.DebugRecord() {
		fmt.Fprintf(b, "%s(%s)", inst.Op, joinOperands(inst.Operands))
		return
	}
	if inst.SSAName != "" {
		b.WriteString(inst.SSAName + " = ")
	}
	if inst.Call != nil {
		serializeCallInst(b, inst.Call)
	} else {
		b.WriteString(inst.Op)
		for _, flag := range inst.Flags {
			b.WriteString(" " + flag)
		}
		if text := forms[inst.Op].text(inst); text != "" {
			b.WriteString(" " + text)
		}
	}
	serializeMetaAttachments(b, inst.Metadata)
}

// text returns the operands of inst, an instruction of form f, as LLVM writes them after its opcode and flags.
func (f form) text(inst *Instruction) string {
	ops := inst.Operands
	switch f {
	case formLoad, formStore, formAtomicRMW, formCmpXchg, formFence:
		return memoryText(f, inst)
	case formPhi, formBr, formSwitch:
		return branchText(f, inst)
	case formBinary:
		return ops[0].String() + ", " + ops[1].Value
	case formCompare:
		return inst.Pred + " " + ops[0].String() + ", " + ops[1].Value
	case formCast:
		return ops[0].String() + " to " + inst.Type
	case formGEP:
		return inst.Type + ", " + joinOperands(ops)
	case formAlloca:
		return strings.Join(append([]string{inst.Type}, operandTexts(ops)...), ", ") + alignClause(inst)
	case formRet:
		if len(ops) == 0 {
			return "void"
		}
	case formExtractValue, formInsertValue:
		return strings.Join(append(operandTexts(ops), inst.Indices...), ", ")
	}
	return joinOperands(ops)
}

// memoryText returns the operands of inst, a load, store, atomicrmw, cmpxchg, or fence, as LLVM writes them.
func memoryText(f form, inst *Instruction) string {
	tail := atomicTail(inst) + alignClause(inst)
	switch f {
	case formLoad:
		return inst.Type + ", " + joinOperands(inst.Operands) + tail
	case formAtomicRMW:
		return inst.Pred + " " + joinOperands(inst.Operands) + tail
	case formFence:
		return strings.TrimPrefix(tail, " ")
	}
	return joinOperands(inst.Operands) + tail
}

// branchText returns the operands of inst, a phi, br, or switch, which name blocks, as LLVM writes them: a switch's
// cases one to a line.
func branchText(f form, inst *Instruction) string {
	ops := inst.Operands
	switch f {
	case formPhi:
		pairs := make([]string, len(ops))
		for i, op := range ops {
			pairs[i] = "[ " + op.Value + ", " + inst.Blocks[i] + " ]"
		}
		return ops[0].Type + " " + strings.Join(pairs, ", ")
	case formSwitch:
		var b strings.Builder
		fmt.Fprintf(&b, "%s, label %s [\n", ops[0], inst.Blocks[0])
		for i, c := range ops[1:] {
			fmt.Fprintf(&b, "    %s, label %s\n", c, inst.Blocks[i+1])
		}
		b.WriteString("  ]")
		return b.String()
	}
	parts := operandTexts(ops)
	for _, block := range inst.Blocks {
		parts = append(parts, "label "+block)
	}
	return strings.Join(parts, ", ")
}

// atomicTail returns the sync scope and ordering of inst, an atomic instruction, as LLVM writes them after its last
// operand, such as ` syncscope("singlethread") seq_cst`, or "" if it is not atomic.
func atomicTail(inst *Instruction) string {
	var s string
	if inst.SyncScope != "" {
		s = ` syncscope("` + inst.SyncScope + `")`
	}
	if inst.Ordering != "" {
		s += " " + inst.Ordering
	}
	return s
}

// alignClause returns inst's alignment as LLVM writes it after its operands, such as ", align 4", or "" if it names
// none.
func alignClause(inst *Instruction) string {
	if inst.Align == 0 {
		return ""
	}
	return ", align " + strconv.Itoa(inst.Align)
}

// serializeCallInst writes ci, a call after its result's name and before its metadata attachments.
func serializeCallInst(b *strings.Builder, ci *CallInst) {
	if ci.Tail != "" {
		b.WriteString(ci.Tail)
		b.WriteByte(' ')
	}
	callee := ci.Callee
	if !ci.Indirect {
		callee = Ref(callee)
	}
	b.WriteString("call ")
	if ci.RetAttrs != "" {
		b.WriteString(ci.RetAttrs)
		b.WriteByte(' ')
	}
	fmt.Fprintf(b, "%s %s(%s)", ci.RetType, callee, joinOperands(ci.Args))
	if ci.Attrs != "" {
		b.WriteString(" " + ci.Attrs)
	}
}

// serializeAttrGroup writes an attribute group definition.
func serializeAttrGroup(b *strings.Builder, ag *AttrGroup) {
	fmt.Fprintf(b, "attributes #%s = { %s }", ag.ID, strings.TrimSpace(ag.Body))
}

// serializeMetadata writes a numbered metadata definition.
func serializeMetadata(b *strings.Builder, mn *MetadataNode) {
	fmt.Fprintf(b, "!%d = %s", mn.ID, mn.body())
}

// body returns mn as it is written after "!N = ": a tuple, such as !{!1, null}, or a specialized node, such as
// !DIBasicType(name: "int", size: 32), either one distinct.
func (mn *MetadataNode) body() string {
	var b strings.Builder
	if mn.Distinct {
		b.WriteString("distinct ")
	}
	if mn.Kind == "" {
		fmt.Fprintf(&b, "!{%s}", strings.Join(mn.Tuple, ", "))
		return b.String()
	}
	fmt.Fprintf(&b, "!%s(", mn.Kind)
	if len(mn.Fields) == 0 {
		b.WriteString(mn.Args)
	}
	for i, k := range metadataFieldOrder(mn) {
		if i > 0 {
			b.WriteString(", ")
		}
		v := mn.Fields[k]
		quote, known := mn.quoted[k]
		if !known {
			quote = needsQuoting(v)
		}
		if quote {
			fmt.Fprintf(&b, "%s: \"%s\"", k, v)
		} else {
			fmt.Fprintf(&b, "%s: %s", k, v)
		}
	}
	b.WriteByte(')')
	return b.String()
}

// metadataFieldOrder returns field keys in source order, followed by any other keys sorted.
func metadataFieldOrder(mn *MetadataNode) []string {
	keys := make([]string, 0, len(mn.Fields))
	seen := make(map[string]bool, len(mn.Fields))
	for _, k := range mn.order {
		if _, ok := mn.Fields[k]; ok && !seen[k] {
			keys = append(keys, k)
			seen[k] = true
		}
	}
	var extra []string
	for k := range mn.Fields {
		if !seen[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	return append(keys, extra...)
}

// serializeMetaAttachments appends ", !key !N" metadata attachments to the builder.
func serializeMetaAttachments(b *strings.Builder, attachments Attachments) {
	for _, ma := range attachments {
		fmt.Fprintf(b, ", !%s %s", ma.Key, ma.Value)
	}
}

// needsQuoting reports whether a metadata field value requires double quotes.
func needsQuoting(v string) bool {
	if strings.HasPrefix(v, "!") || strings.HasPrefix(v, "DW_") {
		return false
	}
	for _, c := range v {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return true
	}
	return false
}
