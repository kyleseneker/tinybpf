package transform

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// reSSAValue extracts an SSA value token such as "%4" from IR operands.
var reSSAValue = regexp.MustCompile(`(%[\w.]+)`)

// preserveStructAccessCall formats a call to llvm.preserve.struct.access.index with an explicit elementtype attribute.
func preserveStructAccessCall(base, elementType, gepIndex, diIndex string) string {
	return fmt.Sprintf("call ptr %s(%s)", coreIntrinsicName,
		formatPreserveAccessIndexArgs(elementType, base, gepIndex, diIndex))
}

// fieldLayout holds the computed byte offsets and DWARF metadata ID for a
// bpfCore struct type.
type fieldLayout struct {
	Offsets []int // byte offset of each field
	MetaID  int   // DICompositeType metadata ID, or -1 if unknown
}

// coreExistsContext holds precomputed data for rewriting bpfCore*Exists calls.
type coreExistsContext struct {
	types        map[string]fieldLayout
	fallbackIdx  map[int]int
	fallbackType string
	fallbackMeta int
}

// soleType returns the single bpfCore type name if exactly one is known.
func (c *coreExistsContext) soleType() string {
	if len(c.types) == 1 {
		for typeName := range c.types {
			return typeName
		}
	}
	return ""
}

// resolveField finds the bpfCore struct type with a field at byteOffset and returns the type name and index.
func (c *coreExistsContext) resolveField(byteOffset int) (string, int) {
	for typeName, layout := range c.types {
		if idx := fieldIndexFromOffset(layout.Offsets, byteOffset); idx >= 0 {
			return typeName, idx
		}
	}
	return "", -1
}

// typeNames returns a summary of known types and their offsets for diagnostics.
func (c *coreExistsContext) typeNames() string {
	if len(c.types) == 0 {
		return "none"
	}
	var parts []string
	for name, layout := range c.types {
		parts = append(parts, fmt.Sprintf("%s%v", name, layout.Offsets))
	}
	return strings.Join(parts, ", ")
}

// fallbackTypeBody builds an LLVM struct body from byte offsets for the fallback CO-RE type.
func fallbackTypeBody(offsets []int) string {
	fields := make([]string, len(offsets))
	for i := range offsets {
		fields[i] = fmt.Sprintf("[%d x i8]", fallbackSegmentSize(offsets, i))
	}
	return strings.Join(fields, ", ")
}

// fallbackSegmentSize returns the byte span of the field at idx within a fallback offset list.
func fallbackSegmentSize(offsets []int, idx int) int {
	if idx+1 < len(offsets) {
		delta := offsets[idx+1] - offsets[idx]
		if delta > 0 {
			return delta
		}
	}
	return 1
}

// fallbackTotalSize returns the total byte size of a fallback struct described by offsets.
func fallbackTotalSize(offsets []int) int {
	last := len(offsets) - 1
	return offsets[last] + fallbackSegmentSize(offsets, last)
}

// irLayout lays out LLVM IR types under the BPF datalayout (e-m:e-p:64:64-i64:64-i128:128-n32:64-S128), resolving
// named struct types, such as a bpfCore struct's field of another bpfCore struct, through the module's type
// definitions.
type irLayout struct {
	named map[string][]string // named struct type -> its field types
}

// newIRLayout returns an irLayout for m's named struct types.
func newIRLayout(m *ir.Module) irLayout {
	named := make(map[string][]string, len(m.TypeDefs))
	for _, td := range m.TypeDefs {
		if len(td.Fields) > 0 {
			named[td.Name] = td.Fields
		}
	}
	return irLayout{named: named}
}

// structFields returns the field types of t if it is a literal or named struct type.
func (l irLayout) structFields(t string) ([]string, bool) {
	t = strings.TrimSpace(t)
	if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
		return splitAggregate(t[1 : len(t)-1]), true
	}
	fields, ok := l.named[t]
	return fields, ok
}

// irTypeSize returns the size in bytes of an LLVM IR type without named struct types.
func irTypeSize(t string) (int, error) { return irLayout{}.size(t) }

// irTypeAlign returns the alignment in bytes of an LLVM IR type without named struct types.
func irTypeAlign(t string) int { return irLayout{}.align(t) }

// alignedFieldOffsets returns the byte offsets of struct fields without named struct types.
func alignedFieldOffsets(fields []string) ([]int, error) { return irLayout{}.fieldOffsets(fields) }

// size returns the size in bytes of an LLVM IR type.
func (l irLayout) size(t string) (int, error) {
	t = strings.TrimSpace(t)
	switch t {
	case "i1", "i8":
		return 1, nil
	case "i16":
		return 2, nil
	case "i32", "float":
		return 4, nil
	case "i64", "double", "ptr":
		return 8, nil
	}
	if fields, ok := l.structFields(t); ok {
		// A struct: its fields laid out with their alignments, and padded to a multiple of the largest.
		offsets, err := l.fieldOffsets(fields)
		if err != nil || len(fields) == 0 {
			return 0, err
		}
		last, err := l.size(fields[len(fields)-1])
		if err != nil {
			return 0, err
		}
		align := l.align(t)
		return (offsets[len(fields)-1] + last + align - 1) / align * align, nil
	}
	if strings.HasPrefix(t, "[") {
		inner := strings.TrimPrefix(t, "[")
		inner = strings.TrimSuffix(inner, "]")
		parts := strings.SplitN(inner, " x ", 2)
		if len(parts) != 2 {
			return 0, fmt.Errorf("unsupported array type: %s", t)
		}
		n, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			return 0, fmt.Errorf("unsupported array count in %s: %w", t, err)
		}
		elemSize, err := l.size(parts[1])
		if err != nil {
			return 0, err
		}
		return n * elemSize, nil
	}
	return 0, fmt.Errorf("unsupported IR type: %s", t)
}

// align returns the natural ABI alignment in bytes for an LLVM IR type.
func (l irLayout) align(t string) int {
	t = strings.TrimSpace(t)
	switch t {
	case "i1", "i8":
		return 1
	case "i16":
		return 2
	case "i32", "float":
		return 4
	case "i64", "double", "ptr":
		return 8
	}
	if fields, ok := l.structFields(t); ok {
		align := 1
		for _, f := range fields {
			align = max(align, l.align(f))
		}
		return align
	}
	if strings.HasPrefix(t, "[") {
		inner := strings.TrimPrefix(t, "[")
		inner = strings.TrimSuffix(inner, "]")
		parts := strings.SplitN(inner, " x ", 2)
		if len(parts) == 2 {
			return l.align(parts[1])
		}
	}
	return 1
}

// fieldOffsets computes byte offsets for struct fields respecting natural alignment.
func (l irLayout) fieldOffsets(fields []string) ([]int, error) {
	offsets := make([]int, len(fields))
	off := 0
	for i, f := range fields {
		size, err := l.size(f)
		if err != nil {
			return nil, err
		}
		align := l.align(f)
		if align > 1 {
			off = (off + align - 1) &^ (align - 1)
		}
		offsets[i] = off
		off += size
	}
	return offsets, nil
}

// fieldIndexFromOffset returns the field index for a byte offset, or -1.
func fieldIndexFromOffset(offsets []int, byteOffset int) int {
	for i, off := range offsets {
		if off == byteOffset {
			return i
		}
	}
	return -1
}

// rewriteCoreExistsModule converts bpfCoreFieldExists/bpfCoreTypeExists calls
// to BPF CO-RE intrinsics.
func rewriteCoreExistsModule(m *ir.Module) error {
	ctx, err := buildCoreExistsCtxFromAST(m)
	if err != nil {
		return err
	}
	ensureFallbackArtifactsInModule(m, ctx)

	needField, needType, needAccessIdx := false, false, false
	var errs []error

	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		f, ty, acc := rewriteCoreExistsInFunc(fn, ctx, &errs)
		if f {
			needField = true
		}
		if ty {
			needType = true
		}
		if acc {
			needAccessIdx = true
		}
	}

	if err := diag.WrapErrors(diag.StageTransform, "core-exists", errs,
		"check bpfCore*Exists calls match the expected pattern"); err != nil {
		return err
	}

	addCoreExistsIntrinsics(m, needField, needType, needAccessIdx)
	stripCoreExistsDeclsFromModule(m)
	return nil
}

// rewriteCoreExistsInFunc processes a single function for CO-RE exists rewrites,
// returning whether field, type, and access-index intrinsics are needed.
func rewriteCoreExistsInFunc(fn *ir.Function, ctx *coreExistsContext, errs *[]error) (needField, needType, needAccessIdx bool) {
	for bi, block := range fn.Blocks {
		for ii, inst := range block.Instructions {
			if inst.Kind == ir.InstCall && inst.Call != nil &&
				strings.HasPrefix(inst.Call.Callee, "@main.bpfCore") &&
				strings.HasSuffix(inst.Call.Callee, "Exists") {
				funcName := strings.TrimPrefix(inst.Call.Callee, "@main.")
				args := stripTrailingUndef(inst.Call.Args)

				switch funcName {
				case "bpfCoreFieldExists":
					usedAccess, rwErr := rewriteFieldExistsInst(fn, inst, bi, ii, args, ctx)
					if rwErr != nil {
						*errs = append(*errs, rwErr)
						continue
					}
					if usedAccess {
						needAccessIdx = true
					}
					needField = true
				case "bpfCoreTypeExists":
					inst.Call.Callee = "@llvm.bpf.preserve.type.info.p0"
					inst.Call.Args = args + ", i64 0"
					inst.Modified = true
					fn.Modified = true
					needType = true
				}
			} else if inst.Kind == ir.InstOther &&
				strings.Contains(inst.Raw, "@main.bpfCore") &&
				strings.Contains(inst.Raw, "Exists") &&
				strings.Contains(inst.Raw, "call") {
				*errs = append(*errs, fmt.Errorf("bpfCore*Exists call does not match expected pattern: %s",
					strings.TrimSpace(inst.Raw)))
			}
		}
	}
	return
}

// addCoreExistsIntrinsics adds LLVM intrinsic declarations required by CO-RE exists rewrites.
func addCoreExistsIntrinsics(m *ir.Module, needField, needType, needAccessIdx bool) {
	if needField {
		addIntrinsicDeclToModule(m, "llvm.bpf.preserve.field.info", fieldInfoIntrinsicDecl)
	}
	if needType {
		addIntrinsicDeclToModule(m, "llvm.bpf.preserve.type.info", typeInfoIntrinsicDecl)
	}
	if needAccessIdx {
		addIntrinsicDeclToModule(m, "llvm.preserve.struct.access.index", coreIntrinsicDecl)
	}
}

// buildCoreExistsCtxFromAST gathers bpfCore type offsets and metadata needed
// for CO-RE exists rewrites.
func buildCoreExistsCtxFromAST(m *ir.Module) (*coreExistsContext, error) {
	coreTypes := make(map[string]bool)
	for _, td := range m.TypeDefs {
		if strings.HasPrefix(td.Name, "%main.bpfCore") && len(td.Fields) > 0 {
			coreTypes[td.Name] = true
		}
	}

	types, err := discoverCorefieldLayouts(m, coreTypes)
	if err != nil {
		return nil, err
	}

	return &coreExistsContext{
		types:       types,
		fallbackIdx: discoverFallbackIdxFromAST(m),
	}, nil
}

// discoverCorefieldLayouts computes field layouts for bpfCore types using two
// strategies tried in order:
//  1. IR type definitions — when coreTypes is non-empty, alignedFieldOffsets
//     computes offsets from parsed typedef fields.
//  2. DWARF debug metadata — when no typedef exists, discoverfieldLayoutsFromMeta
//     reads DW_TAG_member offset attributes from metadata nodes.
func discoverCorefieldLayouts(m *ir.Module, coreTypes map[string]bool) (map[string]fieldLayout, error) {
	if len(coreTypes) > 0 {
		typeMeta := findCoreTypeMetaFromAST(m)
		layout := newIRLayout(m)
		layouts := make(map[string]fieldLayout, len(coreTypes))
		for _, td := range m.TypeDefs {
			if !coreTypes[td.Name] {
				continue
			}
			offsets, err := layout.fieldOffsets(td.Fields)
			if err != nil {
				return nil, fmt.Errorf("type %s: %w", td.Name, err)
			}
			metaID := -1
			if id, ok := typeMeta[td.Name]; ok {
				metaID = id
			}
			layouts[td.Name] = fieldLayout{Offsets: offsets, MetaID: metaID}
		}
		return layouts, nil
	}
	return discoverfieldLayoutsFromMeta(m), nil
}

// discoverfieldLayoutsFromMeta derives bpfCore field layouts from DW_TAG_member metadata when no typedef exists.
func discoverfieldLayoutsFromMeta(m *ir.Module) map[string]fieldLayout {
	metaByID := make(map[int]*ir.MetadataNode, len(m.MetadataNodes))
	for _, mn := range m.MetadataNodes {
		metaByID[mn.ID] = mn
	}
	layouts := make(map[string]fieldLayout)

	for _, mn := range m.MetadataNodes {
		if mn.Kind != "DICompositeType" {
			continue
		}
		if mn.Fields["tag"] != "DW_TAG_structure_type" {
			continue
		}
		name := mn.Fields["name"]
		if !strings.Contains(name, "bpfCore") {
			continue
		}

		elementsRef := mn.Fields["elements"]
		if elementsRef == "" {
			continue
		}
		memberIDs := resolveMetaRefsFromAST(elementsRef, metaByID)
		if len(memberIDs) == 0 {
			continue
		}

		var offsets []int
		for _, mid := range memberIDs {
			memberNode, ok := metaByID[mid]
			if !ok || memberNode.Kind != "DIDerivedType" {
				continue
			}
			if memberNode.Fields["tag"] != "DW_TAG_member" {
				continue
			}
			offsetStr := memberNode.Fields["offset"]
			if offsetStr == "" {
				continue
			}
			offsetBits, err := strconv.Atoi(offsetStr)
			if err != nil {
				continue
			}
			offsets = append(offsets, offsetBits/8)
		}
		if len(offsets) == 0 {
			continue
		}
		typeName := "%" + name
		layouts[typeName] = fieldLayout{Offsets: offsets, MetaID: mn.ID}
	}
	return layouts
}

// resolveMetaRefsFromAST follows a metadata elements reference to collect the contained member IDs.
func resolveMetaRefsFromAST(elementsRef string, metaByID map[int]*ir.MetadataNode) []int {
	elemID := parseMetaID(elementsRef)
	if elemID < 0 {
		return nil
	}
	node, ok := metaByID[elemID]
	if !ok {
		return nil
	}
	if len(node.Tuple) == 0 {
		return nil
	}
	var result []int
	seen := make(map[int]bool)
	for _, ref := range node.Tuple {
		id := parseMetaID(ref)
		if id < 0 || seen[id] {
			continue
		}
		seen[id] = true
		if inner, ok := metaByID[id]; ok && inner.Kind == "" && len(inner.Tuple) > 0 {
			for _, innerRef := range inner.Tuple {
				iid := parseMetaID(innerRef)
				if iid >= 0 && !seen[iid] {
					seen[iid] = true
					result = append(result, iid)
				}
			}
		} else {
			result = append(result, id)
		}
	}
	return result
}

// discoverFallbackIdxFromAST collects byte offsets used in bpfCoreFieldExists GEPs for fallback indexing.
func discoverFallbackIdxFromAST(m *ir.Module) map[int]int {
	offsetSet := map[int]bool{0: true}

	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		collectFieldExistsOffsets(fn, offsetSet)
	}

	return buildFallbackIdxMap(offsetSet)
}

// collectFieldExistsOffsets scans a function for bpfCoreFieldExists calls and
// records the byte offsets of their GEP pointer arguments.
func collectFieldExistsOffsets(fn *ir.Function, offsetSet map[int]bool) {
	for bi, block := range fn.Blocks {
		for ii, inst := range block.Instructions {
			if inst.Kind != ir.InstCall || inst.Call == nil ||
				inst.Call.Callee != "@main.bpfCoreFieldExists" {
				continue
			}
			args := stripTrailingUndef(inst.Call.Args)
			ptrArgMatch := reSSAValue.FindStringSubmatch(firstCommaArg(args))
			if ptrArgMatch == nil {
				continue
			}
			gepInst := findSSADefInBlocks(fn.Blocks, ptrArgMatch[1], bi, ii)
			if gepInst == nil || gepInst.Kind != ir.InstGEP || gepInst.GEP == nil {
				continue
			}
			if gepInst.GEP.BaseType != "i8" || len(gepInst.GEP.Indices) == 0 {
				continue
			}
			lastIdx := gepInst.GEP.Indices[len(gepInst.GEP.Indices)-1]
			idxParts := strings.Fields(lastIdx)
			byteOffset, err := strconv.Atoi(idxParts[len(idxParts)-1])
			if err != nil {
				continue
			}
			offsetSet[byteOffset] = true
		}
	}
}

// buildFallbackIdxMap converts an offset set into a sorted offset-to-index map.
func buildFallbackIdxMap(offsetSet map[int]bool) map[int]int {
	offsets := make([]int, 0, len(offsetSet))
	for off := range offsetSet {
		offsets = append(offsets, off)
	}
	slices.Sort(offsets)

	idxByOffset := make(map[int]int, len(offsets))
	for idx, off := range offsets {
		idxByOffset[off] = idx
	}
	return idxByOffset
}

// ensureFallbackArtifactsInModule creates a synthetic fallback type and metadata when no bpfCore typedef exists.
func ensureFallbackArtifactsInModule(m *ir.Module, ctx *coreExistsContext) {
	if len(ctx.types) != 0 || len(ctx.fallbackIdx) == 0 {
		return
	}

	offsets := make([]int, 0, len(ctx.fallbackIdx))
	for off := range ctx.fallbackIdx {
		offsets = append(offsets, off)
	}
	slices.Sort(offsets)
	if len(offsets) == 0 {
		return
	}

	typeName := "%main.__tinybpfCoreFallback"
	typeDefRaw := fmt.Sprintf("%s = type { %s }", typeName, fallbackTypeBody(offsets))
	ctx.fallbackType = typeName

	alreadyHas := false
	for _, e := range m.Entries {
		if !e.Removed && strings.Contains(e.Raw, "__tinybpfCoreFallback") {
			alreadyHas = true
			break
		}
	}
	if !alreadyHas {
		insertIdx := findFirstFuncEntry(m)
		entry := ir.TopLevelEntry{Kind: ir.TopTypeDef, Raw: typeDefRaw}
		if insertIdx >= 0 {
			m.Entries = append(m.Entries[:insertIdx+1], m.Entries[insertIdx:]...)
			m.Entries[insertIdx] = entry
		} else {
			m.Entries = append(m.Entries, entry)
		}
	}

	maxID := findMaxMetaIDFromModule(m)
	baseID := maxID + 1
	memberStart := baseID + 1
	elemsID := memberStart + len(offsets)
	compID := elemsID + 1

	appendMetaEntryToModule(m,
		fmt.Sprintf("!%d = !DIBasicType(name: \"uint8\", size: 8, encoding: DW_ATE_unsigned)", baseID))

	memberRefs := make([]string, len(offsets))
	for i := range offsets {
		memberID := memberStart + i
		memberRefs[i] = fmt.Sprintf("!%d", memberID)
		sizeBytes := fallbackSegmentSize(offsets, i)
		appendMetaEntryToModule(m,
			fmt.Sprintf("!%d = !DIDerivedType(tag: DW_TAG_member, name: \"f%d\", baseType: !%d, size: %d, offset: %d)",
				memberID, i, baseID, sizeBytes*8, offsets[i]*8))
	}
	appendMetaEntryToModule(m,
		fmt.Sprintf("!%d = !{%s}", elemsID, strings.Join(memberRefs, ", ")))
	appendMetaEntryToModule(m,
		fmt.Sprintf("!%d = !DICompositeType(tag: DW_TAG_structure_type, name: \"main.__tinybpfCoreFallback\", size: %d, elements: !%d)",
			compID, fallbackTotalSize(offsets)*8, elemsID))

	ctx.fallbackMeta = compID
}

// findMaxMetaIDFromModule returns the highest metadata ID used in the module.
func findMaxMetaIDFromModule(m *ir.Module) int {
	maxID := -1
	for _, mn := range m.MetadataNodes {
		if mn.ID > maxID {
			maxID = mn.ID
		}
	}
	for _, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopMetadata {
			continue
		}
		id := parseMetaID(strings.TrimSpace(e.Raw))
		if id > maxID {
			maxID = id
		}
	}
	return maxID
}

// appendMetaEntryToModule appends a raw metadata entry to the module's entry list.
func appendMetaEntryToModule(m *ir.Module, raw string) {
	m.Entries = append(m.Entries, ir.TopLevelEntry{Kind: ir.TopMetadata, Raw: raw})
}

// rewriteFieldExistsInst rewrites a single bpfCoreFieldExists call instruction to a preserve.field.info intrinsic.
func rewriteFieldExistsInst(
	fn *ir.Function, inst *ir.Instruction,
	blockIdx, instIdx int,
	args string, ctx *coreExistsContext,
) (bool, error) {
	ptrArgMatch := reSSAValue.FindStringSubmatch(firstCommaArg(args))
	if ptrArgMatch == nil {
		return false, fmt.Errorf("cannot extract pointer arg from bpfCoreFieldExists args %q", args)
	}
	ptrArg := ptrArgMatch[1]

	// Search backward for the GEP instruction that defines the pointer argument
	gepInst := findSSADefInBlocks(fn.Blocks, ptrArg, blockIdx, instIdx)
	if gepInst != nil && gepInst.Kind == ir.InstCall && gepInst.Call != nil && gepInst.Call.Callee == coreIntrinsicName {
		// The core-access pass already made the pointer a relocatable field access.
		inst.Call.Callee = "@llvm.bpf.preserve.field.info.p0"
		inst.Call.Args = fmt.Sprintf("ptr %s, i64 %d", ptrArg, bpfFieldExists)
		inst.Modified = true
		fn.Modified = true
		return true, nil
	}
	if gepInst != nil && gepInst.Kind == ir.InstGEP && gepInst.GEP != nil &&
		gepInst.GEP.BaseType == "i8" && len(gepInst.GEP.Indices) > 0 {
		return rewriteFieldExistsGEPInst(fn, inst, gepInst, ptrArg, args, ctx)
	}

	typeName := ctx.soleType()
	accessCallArgs := buildFieldExistsAccessCall(ptrArg, typeName, ctx)

	inst.Call.Callee = "@llvm.bpf.preserve.field.info.p0"
	inst.Call.Args = fmt.Sprintf("%s, i64 %d", accessCallArgs, bpfFieldExists)
	inst.Modified = true
	fn.Modified = true
	return true, nil
}

// buildFieldExistsAccessCall constructs the inner preserve_struct_access_index call arguments
// for a field exists rewrite.
func buildFieldExistsAccessCall(ptrArg, typeName string, ctx *coreExistsContext) string {
	useType := typeName
	useIdx := "0"

	if typeName == "" {
		useType = ctx.fallbackType
		useIdx = strconv.Itoa(ctx.fallbackIdx[0])
	}

	callText := preserveStructAccessCall(ptrArg, useType, useIdx, useIdx)

	if typeName == "" && ctx.fallbackMeta > 0 {
		callText += fmt.Sprintf(", !llvm.preserve.access.index !%d", ctx.fallbackMeta)
	} else if typeName != "" {
		if layout, ok := ctx.types[typeName]; ok && layout.MetaID >= 0 {
			callText += fmt.Sprintf(", !llvm.preserve.access.index !%d", layout.MetaID)
		}
	}

	return callText
}

// rewriteFieldExistsGEPInst rewrites a bpfCoreFieldExists call whose pointer comes from a byte GEP instruction.
func rewriteFieldExistsGEPInst(
	fn *ir.Function, callInst, gepInst *ir.Instruction,
	ptrArg, args string, ctx *coreExistsContext,
) (bool, error) {
	lastIdx := gepInst.GEP.Indices[len(gepInst.GEP.Indices)-1]
	idxParts := strings.Fields(lastIdx)
	byteOffset, _ := strconv.Atoi(idxParts[len(idxParts)-1])
	base := gepInst.GEP.Base

	typeName, fieldIdx := ctx.resolveField(byteOffset)
	usedFallback := false
	if typeName == "" {
		if idx, ok := ctx.fallbackIdx[byteOffset]; ok {
			fieldIdx = idx
			usedFallback = true
		} else {
			return false, fmt.Errorf("byte offset %d does not match any bpfCore struct field (known types: %v)",
				byteOffset, ctx.typeNames())
		}
	}

	resolvedType := typeName
	if usedFallback {
		resolvedType = ctx.fallbackType
	}
	gepInst.Kind = ir.InstCall
	gepInst.Call = &ir.CallInst{
		RetType: "ptr",
		Callee:  coreIntrinsicName,
		Args:    formatPreserveAccessIndexArgs(resolvedType, base, strconv.Itoa(fieldIdx), strconv.Itoa(fieldIdx)),
	}
	gepInst.GEP = nil
	if !usedFallback {
		if layout, ok := ctx.types[typeName]; ok && layout.MetaID >= 0 {
			gepInst.Metadata = append(gepInst.Metadata, ir.MetaAttach{
				Key: "llvm.preserve.access.index", Value: fmt.Sprintf("!%d", layout.MetaID),
			})
		}
	} else if ctx.fallbackMeta > 0 {
		gepInst.Metadata = append(gepInst.Metadata, ir.MetaAttach{
			Key: "llvm.preserve.access.index", Value: fmt.Sprintf("!%d", ctx.fallbackMeta),
		})
	}
	gepInst.Modified = true

	callInst.Call.Callee = "@llvm.bpf.preserve.field.info.p0"
	callInst.Call.Args = fmt.Sprintf("%s, i64 %d", args, bpfFieldExists)
	callInst.Modified = true
	fn.Modified = true
	return true, nil
}

// stripCoreExistsDeclsFromModule removes declarations for the now-rewritten bpfCore*Exists functions.
func stripCoreExistsDeclsFromModule(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed || e.Kind != ir.TopDeclare || e.Declare == nil {
			continue
		}
		if e.Declare.Name == "main.bpfCoreFieldExists" || e.Declare.Name == "main.bpfCoreTypeExists" {
			e.Removed = true
		}
	}
}
