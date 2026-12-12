package transform

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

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
		return ir.SplitOperands(t[1 : len(t)-1]), true
	}
	fields, ok := l.named[t]
	return fields, ok
}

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
