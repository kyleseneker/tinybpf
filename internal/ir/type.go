package ir

import (
	"fmt"
	"strconv"
	"strings"
)

// A Type is an LLVM type, such as i32, ptr, [4 x i8], { i32, ptr }, <{ i8, i32 }>, <2 x i64>, or %main.event.
type Type struct {
	Kind   TypeKind
	Bits   int     // an integer type's width, such as 32 for i32
	Len    int     // an array's or vector's number of elements
	Elem   *Type   // an array's or vector's element type
	Fields []*Type // a literal struct's field types
	Packed bool    // whether a literal struct is packed, as <{ i8, i32 }> is
	Name   string  // a named type's name, such as %main.event, or a floating-point type's, such as double
}

// TypeKind is the kind of a Type.
type TypeKind int

// The kinds of types.
const (
	VoidType TypeKind = iota
	IntType
	FloatType
	PointerType
	ArrayType
	VectorType
	StructType // a literal struct, such as { i32, ptr }
	NamedType  // a named struct, such as %main.event
)

// floatTypes are LLVM's floating-point types.
var floatTypes = map[string]bool{"half": true, "bfloat": true, "float": true, "double": true, "x86_fp80": true,
	"fp128": true, "ppc_fp128": true}

// ParseType parses s, a single LLVM type.
func ParseType(s string) (*Type, error) {
	s = strings.TrimSpace(s)
	if s == "" || typeEnd(s) != len(s) {
		return nil, fmt.Errorf("%q is not a type", s)
	}
	switch {
	case s[0] == '%':
		return &Type{Kind: NamedType, Name: s}, nil
	case strings.HasPrefix(s, "<{"):
		return parseStructType(s[2:len(s)-2], true)
	case s[0] == '{':
		return parseStructType(s[1:len(s)-1], false)
	case s[0] == '[' || s[0] == '<':
		return parseSequentialType(s)
	}
	return parseScalarType(s)
}

// parseSequentialType parses s, an array type, such as [4 x i8], or a vector type, such as <2 x i64>.
func parseSequentialType(s string) (*Type, error) {
	count, elem, ok := strings.Cut(s[1:len(s)-1], " x ")
	n, err := strconv.Atoi(strings.TrimSpace(count))
	if !ok || err != nil {
		return nil, fmt.Errorf("%q is not a type", s)
	}
	t, err := ParseType(elem)
	if err != nil {
		return nil, err
	}
	if s[0] == '<' {
		return &Type{Kind: VectorType, Len: n, Elem: t}, nil
	}
	return &Type{Kind: ArrayType, Len: n, Elem: t}, nil
}

// parseScalarType parses s, a type of one word, such as void, i32, ptr, or double.
func parseScalarType(s string) (*Type, error) {
	switch {
	case s == "void":
		return &Type{Kind: VoidType}, nil
	case s == "ptr":
		return &Type{Kind: PointerType}, nil
	case floatTypes[s]:
		return &Type{Kind: FloatType, Name: s}, nil
	}
	if bits, err := strconv.Atoi(strings.TrimPrefix(s, "i")); s[0] == 'i' && err == nil && bits > 0 {
		return &Type{Kind: IntType, Bits: bits}, nil
	}
	return nil, fmt.Errorf("%q is not a type tinybpf reads", s)
}

// parseStructType parses fields, the inside of a literal struct type's braces.
func parseStructType(fields string, packed bool) (*Type, error) {
	t := &Type{Kind: StructType, Packed: packed}
	for _, f := range SplitOperands(fields) {
		ft, err := ParseType(f)
		if err != nil {
			return nil, err
		}
		t.Fields = append(t.Fields, ft)
	}
	return t, nil
}

// Aggregate reports whether t is an array or a struct, named or literal, as LLVM's aggregate types are.
func (t *Type) Aggregate() bool {
	return t.Kind == ArrayType || t.Kind == StructType || t.Kind == NamedType
}

// String returns t as LLVM writes it.
func (t *Type) String() string {
	switch t.Kind {
	case VoidType:
		return "void"
	case IntType:
		return "i" + strconv.Itoa(t.Bits)
	case PointerType:
		return "ptr"
	case ArrayType:
		return fmt.Sprintf("[%d x %s]", t.Len, t.Elem)
	case VectorType:
		return fmt.Sprintf("<%d x %s>", t.Len, t.Elem)
	case StructType:
		fields := make([]string, len(t.Fields))
		for i, f := range t.Fields {
			fields[i] = f.String()
		}
		s := "{}"
		if len(fields) > 0 {
			s = "{ " + strings.Join(fields, ", ") + " }"
		}
		if t.Packed {
			return "<" + s + ">"
		}
		return s
	}
	return t.Name
}
