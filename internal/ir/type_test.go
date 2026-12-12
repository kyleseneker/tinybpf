package ir

import (
	"reflect"
	"testing"
)

func TestParseType(t *testing.T) {
	i8 := &Type{Kind: IntType, Bits: 8}
	i32 := &Type{Kind: IntType, Bits: 32}
	ptr := &Type{Kind: PointerType}
	tests := []struct {
		s       string
		want    *Type
		wantErr bool
	}{
		{"i1", &Type{Kind: IntType, Bits: 1}, false},
		{" i32 ", i32, false},
		{"ptr", ptr, false},
		{"void", &Type{Kind: VoidType}, false},
		{"double", &Type{Kind: FloatType, Name: "double"}, false},
		{"[4 x i8]", &Type{Kind: ArrayType, Len: 4, Elem: i8}, false},
		{"[2 x [3 x i32]]", &Type{Kind: ArrayType, Len: 2, Elem: &Type{Kind: ArrayType, Len: 3, Elem: i32}}, false},
		{"<2 x i32>", &Type{Kind: VectorType, Len: 2, Elem: i32}, false},
		{"{ i32, ptr }", &Type{Kind: StructType, Fields: []*Type{i32, ptr}}, false},
		{"{ i8, { i32, ptr } }", &Type{Kind: StructType, Fields: []*Type{i8,
			{Kind: StructType, Fields: []*Type{i32, ptr}}}}, false},
		{"<{ i8, i32 }>", &Type{Kind: StructType, Packed: true, Fields: []*Type{i8, i32}}, false},
		{"{}", &Type{Kind: StructType}, false},
		{"%main.event", &Type{Kind: NamedType, Name: "%main.event"}, false},
		{`%"bpf.Map[uint32, uint64]"`, &Type{Kind: NamedType, Name: `%"bpf.Map[uint32, uint64]"`}, false},
		{"", nil, true},
		{"i32 %x", nil, true},
		{"i32 (ptr)", nil, true},
		{"[n x i8]", nil, true},
		{"{ i32, label }", nil, true},
		{"metadata", nil, true},
		{"i", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			got, err := ParseType(tt.s)
			if (err != nil) != tt.wantErr || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseType(%q) = %+v, %v, want %+v, error %v", tt.s, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestParseSequentialType(t *testing.T) {
	i8 := &Type{Kind: IntType, Bits: 8}
	tests := []struct {
		s       string
		want    *Type
		wantErr bool
	}{
		{"[4 x i8]", &Type{Kind: ArrayType, Len: 4, Elem: i8}, false},
		{"<2 x i8>", &Type{Kind: VectorType, Len: 2, Elem: i8}, false},
		{"[0 x i8]", &Type{Kind: ArrayType, Elem: i8}, false},
		{"[i8]", nil, true},
		{"[n x i8]", nil, true},
		{"[4 x label]", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			got, err := parseSequentialType(tt.s)
			if (err != nil) != tt.wantErr || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseSequentialType(%q) = %+v, %v, want %+v, error %v", tt.s, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestParseScalarType(t *testing.T) {
	tests := []struct {
		s       string
		want    *Type
		wantErr bool
	}{
		{"void", &Type{Kind: VoidType}, false},
		{"ptr", &Type{Kind: PointerType}, false},
		{"bfloat", &Type{Kind: FloatType, Name: "bfloat"}, false},
		{"i128", &Type{Kind: IntType, Bits: 128}, false},
		{"i0", nil, true},
		{"i", nil, true},
		{"label", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			got, err := parseScalarType(tt.s)
			if (err != nil) != tt.wantErr || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseScalarType(%q) = %+v, %v, want %+v, error %v", tt.s, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestParseStructType(t *testing.T) {
	i8 := &Type{Kind: IntType, Bits: 8}
	tests := []struct {
		fields  string
		packed  bool
		want    *Type
		wantErr bool
	}{
		{"i8, i8", false, &Type{Kind: StructType, Fields: []*Type{i8, i8}}, false},
		{"i8", true, &Type{Kind: StructType, Packed: true, Fields: []*Type{i8}}, false},
		{"", false, &Type{Kind: StructType}, false},
		{"i8, token", false, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.fields, func(t *testing.T) {
			got, err := parseStructType(tt.fields, tt.packed)
			if (err != nil) != tt.wantErr || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseStructType(%q, %v) = %+v, %v, want %+v, error %v", tt.fields, tt.packed, got, err, tt.want,
					tt.wantErr)
			}
		})
	}
}

func TestTypeAggregate(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{"[4 x i8]", true},
		{"{ i32, ptr }", true},
		{"<{ i8 }>", true},
		{"%main.event", true},
		{"<2 x i32>", false},
		{"i64", false},
		{"ptr", false},
		{"void", false},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			typ, err := ParseType(tt.s)
			if err != nil {
				t.Fatal(err)
			}
			if got := typ.Aggregate(); got != tt.want {
				t.Errorf("(%s).Aggregate() = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
}

func TestTypeString(t *testing.T) {
	for _, s := range []string{"void", "i1", "i64", "ptr", "half", "double", "[4 x i8]", "<2 x i32>", "{ i32, ptr }",
		"<{ i8, i32 }>", "{}", "<{}>", "{ [2 x { i8, ptr }], %main.event }", "%main.event",
		`%"bpf.Map[uint32, uint64]"`} {
		t.Run(s, func(t *testing.T) {
			typ, err := ParseType(s)
			if err != nil {
				t.Fatal(err)
			}
			if got := typ.String(); got != s {
				t.Errorf("ParseType(%q).String() = %q", s, got)
			}
		})
	}
}
