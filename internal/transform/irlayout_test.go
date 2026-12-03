package transform

import "testing"

func TestIRLayoutSize(t *testing.T) {
	tests := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"i8", 1, false},
		{"i16", 2, false},
		{"i32", 4, false},
		{"i64", 8, false},
		{"ptr", 8, false},
		{"[16 x i8]", 16, false},
		{"[4 x i32]", 16, false},
		{"i1", 1, false},
		{"float", 4, false},
		{"double", 8, false},
		{"[4 x float]", 16, false},
		{"{ ptr, ptr }", 16, false},
		{"{ i8, i32 }", 8, false},
		{"{ i64, i8 }", 16, false},
		{"{ i32, [3 x i8] }", 8, false},
		{"{ i8, { ptr, ptr } }", 24, false},
		{"{ i8, half }", 0, true},
		{"half", 0, true},
		{"[bad]", 0, true},
		{"[abc x i8]", 0, true},
	}
	for _, tt := range tests {
		got, err := (irLayout{}).size(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("size(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("size(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestIRLayout(t *testing.T) {
	layout := irLayout{named: map[string][]string{
		"%main.inner": {"i32", "i16", "[16 x i8]"},
		"%main.outer": {"%main.inner", "i64"},
	}}
	tests := []struct {
		name      string
		typ       string
		wantSize  int
		wantAlign int
		wantErr   bool
	}{
		{"named struct", "%main.inner", 24, 4, false},
		{"named struct holding a named struct", "%main.outer", 32, 8, false},
		{"literal struct holding a named struct", "{ i8, %main.inner }", 28, 4, false},
		{"array of a named struct", "[2 x %main.inner]", 48, 4, false},
		{"unknown named type", "%main.missing", 0, 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			size, err := layout.size(tt.typ)
			if (err != nil) != tt.wantErr {
				t.Fatalf("size(%q) error = %v, wantErr %v", tt.typ, err, tt.wantErr)
			}
			if size != tt.wantSize {
				t.Errorf("size(%q) = %d, want %d", tt.typ, size, tt.wantSize)
			}
			if align := layout.align(tt.typ); align != tt.wantAlign {
				t.Errorf("align(%q) = %d, want %d", tt.typ, align, tt.wantAlign)
			}
		})
	}
}

func TestIRLayoutAlign(t *testing.T) {
	tests := []struct {
		name string
		typ  string
		want int
	}{
		{"i8", "i8", 1},
		{"i16", "i16", 2},
		{"i32", "i32", 4},
		{"i64", "i64", 8},
		{"ptr", "ptr", 8},
		{"array of i32", "[4 x i32]", 4},
		{"array of i8", "[16 x i8]", 1},
		{"float", "float", 4},
		{"function value", "{ ptr, ptr }", 8},
		{"struct of small fields", "{ i8, i16 }", 2},
		{"unknown type", "half", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (irLayout{}).align(tt.typ); got != tt.want {
				t.Errorf("align(%q) = %d, want %d", tt.typ, got, tt.want)
			}
		})
	}
}

func TestIRLayoutFieldOffsets(t *testing.T) {
	tests := []struct {
		name    string
		fields  []string
		want    []int
		wantErr bool
	}{
		{
			name:   "uniform i32 no padding",
			fields: []string{"i32", "i32", "i32"},
			want:   []int{0, 4, 8},
		},
		{
			name:   "i8 then i64 needs padding",
			fields: []string{"i8", "i64"},
			want:   []int{0, 8},
		},
		{
			name:   "i32 then i64 needs padding",
			fields: []string{"i32", "i64"},
			want:   []int{0, 8},
		},
		{
			name:   "i64 then i8 no padding",
			fields: []string{"i64", "i8"},
			want:   []int{0, 8},
		},
		{
			name:   "i8 i16 i32 i64 mixed alignment",
			fields: []string{"i8", "i16", "i32", "i64"},
			want:   []int{0, 2, 4, 8},
		},
		{
			name:   "single field",
			fields: []string{"i32"},
			want:   []int{0},
		},
		{
			name:    "unsupported type",
			fields:  []string{"i8", "x86_fp80"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (irLayout{}).fieldOffsets(tt.fields)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("fieldOffsets(%v) = %v, want %v", tt.fields, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("fieldOffsets(%v)[%d] = %d, want %d", tt.fields, got, got[i], tt.want[i])
				}
			}
		})
	}
}
