package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestPreserveStructAccessCall(t *testing.T) {
	tests := []struct {
		name                          string
		base, elemType, gepIdx, diIdx string
		wantContains                  string
	}{
		{
			name:         "basic call",
			base:         "%0",
			elemType:     "%main.bpfCoreTaskStruct",
			gepIdx:       "0",
			diIdx:        "1",
			wantContains: "call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreTaskStruct) %0, i32 0, i32 1)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := preserveStructAccessCall(tt.base, tt.elemType, tt.gepIdx, tt.diIdx)
			if got != tt.wantContains {
				t.Errorf("got  %q\nwant %q", got, tt.wantContains)
			}
		})
	}
}

func TestSoleType(t *testing.T) {
	tests := []struct {
		name  string
		types map[string]fieldLayout
		want  string
	}{
		{
			name:  "single type",
			types: map[string]fieldLayout{"%main.bpfCoreTaskStruct": {Offsets: []int{0, 4}, MetaID: -1}},
			want:  "%main.bpfCoreTaskStruct",
		},
		{
			name: "multiple types",
			types: map[string]fieldLayout{
				"%main.bpfCoreTaskStruct": {Offsets: []int{0, 4}, MetaID: -1},
				"%main.bpfCoreFileStruct": {Offsets: []int{0, 8}, MetaID: -1},
			},
			want: "",
		},
		{
			name:  "empty",
			types: map[string]fieldLayout{},
			want:  "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := &coreExistsContext{types: tt.types}
			if got := ctx.soleType(); got != tt.want {
				t.Errorf("soleType() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveField(t *testing.T) {
	tests := []struct {
		name       string
		types      map[string]fieldLayout
		byteOffset int
		wantType   string
		wantIdx    int
	}{
		{
			name:       "found",
			types:      map[string]fieldLayout{"%main.bpfCoreA": {Offsets: []int{0, 4, 8}, MetaID: -1}},
			byteOffset: 4,
			wantType:   "%main.bpfCoreA",
			wantIdx:    1,
		},
		{
			name:       "not found",
			types:      map[string]fieldLayout{"%main.bpfCoreA": {Offsets: []int{0, 4, 8}, MetaID: -1}},
			byteOffset: 12,
			wantType:   "",
			wantIdx:    -1,
		},
		{
			name:       "empty",
			types:      map[string]fieldLayout{},
			byteOffset: 0,
			wantType:   "",
			wantIdx:    -1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := &coreExistsContext{types: tt.types}
			gotType, gotIdx := ctx.resolveField(tt.byteOffset)
			if gotType != tt.wantType || gotIdx != tt.wantIdx {
				t.Errorf("resolveField(%d) = (%q, %d), want (%q, %d)",
					tt.byteOffset, gotType, gotIdx, tt.wantType, tt.wantIdx)
			}
		})
	}
}

func TestTypeNames(t *testing.T) {
	tests := []struct {
		name  string
		types map[string]fieldLayout
		want  string
	}{
		{
			name:  "empty",
			types: map[string]fieldLayout{},
			want:  "none",
		},
		{
			name:  "single",
			types: map[string]fieldLayout{"T": {Offsets: []int{0, 4}, MetaID: -1}},
			want:  "T[0 4]",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := &coreExistsContext{types: tt.types}
			if got := ctx.typeNames(); got != tt.want {
				t.Errorf("typeNames() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFallbackTypeBody(t *testing.T) {
	tests := []struct {
		offsets []int
		want    string
	}{
		{[]int{0, 4, 8}, "[4 x i8], [4 x i8], [1 x i8]"},
		{[]int{0}, "[1 x i8]"},
	}
	for _, tt := range tests {
		if got := fallbackTypeBody(tt.offsets); got != tt.want {
			t.Errorf("fallbackTypeBody(%v) = %q, want %q", tt.offsets, got, tt.want)
		}
	}
}

func TestFallbackSegmentSize(t *testing.T) {
	offsets := []int{0, 4, 8}
	tests := []struct {
		idx  int
		want int
	}{
		{0, 4},
		{1, 4},
		{2, 1},
	}
	for _, tt := range tests {
		if got := fallbackSegmentSize(offsets, tt.idx); got != tt.want {
			t.Errorf("fallbackSegmentSize(%v, %d) = %d, want %d", offsets, tt.idx, got, tt.want)
		}
	}
}

func TestFallbackTotalSize(t *testing.T) {
	tests := []struct {
		offsets []int
		want    int
	}{
		{[]int{0, 4, 8}, 9},
		{[]int{0}, 1},
		{[]int{0, 4}, 5},
	}
	for _, tt := range tests {
		if got := fallbackTotalSize(tt.offsets); got != tt.want {
			t.Errorf("fallbackTotalSize(%v) = %d, want %d", tt.offsets, got, tt.want)
		}
	}
}

func TestIRTypeSize(t *testing.T) {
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
		got, err := irTypeSize(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("irTypeSize(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("irTypeSize(%q) = %d, want %d", tt.in, got, tt.want)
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

func TestIRTypeAlign(t *testing.T) {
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
			if got := irTypeAlign(tt.typ); got != tt.want {
				t.Errorf("irTypeAlign(%q) = %d, want %d", tt.typ, got, tt.want)
			}
		})
	}
}

func TestAlignedFieldOffsets(t *testing.T) {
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
			got, err := alignedFieldOffsets(tt.fields)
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
				t.Fatalf("alignedFieldOffsets(%v) = %v, want %v", tt.fields, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("alignedFieldOffsets(%v)[%d] = %d, want %d", tt.fields, got, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestFieldIndexFromOffset(t *testing.T) {
	offsets := []int{0, 4, 8}
	tests := []struct {
		offset int
		want   int
	}{
		{0, 0},
		{4, 1},
		{8, 2},
		{12, -1},
	}
	for _, tt := range tests {
		if got := fieldIndexFromOffset(offsets, tt.offset); got != tt.want {
			t.Errorf("fieldIndexFromOffset(%v, %d) = %d, want %d", offsets, tt.offset, got, tt.want)
		}
	}
}

func TestAddCoreExistsIntrinsics(t *testing.T) {
	tests := []struct {
		name      string
		field     bool
		access    bool
		wantDecls int
	}{
		{"none needed", false, false, 0},
		{"field only", true, false, 1},
		{"access only", false, true, 1},
		{"both", true, true, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: []ir.TopLevelEntry{{Kind: ir.TopFunction}}}
			addCoreExistsIntrinsics(m, tt.field, tt.access)
			if len(m.Declares) != tt.wantDecls {
				t.Errorf("declares = %d, want %d", len(m.Declares), tt.wantDecls)
			}
		})
	}
}

func TestResolveMetaRefsFromAST(t *testing.T) {
	tests := []struct {
		name        string
		elementsRef string
		metaByID    map[int]*ir.MetadataNode
		wantLen     int
	}{
		{
			name:        "bad ref",
			elementsRef: "not_a_ref",
			wantLen:     0,
		},
		{
			name:        "missing node",
			elementsRef: "!99",
			metaByID:    map[int]*ir.MetadataNode{},
			wantLen:     0,
		},
		{
			name:        "empty tuple",
			elementsRef: "!0",
			metaByID:    map[int]*ir.MetadataNode{0: {ID: 0, Tuple: nil}},
			wantLen:     0,
		},
		{
			name:        "direct refs",
			elementsRef: "!0",
			metaByID: map[int]*ir.MetadataNode{
				0: {ID: 0, Tuple: []string{"!1", "!2"}},
				1: {ID: 1, Kind: "DIDerivedType"},
				2: {ID: 2, Kind: "DIDerivedType"},
			},
			wantLen: 2,
		},
		{
			name:        "nested tuple",
			elementsRef: "!0",
			metaByID: map[int]*ir.MetadataNode{
				0: {ID: 0, Tuple: []string{"!1"}},
				1: {ID: 1, Kind: "", Tuple: []string{"!2", "!3"}},
				2: {ID: 2, Kind: "DIDerivedType"},
				3: {ID: 3, Kind: "DIDerivedType"},
			},
			wantLen: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveMetaRefsFromAST(tt.elementsRef, tt.metaByID)
			if len(got) != tt.wantLen {
				t.Errorf("resolveMetaRefsFromAST() returned %d refs, want %d: %v", len(got), tt.wantLen, got)
			}
		})
	}
}

func TestFindMaxMetaIDFromModule(t *testing.T) {
	tests := []struct {
		name  string
		nodes []*ir.MetadataNode
		extra []ir.TopLevelEntry
		want  int
	}{
		{
			name:  "from nodes",
			nodes: []*ir.MetadataNode{{ID: 3}, {ID: 7}, {ID: 1}},
			want:  7,
		},
		{
			name:  "from entries",
			extra: []ir.TopLevelEntry{{Kind: ir.TopMetadata, Raw: "!42 = !{}"}},
			want:  42,
		},
		{
			name: "empty",
			want: -1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{MetadataNodes: tt.nodes, Entries: tt.extra}
			if got := findMaxMetaIDFromModule(m); got != tt.want {
				t.Errorf("findMaxMetaIDFromModule() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestAppendMetaEntryToModule(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantLen int
		wantRaw string
	}{
		{
			name:    "appends single metadata entry",
			raw:     "!0 = !{}",
			wantLen: 1,
			wantRaw: "!0 = !{}",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{}
			appendMetaEntryToModule(m, tt.raw)
			if len(m.Entries) != tt.wantLen || m.Entries[0].Raw != tt.wantRaw {
				t.Errorf("unexpected entries: %v", m.Entries)
			}
		})
	}
}

func TestStripCoreExistsDeclsFromModule(t *testing.T) {
	tests := []struct {
		name        string
		declNames   []string
		wantRemoved []bool
	}{
		{
			name:        "strips core exists decls but keeps others",
			declNames:   []string{"main.bpfCoreFieldExists", "main.bpfCoreTypeExists", "main.bpfGetCurrentPidTgid"},
			wantRemoved: []bool{true, true, false},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var entries []ir.TopLevelEntry
			for _, name := range tt.declNames {
				entries = append(entries, ir.TopLevelEntry{
					Kind:    ir.TopDeclare,
					Declare: &ir.Declare{Name: name},
				})
			}
			m := &ir.Module{Entries: entries}
			stripCoreExistsDeclsFromModule(m)
			for i, want := range tt.wantRemoved {
				if m.Entries[i].Removed != want {
					t.Errorf("%s: Removed = %v, want %v", tt.declNames[i], m.Entries[i].Removed, want)
				}
			}
		})
	}
}

func TestRewriteCoreExistsInFunc(t *testing.T) {
	tests := []struct {
		name     string
		bodyRaw  []string
		wantErrs int
	}{
		{
			name: "unparsed bpfCore Exists call produces error",
			bodyRaw: []string{
				"entry:",
				"  call void @main.bpfCoreFieldExists(badargs)",
			},
			wantErrs: 1,
		},
		{
			name: "bpfCoreTypeExists, whose argument carries no type",
			bodyRaw: []string{
				"entry:",
				"  %0 = call i32 @main.bpfCoreTypeExists(ptr %t, ptr undef)",
				"  ret i32 %0",
			},
			wantErrs: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{Name: "f", BodyRaw: tt.bodyRaw}
			ir.EnsureBlocks(fn)
			ctx := &coreExistsContext{types: map[string]fieldLayout{}, fallbackIdx: map[int]int{}}
			var errs []error
			rewriteCoreExistsInFunc(fn, ctx, &errs)
			if len(errs) != tt.wantErrs {
				t.Errorf("got %d errors, want %d", len(errs), tt.wantErrs)
			}
		})
	}
}

const coreTypedefIR = `%main.bpfCoreTaskStruct = type { i32, i32, ptr }
!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !3)
!3 = !{!4, !5, !6}
!4 = !DIDerivedType(tag: DW_TAG_member, name: "Pid", baseType: !9, size: 32, align: 32)
!5 = !DIDerivedType(tag: DW_TAG_member, name: "Tgid", baseType: !9, size: 32, align: 32, offset: 32)
!6 = !DIDerivedType(tag: DW_TAG_member, name: "RealParent", baseType: !9, size: 64, align: 64, offset: 64)
!7 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.otherStruct", elements: !8)
!8 = !{}
!9 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
`
