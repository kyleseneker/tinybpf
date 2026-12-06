package transform

import (
	"reflect"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// valuesMapsIR is a module as the map-btf pass sees it, from TinyGo's output for a bpf.ProgArray, progs, that holds
// the program parse; a bpf.MapOfMaps of bpf.Map, outer, whose Values hold in1 at index 1; a bpf.MapOfMaps of
// bpf.MapDef, hashOuter, with an Inner; and in1, a pinned bpf.Map. main$alloc.2 is an array of integers.
const valuesMapsIR = `%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]" = type { i32, i32, i32, i32, ptr, ptr }
%"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]]" = type { i32, i32, i32, i32, %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]", { ptr, i64, i64 }, ptr }
%"github.com/kyleseneker/tinybpf/bpf.ProgArray" = type { i32, i32, { ptr, i64, i64 } }
%"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint64, github.com/kyleseneker/tinybpf/bpf.MapDef]" = type { i32, i32, i32, i32, %"github.com/kyleseneker/tinybpf/bpf.MapDef", { ptr, i64, i64 }, ptr }
%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }

@in1 = global %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]" { i32 2, i32 1, i32 0, i32 1, ptr null, ptr null }, section ".maps", align 8, !dbg !10
@outer = global %"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]]" { i32 12, i32 2, i32 0, i32 0, %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]" zeroinitializer, { ptr, i64, i64 } { ptr @"main$alloc", i64 2, i64 2 }, ptr null }, section ".maps", align 8, !dbg !30
@progs = global %"github.com/kyleseneker/tinybpf/bpf.ProgArray" { i32 1, i32 0, { ptr, i64, i64 } { ptr @"main$alloc.1", i64 1, i64 1 } }, section ".maps", align 8, !dbg !40
@hashOuter = global %"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint64, github.com/kyleseneker/tinybpf/bpf.MapDef]" { i32 13, i32 8, i32 0, i32 0, %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 1, i32 4, i32 4, i32 16, i32 0, i32 0 }, { ptr, i64, i64 } zeroinitializer, ptr null }, section ".maps", align 8, !dbg !50
@"main$alloc" = internal global [2 x ptr] [ptr null, ptr @in1], align 8
@"main$alloc.1" = internal global [1 x ptr] [ptr @parse], align 8
@"main$alloc.2" = internal global [2 x i64] [i64 1, i64 2], align 8

define i32 @parse(ptr %ctx) section "xdp" {
entry:
  ret i32 1
}

!1 = !DIFile(filename: "main.go", directory: "/")
!2 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
!3 = !DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)
!4 = !DIDerivedType(tag: DW_TAG_member, name: "Type", baseType: !2, size: 32, align: 32)
!5 = !DIDerivedType(tag: DW_TAG_member, name: "MaxEntries", baseType: !2, size: 32, align: 32, offset: 32)
!6 = !DIDerivedType(tag: DW_TAG_member, name: "MapFlags", baseType: !2, size: 32, align: 32, offset: 64)
!7 = !DIDerivedType(tag: DW_TAG_member, name: "Pinning", baseType: !2, size: 32, align: 32, offset: 96)
!8 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !2, size: 64, align: 64)
!9 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !3, size: 64, align: 64)
!10 = !DIGlobalVariableExpression(var: !11, expr: !DIExpression())
!11 = distinct !DIGlobalVariable(name: "main.in1", linkageName: "main.in1", scope: !1, file: !1, type: !12, isLocal: false, isDefinition: true)
!12 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]", baseType: !13)
!13 = !DICompositeType(tag: DW_TAG_structure_type, size: 256, align: 64, elements: !14)
!14 = !{!4, !5, !6, !7, !15, !16}
!15 = !DIDerivedType(tag: DW_TAG_member, name: "key", baseType: !8, size: 64, align: 64, offset: 128)
!16 = !DIDerivedType(tag: DW_TAG_member, name: "value", baseType: !9, size: 64, align: 64, offset: 192)
!30 = !DIGlobalVariableExpression(var: !31, expr: !DIExpression())
!31 = distinct !DIGlobalVariable(name: "main.outer", linkageName: "main.outer", scope: !1, file: !1, type: !32, isLocal: false, isDefinition: true)
!32 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]]", baseType: !33)
!33 = !DICompositeType(tag: DW_TAG_structure_type, size: 640, align: 64, elements: !34)
!34 = !{!4, !5, !6, !7, !35, !36, !37}
!35 = !DIDerivedType(tag: DW_TAG_member, name: "Inner", baseType: !12, size: 256, align: 64, offset: 128)
!36 = !DIDerivedType(tag: DW_TAG_member, name: "Values", baseType: !38, size: 192, align: 64, offset: 384)
!37 = !DIDerivedType(tag: DW_TAG_member, name: "key", baseType: !8, size: 64, align: 64, offset: 576)
!38 = !DICompositeType(tag: DW_TAG_structure_type, name: "[]*github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]", size: 192, align: 64, elements: !{})
!40 = !DIGlobalVariableExpression(var: !41, expr: !DIExpression())
!41 = distinct !DIGlobalVariable(name: "main.progs", linkageName: "main.progs", scope: !1, file: !1, type: !42, isLocal: false, isDefinition: true)
!42 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.ProgArray", baseType: !43)
!43 = !DICompositeType(tag: DW_TAG_structure_type, size: 256, align: 64, elements: !{})
!50 = !DIGlobalVariableExpression(var: !51, expr: !DIExpression())
!51 = distinct !DIGlobalVariable(name: "main.hashOuter", linkageName: "main.hashOuter", scope: !1, file: !1, type: !52, isLocal: false, isDefinition: true)
!52 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint64, github.com/kyleseneker/tinybpf/bpf.MapDef]", baseType: !53)
!53 = !DICompositeType(tag: DW_TAG_structure_type, size: 576, align: 64, elements: !54)
!54 = !{!4, !5, !6, !7, !55, !58, !59}
!55 = !DIDerivedType(tag: DW_TAG_member, name: "Inner", baseType: !56, size: 192, align: 32, offset: 128)
!56 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.MapDef", baseType: !57)
!57 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, align: 32, elements: !{})
!58 = !DIDerivedType(tag: DW_TAG_member, name: "Values", baseType: !60, size: 192, align: 64, offset: 320)
!59 = !DIDerivedType(tag: DW_TAG_member, name: "key", baseType: !9, size: 64, align: 64, offset: 512)
!60 = !DICompositeType(tag: DW_TAG_structure_type, name: "[]*github.com/kyleseneker/tinybpf/bpf.MapDef", size: 192, align: 64, elements: !{})
`

// The initializers of valuesMapsIR's maps of maps, for tests to vary.
const (
	mapOfMapsMapType    = `%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]"`
	mapOfMapsMapDefType = `%"github.com/kyleseneker/tinybpf/bpf.MapDef"`
	outerValues         = `{ ptr, i64, i64 } { ptr @"main$alloc", i64 2, i64 2 }`
	noValues            = `{ ptr, i64, i64 } zeroinitializer`
)

// mapOfMapsInit returns the initializer of a map of maps of type 12 with 2 entries, whose Inner is inner and whose
// Values are values.
func mapOfMapsInit(inner, values string) string {
	return "{ i32 12, i32 2, i32 0, i32 0, " + inner + ", " + values + ", ptr null }"
}

// parseValuesMaps parses valuesMapsIR, gives each global named in inits that initializer, and returns the module, its
// globals by name, and its metadata by ID.
func parseValuesMaps(t *testing.T, inits map[string]string) (*ir.Module, map[string]*ir.Global, map[int]*ir.MetadataNode) {
	t.Helper()
	m, err := ir.Parse(valuesMapsIR)
	if err != nil {
		t.Fatal(err)
	}
	globals := map[string]*ir.Global{}
	for _, g := range m.Globals {
		globals[g.Name] = g
	}
	for name, init := range inits {
		globals[name].Initializer, globals[name].Modified = init, true
	}
	return m, globals, metadataByID(m)
}

// in1Def is the definition of valuesMapsIR's in1.
var in1Def = mapDefinition{
	fields: typedMapFields,
	values: []int{2, 1, 0, 1},
	types:  []mapTypeMember{{cName: "key", ref: "!8"}, {cName: "value", ref: "!9"}},
}

func TestCollectValuesMaps(t *testing.T) {
	tests := []struct {
		name      string
		inits     map[string]string
		wantNames []string
		wantErrs  []string
	}{
		{name: "prog array and maps of maps", wantNames: []string{"outer", "progs", "hashOuter"}},
		{
			name:      "map it cannot read",
			inits:     map[string]string{"outer": "zeroinitializer"},
			wantNames: []string{"progs", "hashOuter"},
			wantErrs:  []string{`map "outer": give it a Type, MaxEntries, and an Inner or Values`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _, metaByID := parseValuesMaps(t, tt.inits)
			maps, errs := collectValuesMaps(m, metaByID)
			var names, errTexts []string
			for _, vm := range maps {
				names = append(names, vm.name)
				if m.Entries[vm.entryIdx].Global.Name != vm.name {
					t.Errorf("%s: entry %d is %s", vm.name, vm.entryIdx, m.Entries[vm.entryIdx].Global.Name)
				}
			}
			for _, err := range errs {
				errTexts = append(errTexts, err.Error())
			}
			if !reflect.DeepEqual(names, tt.wantNames) || !reflect.DeepEqual(errTexts, tt.wantErrs) {
				t.Errorf("collectValuesMaps = %q, %q, want %q, %q", names, errTexts, tt.wantNames, tt.wantErrs)
			}
		})
	}
}

func TestReadProgArray(t *testing.T) {
	tests := []struct {
		name        string
		init        string
		wantValues  []int
		wantRefs    []string
		wantBacking string
		wantErr     string
	}{
		{
			name:        "program at an index",
			wantValues:  []int{mapTypeProgArray, 1, 4, 0},
			wantRefs:    []string{"@parse"},
			wantBacking: "main$alloc.1",
		},
		{
			name:        "pinned",
			init:        `{ i32 4, i32 1, { ptr, i64, i64 } { ptr @"main$alloc.1", i64 1, i64 1 } }`,
			wantValues:  []int{mapTypeProgArray, 4, 4, 1},
			wantRefs:    []string{"@parse"},
			wantBacking: "main$alloc.1",
		},
		{
			name:       "no Programs",
			init:       `{ i32 4, i32 0, { ptr, i64, i64 } zeroinitializer }`,
			wantValues: []int{mapTypeProgArray, 4, 4, 0},
		},
		{name: "zero", init: "zeroinitializer", wantValues: []int{mapTypeProgArray, 0, 4, 0}},
		{
			name:    "MaxEntries that is not a constant",
			init:    `{ i32 ptrtoint (ptr @parse to i32), i32 0, { ptr, i64, i64 } zeroinitializer }`,
			wantErr: "give each field a constant value",
		},
		{
			name:    "Programs whose elements are not a global",
			init:    `{ i32 4, i32 0, { ptr, i64, i64 } { ptr @"main$alloc.9", i64 1, i64 1 } }`,
			wantErr: `its Programs: field 2's elements, @"main$alloc.9", are not a global`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inits := map[string]string{}
			if tt.init != "" {
				inits["progs"] = tt.init
			}
			_, globals, _ := parseValuesMaps(t, inits)
			vm, err := readProgArray(globals["progs"], globals)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("readProgArray error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			backing := ""
			if vm.backing != nil {
				backing = vm.backing.Name
			}
			if !vm.programs || !reflect.DeepEqual(vm.fields, progArrayFields) || !reflect.DeepEqual(vm.values, tt.wantValues) ||
				!reflect.DeepEqual(vm.refs, tt.wantRefs) || backing != tt.wantBacking {
				t.Errorf("readProgArray = programs %v, values %v, refs %q, backing %q, want values %v, refs %q, backing %q",
					vm.programs, vm.values, vm.refs, backing, tt.wantValues, tt.wantRefs, tt.wantBacking)
			}
		})
	}
}

func TestReadMapOfMaps(t *testing.T) {
	tests := []struct {
		name        string
		global      string
		init        string
		dropDebug   bool
		wantValues  []int
		wantKey     string
		wantInner   *mapDefinition
		wantRefs    []string
		wantBacking string
		wantErr     string
	}{
		{
			name:        "maps of Map with Values",
			global:      "outer",
			wantValues:  []int{12, 2, 0, 0},
			wantKey:     "!8",
			wantRefs:    []string{"null", "@in1"},
			wantBacking: "main$alloc",
		},
		{
			name:       "maps of MapDef with an Inner",
			global:     "hashOuter",
			wantValues: []int{13, 8, 0, 0},
			wantKey:    "!9",
			wantInner:  &mapDefinition{fields: mapFields[:6], values: []int{1, 4, 4, 16, 0, 0}},
		},
		{
			name:   "maps of Map with an Inner and Values",
			global: "outer",
			init: mapOfMapsInit(mapOfMapsMapType+" { i32 1, i32 1, i32 0, i32 0, ptr null, ptr null }",
				outerValues),
			wantValues: []int{12, 2, 0, 0},
			wantKey:    "!8",
			wantInner: &mapDefinition{fields: typedMapFields, values: []int{1, 1, 0, 0},
				types: []mapTypeMember{{cName: "key", ref: "!8"}, {cName: "value", ref: "!9"}}},
			wantRefs:    []string{"null", "@in1"},
			wantBacking: "main$alloc",
		},
		{
			name:        "hash of maps with Values and a 4-byte key",
			global:      "outer",
			init:        strings.Replace(mapOfMapsInit(mapOfMapsMapType+" zeroinitializer", outerValues), "i32 12", "i32 13", 1),
			wantValues:  []int{13, 2, 0, 0},
			wantKey:     "!8",
			wantRefs:    []string{"null", "@in1"},
			wantBacking: "main$alloc",
		},
		{
			name:   "hash of maps with Values and an 8-byte key",
			global: "hashOuter",
			init: "{ i32 13, i32 8, i32 0, i32 0, " + mapOfMapsMapDefType + " zeroinitializer, " + outerValues +
				", ptr null }",
			wantErr: "a hash of maps with Values needs a 4-byte key",
		},
		{
			name:    "zero",
			global:  "outer",
			init:    "zeroinitializer",
			wantErr: "give it a Type, MaxEntries, and an Inner or Values",
		},
		{
			name:    "neither Inner nor Values",
			global:  "outer",
			init:    mapOfMapsInit(mapOfMapsMapType+" zeroinitializer", noValues),
			wantErr: "give it an Inner, the definition of the maps it holds, or Values",
		},
		{
			name:    "initializer with too few fields",
			global:  "outer",
			init:    "{ i32 12, i32 2 }",
			wantErr: "its initializer has 2 fields, want 7",
		},
		{
			name:    "Type that is not a constant",
			global:  "outer",
			init:    "{ i32 ptrtoint (ptr @parse to i32), i32 2, i32 0, i32 0, i32 0, i32 0, ptr null }",
			wantErr: "give each field a constant value",
		},
		{
			name:      "no debug information",
			global:    "outer",
			dropDebug: true,
			wantErr:   "it has no debug information",
		},
		{
			name:    "Inner that is not a map",
			global:  "outer",
			init:    mapOfMapsInit("i32 0", outerValues),
			wantErr: "its Inner, a i32, is not a bpf.Map or a bpf.MapDef",
		},
		{
			name:    "Values whose elements are not a global",
			global:  "outer",
			init:    mapOfMapsInit(mapOfMapsMapType+" zeroinitializer", `{ ptr, i64, i64 } { ptr @"main$alloc.9", i64 2, i64 2 }`),
			wantErr: `its Values: field 5's elements, @"main$alloc.9", are not a global`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inits := map[string]string{}
			if tt.init != "" {
				inits[tt.global] = tt.init
			}
			_, globals, metaByID := parseValuesMaps(t, inits)
			g := globals[tt.global]
			if tt.dropDebug {
				g.Metadata = nil
			}
			vm, err := readMapOfMaps(g, globals, metaByID)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("readMapOfMaps error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := valuesMap{
				entryIdx: vm.entryIdx, name: vm.name, fields: typedMapFields, values: tt.wantValues,
				types: []mapTypeMember{{cName: "key", ref: tt.wantKey}}, inner: tt.wantInner, refs: tt.wantRefs,
				backing: globals[tt.wantBacking],
			}
			if !reflect.DeepEqual(vm, want) {
				t.Errorf("readMapOfMaps = programs %v, values %v, types %v, inner %+v, refs %q, backing %p, want values %v, "+
					"types %v, inner %+v, refs %q, backing %q", vm.programs, vm.values, vm.types, vm.inner, vm.refs,
					vm.backing, tt.wantValues, want.types, tt.wantInner, tt.wantRefs, tt.wantBacking)
			}
		})
	}
}

func TestReadInnerMap(t *testing.T) {
	tests := []struct {
		name    string
		field   string
		ref     string
		want    *mapDefinition
		wantErr string
	}{
		{
			name:  "Map",
			field: mapOfMapsMapType + " { i32 2, i32 1, i32 0, i32 1, ptr null, ptr null }",
			ref:   "!12",
			want:  &in1Def,
		},
		{name: "zero Map", field: mapOfMapsMapType + " zeroinitializer", ref: "!12"},
		{
			name:  "MapDef",
			field: mapOfMapsMapDefType + " { i32 1, i32 4, i32 4, i32 16, i32 0, i32 0 }",
			ref:   "!56",
			want:  &mapDefinition{fields: mapFields[:6], values: []int{1, 4, 4, 16, 0, 0}},
		},
		{name: "zero MapDef", field: mapOfMapsMapDefType + " zeroinitializer", ref: "!56"},
		{
			name:    "Map whose debug type has no key and value",
			field:   mapOfMapsMapType + " zeroinitializer",
			ref:     "!56",
			wantErr: "the debug type of its Inner has no key and value members",
		},
		{
			name:    "MapDef with a field that is not a constant",
			field:   mapOfMapsMapDefType + " { i32 ptrtoint (ptr @parse to i32), i32 4, i32 4, i32 16, i32 0, i32 0 }",
			ref:     "!56",
			wantErr: "its Inner: give each field a constant value",
		},
		{name: "not a map", field: "i32 0", wantErr: "its Inner, a i32, is not a bpf.Map or a bpf.MapDef"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, metaByID := parseValuesMaps(t, nil)
			got, err := readInnerMap(tt.field, tt.ref, metaByID)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("readInnerMap error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("readInnerMap = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestLeadingInts(t *testing.T) {
	tests := []struct {
		name    string
		init    string
		n       int
		want    []int
		wantErr string
	}{
		{"first fields", "{ i32 1, i32 2, { ptr, i64, i64 } zeroinitializer }", 2, []int{1, 2}, ""},
		{"all fields", "{ i32 1, i32 -2 }", 2, []int{1, -2}, ""},
		{"zero", "zeroinitializer", 3, []int{0, 0, 0}, ""},
		{"too few fields", "{ i32 1 }", 2, nil, "its initializer has 1 fields, want at least 2"},
		{"field that is not a constant", "{ i32 1, ptr null }", 2, nil, "give each field a constant value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := leadingInts(tt.init, tt.n)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("leadingInts error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("leadingInts(%q, %d) = %v, want %v", tt.init, tt.n, got, tt.want)
			}
		})
	}
}

func TestSliceRefs(t *testing.T) {
	tests := []struct {
		name        string
		values      string
		wantRefs    []string
		wantBacking string
		wantErr     string
	}{
		{name: "map at an index", values: outerValues, wantRefs: []string{"null", "@in1"}, wantBacking: "main$alloc"},
		{
			name:        "slice shorter than its array",
			values:      `{ ptr, i64, i64 } { ptr @"main$alloc", i64 1, i64 2 }`,
			wantRefs:    []string{"null"},
			wantBacking: "main$alloc",
		},
		{name: "nil slice", values: noValues},
		{
			name:    "slice longer than its array",
			values:  `{ ptr, i64, i64 } { ptr @"main$alloc", i64 3, i64 3 }`,
			wantErr: "main$alloc holds 2 pointers, not 3",
		},
		{
			name:    "slice of integers",
			values:  `{ ptr, i64, i64 } { ptr @"main$alloc.2", i64 2, i64 2 }`,
			wantErr: "i64 is not a pointer",
		},
		{
			name:    "slice whose elements are not a global",
			values:  `{ ptr, i64, i64 } { ptr @"main$alloc.9", i64 2, i64 2 }`,
			wantErr: `field 5's elements, @"main$alloc.9", are not a global`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, globals, _ := parseValuesMaps(t, map[string]string{
				"outer": mapOfMapsInit(mapOfMapsMapType+" zeroinitializer", tt.values),
			})
			refs, backing, err := sliceRefs(globals["outer"], mapOfMapsValuesField, globals)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("sliceRefs error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			name := ""
			if backing != nil {
				name = backing.Name
			}
			if !reflect.DeepEqual(refs, tt.wantRefs) || name != tt.wantBacking {
				t.Errorf("sliceRefs = %q, %q, want %q, %q", refs, name, tt.wantRefs, tt.wantBacking)
			}
		})
	}
}

func TestPointeeSize(t *testing.T) {
	src := valuesMapsIR + `!61 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.pid", baseType: !2)
!62 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !61, size: 64, align: 64)
!63 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !57, size: 64, align: 64)
!64 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !99, size: 64, align: 64)
`
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	metaByID := metadataByID(m)
	tests := []struct {
		name string
		ref  string
		want int
	}{
		{"pointer to uint32", "!8", 4},
		{"pointer to uint64", "!9", 8},
		{"pointer to a named type", "!62", 4},
		{"pointer to a struct", "!63", 24},
		{"pointer to a missing type", "!64", 0},
		{"type that is not a pointer", "!2", 0},
		{"missing type", "!99", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pointeeSize(tt.ref, metaByID); got != tt.want {
				t.Errorf("pointeeSize(%q) = %d, want %d", tt.ref, got, tt.want)
			}
		})
	}
}

func TestHasRef(t *testing.T) {
	tests := []struct {
		name string
		refs []string
		want bool
	}{
		{"symbol", []string{"null", "@in1"}, true},
		{"only nulls", []string{"null", "null"}, false},
		{"none", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasRef(tt.refs); got != tt.want {
				t.Errorf("hasRef(%q) = %v, want %v", tt.refs, got, tt.want)
			}
		})
	}
}

func TestEmitValuesMap(t *testing.T) {
	tests := []struct {
		name     string
		mapName  string
		defs     map[string]mapDefinition
		wantNext int
		want     []string
		wantErr  string
	}{
		{
			name:     "prog array",
			mapName:  "progs",
			wantNext: 124,
			want: []string{
				`@progs = global { ptr, ptr, ptr, ptr, [1 x ptr] } { ptr null, ptr null, ptr null, ptr null, [1 x ptr] [ptr @parse] }, section ".maps", align 8, !dbg !40`,
				// int (void *)
				`!100 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)`,
				`!101 = !DISubroutineType(types: !{!99, !100})`,
				`!102 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !101, size: 64)`,
				`!103 = !DISubrange(count: -1)`,
				`!104 = !DICompositeType(tag: DW_TAG_array_type, baseType: !102, elements: !{!103})`,
				`!105 = !DISubrange(count: 3)`, // type
				`!113 = !DISubrange(count: 4)`, // key_size
				`!121 = !DIDerivedType(tag: DW_TAG_member, name: "values", baseType: !104, offset: 256)`,
				`!123 = !DICompositeType(tag: DW_TAG_structure_type, size: 256, elements: !122)`,
				`name: "main.progs", linkageName: "main.progs", scope: !1, file: !1, type: !123,`,
			},
		},
		{
			name:     "maps of the definition of their first map",
			mapName:  "outer",
			defs:     map[string]mapDefinition{"in1": in1Def},
			wantNext: 139,
			want: []string{
				`@outer = global { ptr, ptr, ptr, ptr, ptr, [2 x ptr] } { ptr null, ptr null, ptr null, ptr null, ptr null, [2 x ptr] [ptr null, ptr @in1] }`,
				// in1's definition, without pinning.
				`!108 = !DISubrange(count: 0)`,
				`!111 = !DIDerivedType(tag: DW_TAG_member, name: "map_flags", baseType: !110, size: 64, offset: 128)`,
				`!112 = !DIDerivedType(tag: DW_TAG_member, name: "key", baseType: !8, size: 64, offset: 192)`,
				`!113 = !DIDerivedType(tag: DW_TAG_member, name: "value", baseType: !9, size: 64, offset: 256)`,
				`!115 = !DICompositeType(tag: DW_TAG_structure_type, size: 320, elements: !114)`,
				`!116 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !115, size: 64)`,
				`!119 = !DISubrange(count: 12)`,
				`!135 = !DIDerivedType(tag: DW_TAG_member, name: "key", baseType: !8, size: 64, offset: 256)`,
				`!136 = !DIDerivedType(tag: DW_TAG_member, name: "values", baseType: !118, offset: 320)`,
				`!138 = !DICompositeType(tag: DW_TAG_structure_type, size: 320, elements: !137)`,
				`type: !138,`,
			},
		},
		{
			name:     "maps of their Inner",
			mapName:  "hashOuter",
			wantNext: 145,
			want: []string{
				`@hashOuter = global { ptr, ptr, ptr, ptr, ptr } zeroinitializer, section ".maps", align 8, !dbg !50`,
				`!100 = !DISubrange(count: 1)`,
				`!112 = !DISubrange(count: 16)`,
				`!119 = !DIDerivedType(tag: DW_TAG_member, name: "map_flags", baseType: !118, size: 64, offset: 256)`,
				`!121 = !DICompositeType(tag: DW_TAG_structure_type, size: 320, elements: !120)`,
				`!122 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !121, size: 64)`,
				`!142 = !DIDerivedType(tag: DW_TAG_member, name: "values", baseType: !124, offset: 320)`,
			},
		},
		{
			name:    "maps one of which is not a map",
			mapName: "outer",
			wantErr: "Values[1], @in1, is not a map",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _, metaByID := parseValuesMaps(t, nil)
			maps, errs := collectValuesMaps(m, metaByID)
			if len(errs) > 0 {
				t.Fatal(errs)
			}
			var vm valuesMap
			for _, v := range maps {
				if v.name == tt.mapName {
					vm = v
				}
			}
			next, err := emitValuesMap(m, 100, 99, vm, tt.defs, metaByID)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("emitValuesMap error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if next != tt.wantNext {
				t.Errorf("emitValuesMap next = %d, want %d", next, tt.wantNext)
			}
			requireText(t, ir.Serialize(m), tt.want, nil)
		})
	}
}

func TestInnerDefinition(t *testing.T) {
	mapDef := mapDefinition{fields: mapFields[:6], values: []int{1, 4, 4, 16, 0, 1}}
	unpinnedMapDef := mapDefinition{fields: mapFields[:5], values: []int{1, 4, 4, 16, 0}}
	unpinnedIn1 := mapDefinition{fields: typedMapFields[:3], values: []int{2, 1, 0}, types: in1Def.types}
	tests := []struct {
		name    string
		vm      valuesMap
		defs    map[string]mapDefinition
		want    mapDefinition
		wantErr string
	}{
		{
			name: "Inner",
			vm:   valuesMap{inner: &mapDef},
			want: unpinnedMapDef,
		},
		{
			name: "first map",
			vm:   valuesMap{refs: []string{"null", "@in1", "@other"}},
			defs: map[string]mapDefinition{"in1": in1Def, "other": mapDef},
			want: unpinnedIn1,
		},
		{
			name: "Inner and maps",
			vm:   valuesMap{inner: &mapDef, refs: []string{"@in1"}},
			defs: map[string]mapDefinition{"in1": in1Def},
			want: unpinnedMapDef,
		},
		{
			name: "map with a quoted name",
			vm:   valuesMap{refs: []string{`@"in.1"`}},
			defs: map[string]mapDefinition{"in.1": in1Def},
			want: unpinnedIn1,
		},
		{
			name:    "value that is not a map",
			vm:      valuesMap{inner: &mapDef, refs: []string{"null", "@parse"}},
			defs:    map[string]mapDefinition{"in1": in1Def},
			wantErr: "Values[1], @parse, is not a map",
		},
		{
			name:    "neither Inner nor maps",
			vm:      valuesMap{refs: []string{"null"}},
			wantErr: "give it an Inner, the definition of the maps it holds, or Values",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := innerDefinition(tt.vm, tt.defs)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("innerDefinition error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("innerDefinition = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestRewriteValuesMapGlobal(t *testing.T) {
	tests := []struct {
		name     string
		n        int
		refs     []string
		wantType string
		wantInit string
	}{
		{
			name:     "values",
			n:        2,
			refs:     []string{"null", "@in1"},
			wantType: "{ ptr, ptr, [2 x ptr] }",
			wantInit: "{ ptr null, ptr null, [2 x ptr] [ptr null, ptr @in1] }",
		},
		{name: "no values", n: 3, wantType: "{ ptr, ptr, ptr }", wantInit: "zeroinitializer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &ir.Global{Name: "outer", Type: "%T", Initializer: "{ i32 1 }", Align: 4}
			rewriteValuesMapGlobal(g, tt.n, tt.refs)
			if g.Type != tt.wantType || g.Initializer != tt.wantInit || g.Align != 8 || !g.Modified {
				t.Errorf("rewriteValuesMapGlobal = %s %s, align %d, modified %v, want %s %s, align 8, modified",
					g.Type, g.Initializer, g.Align, g.Modified, tt.wantType, tt.wantInit)
			}
		})
	}
}

func TestRemoveValuesBacking(t *testing.T) {
	src := `@outer = global { ptr, [1 x ptr] } { ptr null, [1 x ptr] [ptr @in1] }, section ".maps", align 8
@"main$alloc" = internal global [1 x ptr] [ptr @in1], align 8
@"main$alloc.1" = internal global [1 x ptr] [ptr @parse], align 8

define i32 @parse(ptr %ctx) section "xdp" {
entry:
  %0 = load ptr, ptr @"main$alloc.1", align 8
  ret i32 1
}
`
	tests := []struct {
		name        string
		backings    []string
		wantRemoved []string
	}{
		{"array nothing refers to", []string{"main$alloc"}, []string{"main$alloc"}},
		{"array a program refers to", []string{"main$alloc.1"}, nil},
		{"map without an array", []string{""}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			globals := map[string]*ir.Global{}
			for _, g := range m.Globals {
				globals[g.Name] = g
			}
			var maps []valuesMap
			for _, b := range tt.backings {
				maps = append(maps, valuesMap{backing: globals[b]})
			}
			removeValuesBacking(m, maps)
			var removed []string
			for _, e := range m.Entries {
				if e.Removed && e.Global != nil {
					removed = append(removed, e.Global.Name)
				}
			}
			if !reflect.DeepEqual(removed, tt.wantRemoved) {
				t.Errorf("removed %q, want %q", removed, tt.wantRemoved)
			}
		})
	}
}
