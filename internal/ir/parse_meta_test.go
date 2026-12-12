package ir

import (
	"reflect"
	"slices"
	"testing"
)

func TestParseMetadataNode(t *testing.T) {
	tests := []struct {
		name         string
		body         string
		id           int
		wantDistinct bool
		wantKind     string
		wantTuple    []string
		wantField    map[string]string
		wantArgs     string
		wantErr      bool
	}{
		{
			name:     "DICompositeType",
			body:     `!DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfMapDef", size: 160)`,
			wantKind: "DICompositeType",
			wantField: map[string]string{
				"tag":  "DW_TAG_structure_type",
				"name": "main.bpfMapDef",
				"size": "160",
			},
		},
		{
			name:     "DIDerivedType",
			body:     `!DIDerivedType(tag: DW_TAG_member, name: "Pid", baseType: !4, size: 32, offset: 0)`,
			id:       1,
			wantKind: "DIDerivedType",
			wantField: map[string]string{
				"tag":      "DW_TAG_member",
				"name":     "Pid",
				"baseType": "!4",
				"size":     "32",
				"offset":   "0",
			},
		},
		{
			name:      "tuple",
			body:      `!{!0, !1}`,
			id:        10,
			wantTuple: []string{"!0", "!1"},
		},
		{
			name:         "distinct prefix",
			body:         `distinct !DISubprogram(name: "main")`,
			id:           5,
			wantDistinct: true,
			wantKind:     "DISubprogram",
			wantField:    map[string]string{"name": "main"},
		},
		{
			name:         "distinct tuple",
			body:         `distinct !{!3, !4}`,
			id:           9,
			wantDistinct: true,
			wantTuple:    []string{"!3", "!4"},
		},
		{
			name:      "DW prefix kind",
			body:      `!DW_TAG_member(name: "x")`,
			id:        7,
			wantKind:  "DW_TAG_member",
			wantField: map[string]string{"name": "x"},
		},
		{
			name:      "empty tuple",
			body:      `!{}`,
			id:        3,
			wantTuple: []string{},
		},
		{
			name:     "positional operands",
			body:     `!DIExpression(DW_OP_deref)`,
			id:       4,
			wantKind: "DIExpression",
			wantArgs: "DW_OP_deref",
		},
		{
			name:     "no operands",
			body:     `!DIExpression()`,
			wantKind: "DIExpression",
		},
		{
			name:    "not metadata",
			body:    `something without a node`,
			wantErr: true,
		},
		{
			name:    "kind without parens",
			body:    `!DIFile`,
			wantErr: true,
		},
		{
			name:    "text after the node",
			body:    `!DIFile(filename: "a") !5`,
			wantErr: true,
		},
		{
			name:    "kind with braces",
			body:    `!DIFile{filename: "a"}`,
			wantErr: true,
		},
		{
			name:    "empty",
			body:    ``,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseMetadataNode(tt.body, tt.id)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if got.ID != tt.id || got.Distinct != tt.wantDistinct || got.Kind != tt.wantKind ||
				got.Args != tt.wantArgs {
				t.Errorf("got ID %d, Distinct %v, Kind %q, Args %q; want %d, %v, %q, %q",
					got.ID, got.Distinct, got.Kind, got.Args, tt.id, tt.wantDistinct, tt.wantKind, tt.wantArgs)
			}
			if !reflect.DeepEqual(got.Tuple, tt.wantTuple) {
				t.Errorf("Tuple = %#v, want %#v", got.Tuple, tt.wantTuple)
			}
			if len(got.Fields) != len(tt.wantField) {
				t.Errorf("Fields = %v, want %v", got.Fields, tt.wantField)
			}
			for k, v := range tt.wantField {
				if got.Fields[k] != v {
					t.Errorf("Fields[%q] = %q, want %q", k, got.Fields[k], v)
				}
			}
		})
	}
}

func TestParseNamedMetadata(t *testing.T) {
	tests := []struct {
		name    string
		trimmed string
		want    *NamedMetadata
		wantErr bool
	}{
		{
			name:    "single ref",
			trimmed: `!llvm.dbg.cu = !{!0}`,
			want:    &NamedMetadata{Name: "llvm.dbg.cu", Refs: []string{"!0"}},
		},
		{
			name:    "multiple refs",
			trimmed: `!llvm.module.flags = !{!1, !2, !3}`,
			want:    &NamedMetadata{Name: "llvm.module.flags", Refs: []string{"!1", "!2", "!3"}},
		},
		{
			name:    "empty tuple",
			trimmed: `!foo = !{}`,
			want:    &NamedMetadata{Name: "foo"},
		},
		{
			name:    "no equals sign",
			trimmed: `!llvm.dbg.cu something`,
			wantErr: true,
		},
		{
			name:    "equals but no tuple",
			trimmed: `!foo = bar`,
			wantErr: true,
		},
		{
			name:    "text after the tuple",
			trimmed: `!foo = !{!0} !1`,
			wantErr: true,
		},
		{
			name:    "name not an identifier",
			trimmed: `!a b = !{!0}`,
			wantErr: true,
		},
		{
			name:    "empty string",
			trimmed: ``,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseNamedMetadata(tt.trimmed)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseTupleRefs(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want []string
	}{
		{
			name: "normal refs",
			s:    `!{!0, !1, !2}`,
			want: []string{"!0", "!1", "!2"},
		},
		{
			name: "single ref",
			s:    `!{!5}`,
			want: []string{"!5"},
		},
		{
			name: "empty braces",
			s:    `!{}`,
			want: nil,
		},
		{
			name: "no braces",
			s:    `!DIFile`,
			want: nil,
		},
		{
			name: "empty string",
			s:    ``,
			want: nil,
		},
		{
			name: "only open brace",
			s:    `!{!0, !1`,
			want: nil,
		},
		{
			name: "spaces in refs",
			s:    `!{  !0 ,  !1  }`,
			want: []string{"!0", "!1"},
		},
		{
			name: "a string with a comma and a nested tuple",
			s:    `!{!"a, b", !{!1, !2}, null}`,
			want: []string{`!"a, b"`, "!{!1, !2}", "null"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseTupleRefs(tt.s)
			if len(got) != len(tt.want) {
				t.Fatalf("len = %d, want %d; got %v", len(got), len(tt.want), got)
			}
			for i := range tt.want {
				if got[i] != tt.want[i] {
					t.Errorf("[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestMetadataID(t *testing.T) {
	tests := []struct {
		s        string
		want     int
		wantRest string
	}{
		{"!42", 42, ""},
		{"!0 = !{}", 0, " = !{}"},
		{"!7, !8", 7, ", !8"},
		{"!", -1, "!"},
		{"!abc", -1, "!abc"},
		{"!llvm.dbg.cu", -1, "!llvm.dbg.cu"},
		{"42", -1, "42"},
		{"", -1, ""},
		{"!99999999999999999999", -1, "!99999999999999999999"},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			got, rest := metadataID(tt.s)
			if got != tt.want || rest != tt.wantRest {
				t.Errorf("metadataID(%q) = %d, %q, want %d, %q", tt.s, got, rest, tt.want, tt.wantRest)
			}
		})
	}
}

func TestSplitDIKeyValues(t *testing.T) {
	tests := []struct {
		name string
		body string
		want map[string]string
	}{
		{
			name: "key value pairs",
			body: `tag: DW_TAG_member, name: "Pid", size: 32`,
			want: map[string]string{
				"tag":  "DW_TAG_member",
				"name": "Pid",
				"size": "32",
			},
		},
		{
			name: "quoted value stripped",
			body: `name: "hello world"`,
			want: map[string]string{
				"name": "hello world",
			},
		},
		{
			name: "unquoted value",
			body: `size: 64`,
			want: map[string]string{
				"size": "64",
			},
		},
		{
			name: "no colon skipped",
			body: `orphanvalue`,
			want: map[string]string{},
		},
		{
			name: "colon at start skipped",
			body: `: value`,
			want: map[string]string{},
		},
		{
			name: "empty body",
			body: ``,
			want: map[string]string{},
		},
		{
			name: "single char quoted value not stripped",
			body: `x: "a"`,
			want: map[string]string{
				"x": "a",
			},
		},
		{
			name: "metadata ref value",
			body: `baseType: !4`,
			want: map[string]string{
				"baseType": "!4",
			},
		},
		{
			name: "multiple pairs with whitespace",
			body: `  tag:  DW_TAG_member ,  name:  "foo"  `,
			want: map[string]string{
				"tag":  "DW_TAG_member",
				"name": "foo",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, _ := splitDIKeyValues(tt.body)
			if len(got) != len(tt.want) {
				t.Fatalf("len = %d, want %d; got %v", len(got), len(tt.want), got)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Errorf("[%q] = %q, want %q", k, got[k], v)
				}
			}
		})
	}
}

func TestParseAttachments(t *testing.T) {
	tests := []struct {
		name       string
		line       string
		want       Attachments
		wantBefore string
	}{
		{"one", "  call void @foo(), !dbg !42", Attachments{{"dbg", "!42"}}, "  call void @foo(), "},
		{"none", "  call void @foo()", nil, "  call void @foo()"},
		{"two", "store i32 0, ptr %p, align 4, !dbg !10, !tbaa !11", Attachments{{"dbg", "!10"}, {"tbaa", "!11"}},
			"store i32 0, ptr %p, align 4, "},
		{"a dotted kind", "%1 = getelementptr %T, ptr %0, i32 0, i32 1, !llvm.preserve.access.index !3",
			Attachments{{"llvm.preserve.access.index", "!3"}}, "%1 = getelementptr %T, ptr %0, i32 0, i32 1, "},
		{"a define line", "define void @f() #0 !dbg !5 {", Attachments{{"dbg", "!5"}}, "define void @f() #0 "},
		{"in a quoted string", `@x = global i32 0, section "a !dbg !5", !dbg !6`, Attachments{{"dbg", "!6"}},
			`@x = global i32 0, section "a !dbg !5", `},
		{"in an argument list", "call void @f(metadata !5, metadata !DIExpression())", nil,
			"call void @f(metadata !5, metadata !DIExpression())"},
		{"a node definition", "!0 = distinct !DICompileUnit()", nil, "!0 = distinct !DICompileUnit()"},
		{"a kind without a node", "something !dbg", nil, "something !dbg"},
		{"a kind with no node after it", "something !dbg distinct", nil, "something !dbg distinct"},
		{"empty", "", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, start := parseAttachments(tt.line)
			if !slices.Equal(got, tt.want) || tt.line[:start] != tt.wantBefore {
				t.Errorf("parseAttachments(%q) = %v, %q before, want %v, %q", tt.line, got, tt.line[:start], tt.want,
					tt.wantBefore)
			}
		})
	}
}

func TestIsMetadataKind(t *testing.T) {
	tests := []struct {
		s    string
		want bool
	}{
		{"!dbg", true},
		{"!llvm.preserve.access.index", true},
		{"!5", false},
		{"!", false},
		{"!{", false},
		{"!DIExpression()", false},
		{"dbg", false},
	}
	for _, tt := range tests {
		if got := isMetadataKind(tt.s); got != tt.want {
			t.Errorf("isMetadataKind(%q) = %v, want %v", tt.s, got, tt.want)
		}
	}
}
