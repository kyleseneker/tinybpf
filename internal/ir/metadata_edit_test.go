package ir

import (
	"strings"
	"testing"
)

func parseSingleMeta(t *testing.T, line string) (*Module, *MetadataNode) {
	t.Helper()
	m, err := Parse(line + "\n")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(m.MetadataNodes) != 1 {
		t.Fatalf("got %d metadata nodes, want 1", len(m.MetadataNodes))
	}
	return m, m.MetadataNodes[0]
}

func TestMetadataEditRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   string
		edit func(mn *MetadataNode)
		want string
	}{
		{
			name: "distinct subprogram keeps distinct, order, and unquoted flags",
			in: `!7 = distinct !DISubprogram(name: "main.handler", linkageName: "main.handler", scope: !1, file: !1, ` +
				`line: 12, type: !8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)`,
			edit: func(mn *MetadataNode) {
				mn.SetString("name", "main_handler")
				mn.SetString("linkageName", "main_handler")
			},
			want: `!7 = distinct !DISubprogram(name: "main_handler", linkageName: "main_handler", scope: !1, file: !1, ` +
				`line: 12, type: !8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)`,
		},
		{
			name: "identifier-like string stays quoted",
			in:   `!3 = !DIDerivedType(tag: DW_TAG_member, name: "Type", scope: !2, baseType: !4, size: 32)`,
			edit: func(mn *MetadataNode) {
				mn.SetString("name", "type")
				mn.SetValue("baseType", "!9")
				mn.SetValue("size", "64")
				mn.SetValue("offset", "0")
			},
			want: `!3 = !DIDerivedType(tag: DW_TAG_member, name: "type", scope: !2, baseType: !9, size: 64, offset: 0)`,
		},
		{
			name: "delete field",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "*main.T", baseType: !4, size: 64)`,
			edit: func(mn *MetadataNode) { mn.DeleteField("name") },
			want: `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !4, size: 64)`,
		},
		{
			name: "string with spaces and flags with pipes",
			in:   `!9 = !DIDerivedType(tag: DW_TAG_member, name: "a b", flags: DIFlagArtificial | DIFlagPublic)`,
			edit: func(mn *MetadataNode) { mn.SetValue("offset", "64") },
			want: `!9 = !DIDerivedType(tag: DW_TAG_member, name: "a b", flags: DIFlagArtificial | DIFlagPublic, offset: 64)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, mn := parseSingleMeta(t, tt.in)
			tt.edit(mn)
			got := strings.TrimSpace(Serialize(m))
			if got != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

func TestMetadataDeleteMissingFieldIsNoop(t *testing.T) {
	m, mn := parseSingleMeta(t, `!1 = !DIBasicType(name: "int", size: 32)`)
	mn.DeleteField("nope")
	if got, want := strings.TrimSpace(Serialize(m)), `!1 = !DIBasicType(name: "int", size: 32)`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestMetadataDirectFieldWriteIsDeterministic(t *testing.T) {
	_, mn := parseSingleMeta(t, `!1 = !DIBasicType(name: "int", size: 32)`)
	mn.Fields["zeta"] = "1"
	mn.Fields["alpha"] = "2"
	var b strings.Builder
	serializeMetadata(&b, mn)
	want := `!1 = !DIBasicType(name: "int", size: 32, alpha: 2, zeta: 1)`
	if b.String() != want {
		t.Errorf("got %s, want %s", b.String(), want)
	}
}
