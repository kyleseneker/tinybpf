package ir

import (
	"strings"
	"testing"
)

func TestEnsureBlocks(t *testing.T) {
	tests := []struct {
		name           string
		fn             *Function
		wantNumBlocks  int
		wantLabels     []string
		wantInstCounts []int // number of instructions per block
		wantKinds      [][]InstKind
	}{
		{
			name: "no-op when Blocks already populated",
			fn: &Function{
				Blocks: []*BasicBlock{
					{Label: "entry"},
				},
				BodyRaw: []string{
					"other:",
					"  ret void",
				},
			},
			wantNumBlocks:  1,
			wantLabels:     []string{"entry"},
			wantInstCounts: []int{0},
		},
		{
			name:          "no-op when BodyRaw is empty",
			fn:            &Function{},
			wantNumBlocks: 0,
		},
		{
			name: "parse labels into BasicBlock.Label",
			fn: &Function{
				BodyRaw: []string{
					"entry:",
					"  ret void",
					"exit:",
					"  unreachable",
				},
			},
			wantNumBlocks:  2,
			wantLabels:     []string{"entry", "exit"},
			wantInstCounts: []int{1, 1},
		},
		{
			name: "parse call instruction into InstCall",
			fn: &Function{
				BodyRaw: []string{
					"entry:",
					"  call void @foo(i32 %0)",
				},
			},
			wantNumBlocks:  1,
			wantLabels:     []string{"entry"},
			wantInstCounts: []int{1},
			wantKinds:      [][]InstKind{{InstCall}},
		},
		{
			name: "parse getelementptr into InstGEP",
			fn: &Function{
				BodyRaw: []string{
					"entry:",
					"  %1 = getelementptr inbounds %struct.task, ptr %0, i32 0, i32 1",
				},
			},
			wantNumBlocks:  1,
			wantLabels:     []string{"entry"},
			wantInstCounts: []int{1},
			wantKinds:      [][]InstKind{{InstGEP}},
		},
		{
			name: "parse alloca into InstAlloca",
			fn: &Function{
				BodyRaw: []string{
					"entry:",
					"  %0 = alloca i32, align 4",
				},
			},
			wantNumBlocks:  1,
			wantLabels:     []string{"entry"},
			wantInstCounts: []int{1},
			wantKinds:      [][]InstKind{{InstAlloca}},
		},
		{
			name: "other instructions as InstOther",
			fn: &Function{
				BodyRaw: []string{
					"entry:",
					"  store i32 0, ptr %0",
					"  %1 = load i32, ptr %0",
					"  ret i32 %1",
				},
			},
			wantNumBlocks:  1,
			wantLabels:     []string{"entry"},
			wantInstCounts: []int{3},
			wantKinds:      [][]InstKind{{InstOther, InstOther, InstOther}},
		},
		{
			name: "comments and blank lines within blocks as InstOther",
			fn: &Function{
				BodyRaw: []string{
					"entry:",
					"  ; this is a comment",
					"",
					"  store i32 0, ptr %0",
				},
			},
			wantNumBlocks:  1,
			wantLabels:     []string{"entry"},
			wantInstCounts: []int{3},
			wantKinds:      [][]InstKind{{InstOther, InstOther, InstOther}},
		},
		{
			name: "closing brace not added as instruction",
			fn: &Function{
				BodyRaw: []string{
					"entry:",
					"  ret void",
					"}",
				},
			},
			wantNumBlocks:  1,
			wantLabels:     []string{"entry"},
			wantInstCounts: []int{1},
			wantKinds:      [][]InstKind{{InstOther}},
		},
		{
			name: "instructions before any label create unnamed block",
			fn: &Function{
				BodyRaw: []string{
					"  ret void",
				},
			},
			wantNumBlocks:  1,
			wantLabels:     []string{""},
			wantInstCounts: []int{1},
		},
		{
			name: "mixed instruction kinds across blocks",
			fn: &Function{
				BodyRaw: []string{
					"entry:",
					"  %0 = alloca [16 x i8], align 4",
					"  %1 = getelementptr inbounds i8, ptr %0, i32 0",
					"  call void @llvm.memset.p0.i64(ptr %1, i8 0, i64 16, i1 false)",
					"  ; done with init",
					"  br label %exit",
					"exit:",
					"  ret void",
					"}",
				},
			},
			wantNumBlocks:  2,
			wantLabels:     []string{"entry", "exit"},
			wantInstCounts: []int{5, 1},
			wantKinds: [][]InstKind{
				{InstAlloca, InstGEP, InstCall, InstOther, InstOther},
				{InstOther},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			EnsureBlocks(tt.fn)

			if got := len(tt.fn.Blocks); got != tt.wantNumBlocks {
				t.Fatalf("EnsureBlocks() produced %d blocks, want %d", got, tt.wantNumBlocks)
			}

			for i, block := range tt.fn.Blocks {
				if i < len(tt.wantLabels) {
					if block.Label != tt.wantLabels[i] {
						t.Errorf("block[%d].Label = %q, want %q", i, block.Label, tt.wantLabels[i])
					}
				}
				if i < len(tt.wantInstCounts) {
					if len(block.Instructions) != tt.wantInstCounts[i] {
						var rawLines []string
						for _, inst := range block.Instructions {
							rawLines = append(rawLines, inst.Raw)
						}
						t.Errorf("block[%d] has %d instructions, want %d; instructions:\n%s",
							i, len(block.Instructions), tt.wantInstCounts[i],
							strings.Join(rawLines, "\n"))
					}
				}
				if tt.wantKinds != nil && i < len(tt.wantKinds) {
					for j, inst := range block.Instructions {
						if j < len(tt.wantKinds[i]) {
							if inst.Kind != tt.wantKinds[i][j] {
								t.Errorf("block[%d].Instructions[%d].Kind = %d, want %d (raw: %q)",
									i, j, inst.Kind, tt.wantKinds[i][j], inst.Raw)
							}
						}
					}
				}
			}
		})
	}
}

func TestFunctionParamList(t *testing.T) {
	tests := []struct {
		name   string
		define string
		want   int
	}{
		{"none", "define void @f() {", 0},
		{"scalars", "define i64 @f(i64 %a, ptr %b) {", 2},
		{"attributes with parentheses", "define void @f(ptr dereferenceable_or_null(52) %d, ptr %context) {", 2},
		{"aggregate", "define void @f({ i32, i1 } %a, [2 x i64] %b, ptr %c) {", 3},
		{"six", "define void @f(i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, ptr %context) {", 6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.define + "\nentry:\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			if got := len(m.Functions[0].ParamList()); got != tt.want {
				t.Errorf("len(ParamList()) = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestFunctionSetLinkage(t *testing.T) {
	tests := []struct {
		name    string
		define  string
		linkage string
		want    string
	}{
		{"internal to external", "define internal i32 @f(ptr %a) #0 {", "", "define i32 @f(ptr %a) #0 {"},
		{"private to external", "define private i32 @f(ptr %a) {", "", "define i32 @f(ptr %a) {"},
		{"external to available_externally", "define void @f() {", "available_externally", "define available_externally void @f() {"},
		{
			"internal to available_externally", `define internal void @"runtime.f"() unnamed_addr {`, "available_externally",
			`define available_externally void @"runtime.f"() unnamed_addr {`,
		},
		{"return type named like no linkage", "define i64 @f() {", "", "define i64 @f() {"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.define + "\nentry:\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			fn := m.Functions[0]
			fn.SetLinkage(tt.linkage)
			if fn.Raw != tt.want {
				t.Errorf("SetLinkage(%q) = %q, want %q", tt.linkage, fn.Raw, tt.want)
			}
		})
	}
}

func TestFunctionAddAttribute(t *testing.T) {
	tests := []struct {
		name   string
		define string
		want   string
	}{
		{
			name:   "after the attribute group, before the section",
			define: `define internal %main.event @main.newEvent(ptr %m, ptr %context) unnamed_addr #0 section ".text" !dbg !5 {`,
			want:   `define internal %main.event @main.newEvent(ptr %m, ptr %context) unnamed_addr #0 alwaysinline section ".text" !dbg !5 {`,
		},
		{
			name:   "without attributes",
			define: `define internal void @f(ptr %a) {`,
			want:   `define internal void @f(ptr %a) alwaysinline {`,
		},
		{
			name:   "before metadata",
			define: `define void @"main.(*T).m"(ptr %a) #1 !dbg !3 {`,
			want:   `define void @"main.(*T).m"(ptr %a) #1 alwaysinline !dbg !3 {`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.define + "\nentry:\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			fn := m.Functions[0]
			fn.AddAttribute("alwaysinline")
			if out := Serialize(m); !strings.Contains(out, tt.want+"\n") {
				t.Errorf("output does not contain %q:\n%s", tt.want, out)
			}
			if !strings.Contains(fn.Attrs, "alwaysinline") {
				t.Errorf("Attrs = %q, want alwaysinline in it", fn.Attrs)
			}
		})
	}
}
