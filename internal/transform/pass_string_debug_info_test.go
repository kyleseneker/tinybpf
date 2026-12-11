package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestStripStringDebugInfoModule(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "string constant",
			in:   `@"main$string" = internal unnamed_addr constant [4 x i8] c"%d\0A\00", align 1, !dbg !1`,
			want: `@"main$string" = internal unnamed_addr constant [4 x i8] c"%d\0A\00", align 1`,
		},
		{
			name: "numbered string constant",
			in:   `@"main$string.1" = internal unnamed_addr constant [3 x i8] c"x\0A\00", align 1, !dbg !3`,
			want: `@"main$string.1" = internal unnamed_addr constant [3 x i8] c"x\0A\00", align 1`,
		},
		{
			name: "variable whose name ends as a string constant's keeps its debug info",
			in:   `@"main.$string" = global i64 0, align 8, !dbg !5`,
			want: `@"main.$string" = global i64 0, align 8, !dbg !5`,
		},
		{
			name: "variable keeps its debug info",
			in:   `@main.count = global i64 0, section ".bss", align 8, !dbg !5`,
			want: `@main.count = global i64 0, section ".bss", align 8, !dbg !5`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.in + "\n")
			if err != nil {
				t.Fatal(err)
			}
			stripStringDebugInfoModule(m)
			if got := strings.TrimSpace(ir.Serialize(m)); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}
