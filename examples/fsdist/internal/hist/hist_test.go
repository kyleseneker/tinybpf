package hist

import (
	"strings"
	"testing"
)

func TestPrintLog2(t *testing.T) {
	tests := []struct {
		name  string
		vals  []uint32
		unit  string
		want  string // what PrintLog2 writes; a line "..." stands for the lines up to the last
		lines int    // the lines PrintLog2 writes, when want leaves some out
	}{
		{name: "no counts", vals: make([]uint32, 32), unit: "usecs"},
		{
			name: "counts up to the fourth bucket",
			vals: []uint32{0, 1, 4, 2, 0, 0},
			unit: "usecs",
			want: "" +
				"     usecs               : count    distribution\n" +
				"         0 -> 1          : 0        |                                        |\n" +
				"         2 -> 3          : 1        |**********                              |\n" +
				"         4 -> 7          : 4        |****************************************|\n" +
				"         8 -> 15         : 2        |********************                    |\n",
		},
		{
			name: "a count past the 33rd bucket, in wider columns",
			vals: append(make([]uint32, 33), 3),
			unit: "msecs",
			want: "" +
				"               msecs                         : count    distribution\n" +
				"                   0 -> 1                    : 0        |                    |\n" +
				"...\n" +
				"          8589934592 -> 17179869183          : 3        |********************|\n",
			lines: 35,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b strings.Builder
			PrintLog2(&b, tt.vals, tt.unit)
			got := b.String()
			if head, last, ok := strings.Cut(tt.want, "...\n"); ok {
				if n := strings.Count(got, "\n"); n != tt.lines || !strings.HasPrefix(got, head) ||
					!strings.HasSuffix(got, last) {
					t.Fatalf("PrintLog2 = %d lines:\n%s\nwant %d:\n%s", n, got, tt.lines, tt.want)
				}
				return
			}
			if got != tt.want {
				t.Errorf("PrintLog2 =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestBar(t *testing.T) {
	tests := []struct {
		val, valMax uint32
		width       int
		want        string
	}{
		{0, 4, 4, "    "},
		{2, 4, 4, "**  "},
		{4, 4, 4, "****"},
		{3, 4, 8, "******  "},
		{5, 4, 4, "****+"},
		{1 << 31, 1 << 31, 40, strings.Repeat("*", 40)},
	}
	for _, tt := range tests {
		if got := bar(tt.val, tt.valMax, tt.width); got != tt.want {
			t.Errorf("bar(%d, %d, %d) = %q, want %q", tt.val, tt.valMax, tt.width, got, tt.want)
		}
	}
}
