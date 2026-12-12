package suggest

import "testing"

func TestDistance(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"xdp", "xdp", 0},
		{"", "xdp", 3},
		{"abc", "", 3},
		{"abc", "adc", 1},
		{"abc", "abcd", 1},
		{"abcd", "abc", 1},
		{"abc", "xyz", 3},
		{"ab", "ba", 1},
		{"kprob", "kprobe", 1},
		{"xpd", "xdp", 1},
		{"tracepiont", "tracepoint", 1},
		{"tc", "tp", 1},
		{"cgroup", "lsm", 6},
	}
	for _, tt := range tests {
		t.Run(tt.a+"/"+tt.b, func(t *testing.T) {
			if got := Distance(tt.a, tt.b); got != tt.want {
				t.Errorf("Distance(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}
