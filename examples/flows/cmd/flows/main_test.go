package main

import "testing"

func TestErrnoCounts(t *testing.T) {
	tests := []struct {
		name   string
		direct map[uint8]int
		want   string
	}{
		{"none", map[uint8]int{}, "0"},
		{"one errno", map[uint8]int{16: 3}, "3 (errno 16: 3)"},
		{"most frequent first", map[uint8]int{7: 1, 16: 2}, "3 (errno 16: 2, errno 7: 1)"},
		{"equally frequent, by errno", map[uint8]int{16: 2, 7: 2, 12: 2}, "6 (errno 7: 2, errno 12: 2, errno 16: 2)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := errnoCounts(tt.direct); got != tt.want {
				t.Errorf("errnoCounts() = %q, want %q", got, tt.want)
			}
		})
	}
}
