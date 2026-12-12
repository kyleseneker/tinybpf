package llvm

import (
	"slices"
	"testing"
)

func TestTinyGoEnv(t *testing.T) {
	tests := []struct {
		arch string
		want []string
	}{
		{arch: "amd64", want: []string{"GOOS=linux", "GOARCH=amd64"}},
		{arch: "arm64", want: []string{"GOOS=linux", "GOARCH=arm64"}},
	}
	for _, tt := range tests {
		t.Run(tt.arch, func(t *testing.T) {
			if got := TinyGoEnv(tt.arch); !slices.Equal(got, tt.want) {
				t.Errorf("TinyGoEnv(%q) = %q, want %q", tt.arch, got, tt.want)
			}
		})
	}
}

func TestTinyGoRefusesGo(t *testing.T) {
	tests := []struct {
		name   string
		stderr string
		want   bool
	}{
		{name: "the Go on PATH refused", stderr: "error: requires go version 1.19 through 1.25, got go1.26", want: true},
		{name: "a Go error", stderr: "bpf/main.go:3:2: undefined: x"},
		{name: "nothing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := TinyGoRefusesGo(tt.stderr); got != tt.want {
				t.Errorf("TinyGoRefusesGo(%q) = %v, want %v", tt.stderr, got, tt.want)
			}
		})
	}
}
