package tinybpf_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestBuildValidation(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		req  tinybpf.Request
		want string
	}{
		{
			name: "neither Package nor Inputs",
			req:  tinybpf.Request{},
			want: "exactly one of Package or Inputs",
		},
		{
			name: "both Package and Inputs",
			req: tinybpf.Request{
				Package: "./bpf",
				Inputs:  []string{"a.ll"},
			},
			want: "exactly one of Package or Inputs",
		},
		{
			name: "unknown opt profile",
			req: tinybpf.Request{
				Package:    "./bpf",
				OptProfile: "fast",
			},
			want: `unknown optimization profile "fast"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tinybpf.Build(ctx, tt.req)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q should contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestBuildTinyGoFailureHint(t *testing.T) {
	tests := []struct {
		name   string
		stderr string
		want   string
	}{
		{
			name:   "unsupported Go toolchain",
			stderr: "requires go version 1.19 through 1.25, got go1.26",
			want:   "does not support the Go toolchain on PATH",
		},
		{
			name:   "compile error",
			stderr: "bpf/main.go:3:2: undefined: x",
			want:   "fix the Go errors above; tinybpf compiles the package with: tinygo build -gc=none -scheduler=none -panic=trap -opt=0 ./bpf",
		},
		{
			name:   "goroutine",
			stderr: "bpf/probe.go:19:2: attempted to start a goroutine without a scheduler",
			want:   "a BPF program has no scheduler, so it cannot start a goroutine",
		},
		{
			name:   "TinyGo failed without a Go error",
			stderr: "error: could not find wasm-opt",
			want:   "ensure TinyGo is installed and the package compiles with: tinygo build -gc=none -scheduler=none -panic=trap -opt=0 ./bpf",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tinygo := testutil.MakeFakeTool(t, t.TempDir(), "tinygo", "echo '"+tt.stderr+"' >&2\nexit 1\n")
			// Timeout and Stdout stay unset to exercise the request defaults.
			_, err := tinybpf.Build(context.Background(), tinybpf.Request{
				Package:   "./bpf",
				Output:    filepath.Join(t.TempDir(), "out.o"),
				Verbose:   true,
				Toolchain: tinybpf.Toolchain{TinyGo: tinygo},
			})
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q should contain %q", err.Error(), tt.want)
			}
		})
	}
}
