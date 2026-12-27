package llvm

import (
	"context"
	"go/version"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/testutil"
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

func TestToolsCheckTinyGo(t *testing.T) {
	const tinygo22 = "tinygo version 0.45.0 linux/amd64 (using go version go1.26.2 and LLVM version 22.1.4)"
	tests := []struct {
		name           string
		tinygo         string // TinyGo's version line; "" for no TinyGo
		link, opt, llc string // the LLVM version each tool prints
		want           string // the tool or Go the error names; "" for none
	}{
		{name: "TinyGo's LLVM", tinygo: tinygo22, link: "22.1.4", opt: "22.1.0", llc: "22.0.0"},
		{name: "a newer LLVM", tinygo: tinygo22, link: "23.0.0", opt: "23.0.0", llc: "23.0.0"},
		{name: "an older llvm-link", tinygo: tinygo22, link: "16.0.6", opt: "22.1.4", llc: "22.1.4", want: "llvm-link"},
		{name: "an older llc", tinygo: tinygo22, link: "22.1.4", opt: "22.1.4", llc: "21.1.0", want: "llc"},
		{name: "a Go newer than tinybpf's", tinygo: "tinygo version 0.45.0 linux/amd64 (using go version go1.999.1 and LLVM version 22.1.4)",
			link: "22.1.4", opt: "22.1.4", llc: "22.1.4", want: "go1.999.1"},
		{name: "a later patch of tinybpf's Go", tinygo: "tinygo version 0.45.0 linux/amd64 (using go version " +
			version.Lang(runtime.Version()) + ".999 and LLVM version 22.1.4)", link: "22.1.4", opt: "22.1.4", llc: "22.1.4"},
		{name: "no TinyGo", link: "16.0.6", opt: "16.0.6", llc: "16.0.6"},
		{name: "a TinyGo that names no LLVM", tinygo: "tinygo version 0.45.0", link: "16.0.6", opt: "16.0.6", llc: "16.0.6"},
		{name: "a TinyGo that fails", tinygo: "fail", link: "16.0.6", opt: "16.0.6", llc: "16.0.6"},
		{name: "a tool that fails", tinygo: tinygo22, link: "fail", opt: "22.1.4", llc: "22.1.4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			// tool makes a tool that prints output, or fails for "fail".
			tool := func(name, output string) string {
				script := "echo '" + output + "'"
				if output == "fail" {
					script = "exit 1"
				}
				return testutil.MakeFakeTool(t, dir, name, script)
			}
			// llvm makes an LLVM tool of version, or one that fails.
			llvm := func(name, version string) string {
				if version != "fail" {
					version = "LLVM version " + version
				}
				return tool(name, version)
			}
			tools := Tools{LLVMLink: llvm("llvm-link", tt.link), Opt: llvm("opt", tt.opt), LLC: llvm("llc", tt.llc)}
			if tt.tinygo != "" {
				tools.TinyGo = tool("tinygo", tt.tinygo)
			}
			err := tools.CheckTinyGo(context.Background(), 5*time.Second)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("CheckTinyGo = %v, want nil", err)
				}
				return
			}
			wants := []string{"can't read the source of " + tt.want, "install a tinybpf built with go1.999 or newer"}
			if bin := map[string]string{"llvm-link": tools.LLVMLink, "llc": tools.LLC}[tt.want]; bin != "" {
				wants = []string{bin + " is LLVM ", "older than TinyGo's LLVM 22", "install LLVM 22 or newer"}
			}
			for _, want := range wants {
				if err == nil || !diag.IsStage(err, diag.StageDiscover) || !strings.Contains(err.Error(), want) {
					t.Fatalf("CheckTinyGo = %v, want a discover error with %q", err, want)
				}
			}
		})
	}
}
