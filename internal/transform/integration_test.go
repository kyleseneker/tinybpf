package transform

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
)

func TestFullTransform(t *testing.T) {
	tests := []struct {
		name        string
		programs    map[string]string
		wantContain []string
		wantAbsent  []string
		helperIDs   []string
		wantDefines int
	}{
		{
			name:     "tinygo probe transform",
			programs: map[string]string{"handle_connect": "kprobe/sys_connect"},
			wantContain: []string{
				`target triple = "bpf"`,
				`section "kprobe/sys_connect"`,
				`section ".maps"`,
				"alloca [16 x i8]",
				"llvm.memset.p0.i64",
			},
			wantAbsent: []string{
				"@__dynamic_loader(",
				"@tinygo_signal_handler(",
				"@runtime.runMain(",
				"@main.bpfProbeReadUser",
				"@runtime.alloc",
				"target-cpu",
				"target-features",
			},
			helperIDs:   []string{"112", "14", "130"},
			wantDefines: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := filepath.Join("..", "ir", "testdata", "tinygo_probe.ll")
			if _, err := os.Stat(fixture); err != nil {
				t.Fatal(err)
			}

			data, err := os.ReadFile(fixture)
			if err != nil {
				t.Fatal(err)
			}

			opts := Options{
				Programs: tt.programs,
				Stdout:   io.Discard,
			}
			got, err := transformLines(t, context.Background(), strings.Split(string(data), "\n"), opts)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(got, "\n")

			for _, s := range tt.wantContain {
				if !strings.Contains(text, s) {
					t.Errorf("missing %q", s)
				}
			}
			for _, s := range tt.wantAbsent {
				if strings.Contains(text, s) {
					t.Errorf("should not contain %q", s)
				}
			}

			for _, id := range tt.helperIDs {
				if !strings.Contains(text, "inttoptr (i64 "+id+" to ptr)") {
					t.Errorf("helper inttoptr for ID %s not found", id)
				}
			}

			defineCount := 0
			for _, line := range got {
				if strings.HasPrefix(strings.TrimSpace(line), "define ") {
					defineCount++
				}
			}
			if defineCount != tt.wantDefines {
				t.Errorf("expected %d define block(s), got %d", tt.wantDefines, defineCount)
			}
		})
	}
}

func TestFullTransformLLC(t *testing.T) {
	tests := []struct {
		name     string
		programs map[string]string
	}{
		{
			name:     "llc compiles transformed IR to BPF object",
			programs: map[string]string{"handle_connect": "kprobe/sys_connect"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := filepath.Join("..", "ir", "testdata", "tinygo_probe.ll")
			if _, err := os.Stat(fixture); err != nil {
				t.Fatal(err)
			}

			outputLL := filepath.Join(t.TempDir(), "transformed.ll")
			opts := Options{
				Programs: tt.programs,
				Stdout:   io.Discard,
				Opt:      testOpt(t),
			}
			if err := Run(context.Background(), fixture, outputLL, opts); err != nil {
				t.Fatalf("transform failed: %v", err)
			}

			transformed, err := os.ReadFile(outputLL)
			if err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(llvmtest.Object(t, string(transformed))); err != nil || info.Size() == 0 {
				t.Fatalf("llc wrote no object: %v", err)
			}
		})
	}
}

func TestAllOptProfilesProduceValidBPF(t *testing.T) {
	fixture := filepath.Join("..", "ir", "testdata", "tinygo_probe.ll")
	if _, err := os.Stat(fixture); err != nil {
		t.Fatal(err)
	}

	transformedLL := filepath.Join(t.TempDir(), "transformed.ll")
	if err := Run(context.Background(), fixture, transformedLL, Options{
		Programs: map[string]string{"handle_connect": "kprobe/sys_connect"},
		Stdout:   io.Discard,
		Opt:      testOpt(t),
	}); err != nil {
		t.Fatalf("transform failed: %v", err)
	}

	transformed, err := os.ReadFile(transformedLL)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range llvm.Profiles() {
		t.Run(name, func(t *testing.T) {
			optimized := llvmtest.Opt(t, string(transformed), llvm.OptArgs("", name, nil)...)
			if info, err := os.Stat(llvmtest.Object(t, optimized)); err != nil || info.Size() == 0 {
				t.Fatalf("llc wrote no object: %v", err)
			}
		})
	}
}

func BenchmarkTransformLines(b *testing.B) {
	fixture := filepath.Join("..", "ir", "testdata", "tinygo_probe.ll")
	data, err := os.ReadFile(fixture)
	if err != nil {
		b.Fatal(err)
	}
	srcLines := strings.Split(string(data), "\n")
	opts := Options{
		Programs: map[string]string{"handle_connect": "kprobe/sys_connect"},
		Stdout:   io.Discard,
	}

	b.ResetTimer()
	b.ReportAllocs()
	for range b.N {
		lines := make([]string, len(srcLines))
		copy(lines, srcLines)
		if _, err := transformLines(b, context.Background(), lines, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzTransformLines(f *testing.F) {
	f.Add(`target datalayout = "e-m:o-p270:32:32-p271:32:32"
target triple = "arm64-apple-macosx11.0.0"

define i32 @my_program(ptr %ctx) {
entry:
  ret i32 0
}`)
	f.Add(`target triple = "x86_64-unknown-linux-gnu"

@main.events = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 27, i32 0, i32 0, i32 16777216, i32 0, i32 0 }, align 4

define i32 @my_func(ptr %ctx) #0 {
entry:
  %0 = call i64 @main.bpfGetCurrentPidTgid(ptr undef) #7
  ret i32 0
}

attributes #0 = { "target-cpu"="generic" "target-features"="+neon" }`)
	f.Add(`just random text that is not IR`)
	f.Add(`define void @runtime.runMain() {
entry:
  ret void
}

define i32 @handle(ptr %ctx) {
entry:
  %buf = call align 4 dereferenceable(16) ptr @runtime.alloc(i64 16, ptr null, ptr undef)
  %1 = call i64 @main.bpfRingbufOutput(ptr @main.events, ptr %buf, i64 16, i64 0, ptr undef) #7
  ret i32 0
}`)

	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 1<<16 {
			return
		}
		lines := strings.Split(src, "\n")
		transformLines(t, context.Background(), lines, Options{Stdout: io.Discard})
	})
}
