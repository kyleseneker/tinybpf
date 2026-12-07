package transform

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestSystemScopeAtomicsModule(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "atomicrmw",
			body: "  %1 = atomicrmw add ptr %0, i32 1 syncscope(\"singlethread\") seq_cst, align 4",
			want: "  %1 = atomicrmw add ptr %0, i32 1 seq_cst, align 4",
		},
		{
			name: "cmpxchg",
			body: "  %1 = cmpxchg ptr %0, i32 0, i32 1 syncscope(\"singlethread\") seq_cst seq_cst, align 4",
			want: "  %1 = cmpxchg ptr %0, i32 0, i32 1 seq_cst seq_cst, align 4",
		},
		{
			name: "atomic load",
			body: "  %1 = load atomic i32, ptr %0 syncscope(\"singlethread\") seq_cst, align 4",
			want: "  %1 = load atomic i32, ptr %0 seq_cst, align 4",
		},
		{
			name: "atomic store",
			body: "  store atomic i32 1, ptr %0 syncscope(\"singlethread\") seq_cst, align 4",
			want: "  store atomic i32 1, ptr %0 seq_cst, align 4",
		},
		{
			name: "fence",
			body: "  fence syncscope(\"singlethread\") seq_cst",
			want: "  fence seq_cst",
		},
		{
			name: "system scope is left alone",
			body: "  %1 = atomicrmw add ptr %0, i32 1 seq_cst, align 4",
			want: "  %1 = atomicrmw add ptr %0, i32 1 seq_cst, align 4",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f(ptr %0) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			systemScopeAtomicsModule(m)
			if out := ir.Serialize(m); !strings.Contains(out, tt.want+"\n") {
				t.Errorf("output does not contain %q:\n%s", tt.want, out)
			}
		})
	}
}

func TestLowerAtomicLoadsStoresModule(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "sync/atomic load",
			body: "  %1 = load atomic i32, ptr %0 seq_cst, align 4, !dbg !7",
			want: "  %1 = load volatile i32, ptr %0, align 4, !dbg !7",
		},
		{
			name: "sync/atomic store",
			body: "  store atomic i64 %v, ptr %0 seq_cst, align 8",
			want: "  store volatile i64 %v, ptr %0, align 8",
		},
		{
			name: "acquire load with a sync scope",
			body: "  %1 = load atomic i64, ptr %0 syncscope(\"singlethread\") acquire, align 8",
			want: "  %1 = load volatile i64, ptr %0, align 8",
		},
		{
			name: "volatile atomic store",
			body: "  store atomic volatile i32 1, ptr %0 release, align 4",
			want: "  store volatile i32 1, ptr %0, align 4",
		},
		{
			name: "plain load is left alone",
			body: "  %1 = load i32, ptr %0, align 4",
			want: "  %1 = load i32, ptr %0, align 4",
		},
		{
			name: "atomicrmw is left alone",
			body: "  %1 = atomicrmw add ptr %0, i32 1 seq_cst, align 4",
			want: "  %1 = atomicrmw add ptr %0, i32 1 seq_cst, align 4",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f(ptr %0, i64 %v) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			lowerAtomicLoadsStoresModule(m)
			if out := ir.Serialize(m); !strings.Contains(out, tt.want+"\n") {
				t.Errorf("output does not contain %q:\n%s", tt.want, out)
			}
		})
	}
}

// TestLowerAtomicLoadsStoresLLC checks that llc compiles TinyGo's sync/atomic loads and stores once lowered, at the
// CPU version tinybpf uses by default; it crashes on them before.
func TestLowerAtomicLoadsStoresLLC(t *testing.T) {
	llcPath, err := exec.LookPath("llc")
	if err != nil {
		t.Skip("llc not found on PATH")
	}
	m, err := ir.Parse(`target triple = "bpf"

define i64 @f(ptr %p, ptr %q) {
entry:
  %a = load atomic i32, ptr %p seq_cst, align 4
  store atomic i32 0, ptr %p seq_cst, align 4
  %b = load atomic i64, ptr %q seq_cst, align 8
  store atomic i64 1, ptr %q seq_cst, align 8
  %c = zext i32 %a to i64
  %d = add i64 %b, %c
  ret i64 %d
}
`)
	if err != nil {
		t.Fatal(err)
	}
	lowerAtomicLoadsStoresModule(m)
	dir := t.TempDir()
	ll := filepath.Join(dir, "atomics.ll")
	if err := os.WriteFile(ll, []byte(ir.Serialize(m)), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(llcPath, "-march=bpf", "-mcpu=v3", "-filetype=obj", ll, "-o", filepath.Join(dir, "atomics.o"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("llc failed: %v\n%s", err, out)
	}
}
