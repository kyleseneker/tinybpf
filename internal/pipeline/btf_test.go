package pipeline

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/object"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestKfuncBTF(t *testing.T) {
	f, err := object.Read(llvmtest.Object(t, testutil.KfuncIR("/src")))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		kernel     func(t *testing.T) (*btf.Spec, error) // the kernel's BTF, as loadKernelSpec returns it
		wantKfunc  bool                                  // the BTF kfuncBTF returns declares the kfunc
		wantStdout string                                // a substring of the verbose log
		wantStderr string
		wantErr    string
	}{
		{
			name: "the kernel's BTF has the kfunc",
			kernel: func(t *testing.T) (*btf.Spec, error) {
				t.Helper()
				return testutil.KfuncKernel(t), nil
			},
			wantKfunc:  true,
			wantStdout: "[btf] injected 1 kfunc FUNC entries from kernel BTF (bpf_task_release)",
		},
		{
			name: "the kernel's BTF lacks the kfunc",
			kernel: func(t *testing.T) (*btf.Spec, error) {
				t.Helper()
				return testutil.BTFSpec(t, &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}), nil
			},
			wantErr: `kfunc "bpf_task_release" not found in kernel BTF`,
		},
		{
			name:   "no kernel BTF",
			kernel: func(*testing.T) (*btf.Spec, error) { return nil, errors.New("no vmlinux") },
			wantStderr: "warning: the object calls kfuncs (bpf_task_release) but has no BTF for them, which loaders " +
				"need: this machine has no kernel BTF (no vmlinux)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, specErr := tt.kernel(t)
			load := loadKernelSpec
			loadKernelSpec = func() (*btf.Spec, error) { return spec, specErr }
			t.Cleanup(func() { loadKernelSpec = load })
			var stdout, stderr bytes.Buffer
			rc := &runContext{ctx: context.Background(), cfg: Config{Stdout: &stdout, Stderr: &stderr, Verbose: true}}
			raw, err := rc.kfuncBTF(f)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("kfuncBTF error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) || !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stdout = %q, stderr = %q; want %q and %q in them", stdout.String(), stderr.String(),
					tt.wantStdout, tt.wantStderr)
			}
			if !tt.wantKfunc {
				if raw != nil {
					t.Errorf("kfuncBTF = %d bytes, want none", len(raw))
				}
				return
			}
			got, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			var fn *btf.Func
			if err := got.TypeByName("bpf_task_release", &fn); err != nil {
				t.Errorf("the BTF kfuncBTF returns has no FUNC bpf_task_release: %v", err)
			}
		})
	}
}
