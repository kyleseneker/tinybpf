package symbolize

import (
	"os/exec"
	"testing"
)

// TestSymbolizerUser runs on Linux alone, as the symbolizer does: it reads the kernel's and the processes' symbols from
// /proc, and runs the burn command, which is built for Linux.
func TestSymbolizerUser(t *testing.T) {
	exe := buildBurn(t)
	burnCPU := symbolValue(t, exe, "main.burnCPU")
	burn := exec.Command(exe, "-for", "1m")
	if err := burn.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = burn.Process.Kill()
		_ = burn.Wait()
	})
	pid := burn.Process.Pid
	tests := []struct {
		name   string
		cached *Process // the process as read before, or nil if it was never sampled
	}{
		{name: "first sample of the process"},
		{name: "mappings read before the process ran this program, as between fork and exec", cached: &Process{pid: pid}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New()
			if err != nil {
				t.Fatal(err)
			}
			if tt.cached != nil {
				tt.cached.files = s.files
				s.procs[pid] = tt.cached
			}
			// burn is a static, position-dependent executable, so burnCPU runs at its ELF address.
			sym, ok := s.User(pid, burnCPU+8)
			if !ok || sym.Name != "main.burnCPU" {
				t.Errorf("User(%#x) = %q, %v; want main.burnCPU", burnCPU+8, sym.Name, ok)
			}
		})
	}
}
