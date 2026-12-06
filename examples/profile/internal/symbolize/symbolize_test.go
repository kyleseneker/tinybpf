package symbolize

import (
	"debug/dwarf"
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLookup(t *testing.T) {
	syms := []symbol{{addr: 0x1000, size: 0x10, name: "a"}, {addr: 0x2000, name: "b"}}
	for _, tt := range []struct {
		addr uint64
		want string
	}{
		{0x0fff, ""}, {0x1000, "a"}, {0x100f, "a"}, {0x1010, ""}, {0x2000, "b"}, {0x9000, "b"},
	} {
		s, ok := lookup(syms, tt.addr)
		if got := map[bool]string{true: s.name, false: ""}[ok]; got != tt.want {
			t.Errorf("lookup(%#x) = %q, want %q", tt.addr, got, tt.want)
		}
	}
}

func TestSymbolize(t *testing.T) {
	exe := buildBurn(t)
	ef, err := openELF(exe)
	if err != nil {
		t.Fatal(err)
	}
	burnCPU := symbolValue(t, exe, "main.burnCPU")
	inlinedPC, inlinedName := firstInlinedCall(t, ef)
	tests := []struct {
		name  string
		vaddr uint64
		check func(t *testing.T, s Symbol)
	}{
		{
			name:  "function, offset, and source line",
			vaddr: burnCPU + 8,
			check: func(t *testing.T, s Symbol) {
				t.Helper()
				if s.Name != "main.burnCPU" || s.Offset != 8 {
					t.Errorf("got %s+%#x, want main.burnCPU+0x8", s.Name, s.Offset)
				}
				if !strings.HasSuffix(s.File, "cmd/burn/main.go") || s.Line == 0 {
					t.Errorf("source line = %s:%d, want cmd/burn/main.go", s.File, s.Line)
				}
			},
		},
		{
			name:  "inlined call",
			vaddr: inlinedPC,
			check: func(t *testing.T, s Symbol) {
				t.Helper()
				for _, in := range s.Inlined {
					if in.Name == inlinedName {
						if s.File == "" || s.Line == 0 || in.File == "" || in.Line == 0 {
							t.Errorf("missing source lines: %+v", s)
						}
						return
					}
				}
				t.Errorf("got %+v; want %s among the inlined functions", s, inlinedName)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, ok := ef.symbolize(fileOffset(t, ef, tt.vaddr))
			if !ok {
				t.Fatalf("no symbol at %#x", tt.vaddr)
			}
			tt.check(t, s)
		})
	}
}

func TestSymbolizerUser(t *testing.T) {
	if _, err := os.Stat("/proc/self/maps"); err != nil {
		t.Skip("needs /proc")
	}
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
				t.Skip(err)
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

// firstInlinedCall returns the start address and function name of the first inlined call in the file's DWARF.
func firstInlinedCall(t *testing.T, ef *elfFile) (uint64, string) {
	t.Helper()
	r := ef.dwarf.Reader()
	for {
		e, err := r.Next()
		if err != nil || e == nil {
			t.Fatal("no inlined call in the DWARF data")
		}
		if e.Tag != dwarf.TagInlinedSubroutine {
			continue
		}
		ranges, err := ef.dwarf.Ranges(e)
		if err == nil && len(ranges) > 0 {
			return ranges[0][0], ef.originName(e)
		}
	}
}

// buildBurn cross-compiles the burn command for Linux and returns its path.
func buildBurn(t *testing.T) string {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("needs the go tool to build the burn command")
	}
	exe := filepath.Join(t.TempDir(), "burn")
	cmd := exec.Command(goTool, "build", "-o", exe, "../../cmd/burn")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build burn command: %v\n%s", err, out)
	}
	return exe
}

// symbolValue returns the address of the named symbol in the ELF file at path.
func symbolValue(t *testing.T, path, name string) uint64 {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range syms {
		if s.Name == name {
			return s.Value
		}
	}
	t.Fatalf("%s not found", name)
	return 0
}

// fileOffset returns the file offset that a loaded segment maps to vaddr, as a mapped address translates to.
func fileOffset(t *testing.T, ef *elfFile, vaddr uint64) uint64 {
	t.Helper()
	for _, p := range ef.progs {
		if vaddr >= p.Vaddr && vaddr < p.Vaddr+p.Filesz {
			return vaddr - p.Vaddr + p.Off
		}
	}
	t.Fatalf("no segment maps %#x", vaddr)
	return 0
}
