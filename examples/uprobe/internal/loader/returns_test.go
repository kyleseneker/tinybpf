package loader

import (
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestFindReturns(t *testing.T) {
	tests := []struct {
		name    string
		code    []byte
		machine elf.Machine
		want    []uint64
		wantErr bool
	}{
		{
			name:    "amd64 add then ret",
			code:    []byte{0x48, 0x01, 0xd8, 0xc3},
			machine: elf.EM_X86_64,
			want:    []uint64{3},
		},
		{
			name:    "amd64 ret byte inside an immediate is not a return",
			code:    []byte{0x48, 0xc7, 0xc0, 0xc3, 0x00, 0x00, 0x00, 0xc3},
			machine: elf.EM_X86_64,
			want:    []uint64{7},
		},
		{
			name:    "amd64 two returns",
			code:    []byte{0x48, 0x85, 0xc0, 0x74, 0x01, 0xc3, 0x31, 0xc0, 0xc3},
			machine: elf.EM_X86_64,
			want:    []uint64{5, 8},
		},
		{
			name:    "arm64 sub then ret",
			code:    []byte{0x00, 0x00, 0x01, 0xcb, 0xc0, 0x03, 0x5f, 0xd6},
			machine: elf.EM_AARCH64,
			want:    []uint64{4},
		},
		{
			name:    "unsupported machine",
			code:    []byte{0x00},
			machine: elf.EM_RISCV,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := findReturns(tt.code, tt.machine)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("findReturns() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestReturnOffsetsOfUprobeCommand(t *testing.T) {
	tests := []struct {
		arch string
	}{
		{"amd64"},
		{"arm64"},
	}
	for _, tt := range tests {
		t.Run(tt.arch, func(t *testing.T) {
			exe := filepath.Join(t.TempDir(), "uprobe")
			cmd := exec.Command("go", "build", "-o", exe, "../../cmd/uprobe")
			cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+tt.arch, "CGO_ENABLED=0")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("build uprobe command: %v\n%s", err, out)
			}
			for _, symbol := range []string{addSymbol, subSymbol} {
				offsets, err := returnOffsets(exe, symbol)
				if err != nil {
					t.Fatal(err)
				}
				if len(offsets) == 0 {
					t.Fatalf("%s: no return instructions found", symbol)
				}
			}
			if _, err := returnOffsets(exe, "main.noSuchFunction"); err == nil {
				t.Fatal("expected an error for a missing symbol")
			}
		})
	}
}
