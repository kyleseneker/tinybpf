package transformtest

import (
	"os"
	"strings"
	"testing"
)

func TestKitchenSink(t *testing.T) {
	tests := []struct {
		want string
	}{
		{`!DISubprogram(name: "bpf_task_from_pid"`},
		{`!DISubprogram(name: "bpf_task_release"`},
	}
	ir, err := os.ReadFile(KitchenSink(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if !strings.Contains(string(ir), tt.want) {
				t.Errorf("the kitchen sink's IR lacks %q", tt.want)
			}
		})
	}
}

func TestKitchenSinkArch(t *testing.T) {
	tests := []struct {
		name string
	}{
		{"the fixture's"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if arch := KitchenSinkArch(t); arch != "amd64" && arch != "arm64" {
				t.Errorf("KitchenSinkArch = %q, want amd64 or arm64", arch)
			}
		})
	}
}

func TestTripleArch(t *testing.T) {
	tests := []struct {
		ir      string
		want    string
		wantErr bool
	}{
		{`target triple = "x86_64-unknown-linux-musleabihf"`, "amd64", false},
		{`target triple = "aarch64-unknown-linux-musleabihf"`, "arm64", false},
		{`target triple = "riscv64-unknown-linux"`, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.ir, func(t *testing.T) {
			got, err := tripleArch(tt.ir)
			if got != tt.want || (err != nil) != tt.wantErr {
				t.Errorf("tripleArch = %q, %v; want %q, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}
