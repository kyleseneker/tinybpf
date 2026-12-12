package llvmtest

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

func TestTools(t *testing.T) {
	tools := Tools(t)
	tests := []struct {
		name string
		path string
	}{
		{"llvm-link", tools.LLVMLink},
		{"opt", tools.Opt},
		{"llc", tools.LLC},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if filepath.Base(tt.path) != tt.name {
				t.Errorf("%s = %q", tt.name, tt.path)
			}
		})
	}
}

func TestTool(t *testing.T) {
	tests := []struct {
		name string
	}{
		{"llvm-objcopy"},
		{"llc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Tool(t, tt.name); filepath.Dir(got) != filepath.Dir(Tools(t).LLC) {
				t.Errorf("Tool(%q) = %q, want it beside llc, %q", tt.name, got, Tools(t).LLC)
			}
		})
	}
}

func TestObject(t *testing.T) {
	const prog = "define i32 @prog(ptr %ctx) section \"xdp\" {\n  ret i32 2\n}\n"
	tests := []struct {
		name      string
		ir        string
		llcArgs   []string
		program   string
		want      ebpf.ProgramType
		wantOrder binary.ByteOrder
	}{
		{name: "a program", ir: prog, program: "prog", want: ebpf.XDP, wantOrder: binary.LittleEndian},
		{name: "a big-endian program", ir: prog, llcArgs: []string{"-march=bpfeb"}, program: "prog", want: ebpf.XDP,
			wantOrder: binary.BigEndian},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := ebpf.LoadCollectionSpec(Object(t, tt.ir, tt.llcArgs...))
			if err != nil {
				t.Fatal(err)
			}
			if p := spec.Programs[tt.program]; p == nil || p.Type != tt.want {
				t.Fatalf("program %s = %+v, want type %v", tt.program, p, tt.want)
			}
			if spec.ByteOrder != tt.wantOrder {
				t.Errorf("byte order = %v, want %v", spec.ByteOrder, tt.wantOrder)
			}
		})
	}
}

func TestOpt(t *testing.T) {
	const fn = "define i32 @f() {\n  %a = add i32 1, 2\n  ret i32 %a\n}\n"
	tests := []struct {
		name    string
		args    []string
		want    string
		notWant string
	}{
		{name: "verify keeps the IR", args: []string{"-passes=verify"}, want: "%a = add i32 1, 2"},
		{name: "instcombine folds the add", args: []string{"-passes=instcombine"}, want: "ret i32 3", notWant: "add i32"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Opt(t, fn, tt.args...)
			if !strings.Contains(got, tt.want) || (tt.notWant != "" && strings.Contains(got, tt.notWant)) {
				t.Errorf("Opt(%v) =\n%s\nwant %q, and not %q", tt.args, got, tt.want, tt.notWant)
			}
		})
	}
}
