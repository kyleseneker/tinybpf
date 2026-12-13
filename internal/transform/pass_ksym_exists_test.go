package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// ksymModule is a module with a kfunc, a kernel symbol, a kconfig variable, and a function that runs body.
func ksymModule(t *testing.T, body ...string) *ir.Module {
	t.Helper()
	m, err := ir.Parse(`@bpf_prog_active = external global i8, align 1
@LINUX_KERNEL_VERSION = external global i32, align 4
@main.count = internal global i32 0, align 4

define i32 @f(ptr %ctx) {
entry:
` + strings.Join(body, "\n") + `
  ret i32 0
}

declare ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)
`)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// ksymExistsCall is a call to bpf.KsymExists of type argument typ with the arguments args, whose result is named name,
// or unused if name is "".
func ksymExistsCall(name, typ, args string) string {
	if name != "" {
		name += " = "
	}
	return "  " + name + `call i1 @"github.com/kyleseneker/tinybpf/bpf.KsymExists[` + typ + `]"(` + args +
		", ptr undef), !dbg !9"
}

const (
	kfuncExists = `ptr undef, ptr @main.bpfKfuncBpfTaskFromPid`
	kfuncType   = "func:{basic:int32}{basic:unsafe.Pointer}"
)

func TestRewriteKsymExistsModule(t *testing.T) {
	tests := []struct {
		name    string
		body    []string
		want    []string
		wantErr []string
	}{
		{
			name: "a kfunc and a kernel symbol",
			body: []string{
				ksymExistsCall("%0", kfuncType, kfuncExists),
				ksymExistsCall("%1", "pointer:basic:uint8", "ptr @bpf_prog_active"),
			},
			want: []string{
				"%0 = icmp ne ptr @main.bpfKfuncBpfTaskFromPid, null, !dbg !9",
				"%1 = icmp ne ptr @bpf_prog_active, null, !dbg !9",
				"declare extern_weak ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)",
				"@bpf_prog_active = extern_weak global i8",
			},
		},
		{
			name: "a check whose result is unused",
			body: []string{ksymExistsCall("", "pointer:basic:uint8", "ptr @bpf_prog_active")},
			want: []string{"@bpf_prog_active = extern_weak global i8"},
		},
		{
			name: "each check that fails",
			body: []string{
				ksymExistsCall("%0", "pointer:basic:uint32", "ptr @LINUX_KERNEL_VERSION"),
				ksymExistsCall("%1", "pointer:basic:int32", "ptr @main.count"),
				`  store ptr @"github.com/kyleseneker/tinybpf/bpf.KsymExists[pointer:basic:uint8]", ptr %ctx, align 8`,
			},
			wantErr: []string{
				"bpf.KsymExists can't check LINUX_KERNEL_VERSION, a kconfig variable",
				"bpf.KsymExists needs a kfunc or the address of a //go:extern variable",
				"bpf.KsymExists is used other than by a call",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := ksymModule(t, tt.body...)
			err := rewriteKsymExistsModule(m)
			for _, want := range tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want one with %q", err, want)
				}
			}
			if len(tt.wantErr) == 0 && err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output has no %q:\n%s", want, out)
				}
			}
			if len(tt.wantErr) == 0 && strings.Contains(out, "call i1 @\"github.com/kyleseneker/tinybpf/bpf.KsymExists") {
				t.Errorf("output still calls bpf.KsymExists:\n%s", out)
			}
		})
	}
}

func TestIsKsymExists(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"github.com/kyleseneker/tinybpf/bpf.KsymExists[pointer:basic:uint8]", true},
		{"github.com/kyleseneker/tinybpf/bpf.ksymExists", false},
		{"main.KsymExists[pointer:basic:uint8]", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isKsymExists(tt.name); got != tt.want {
				t.Errorf("isKsymExists(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestKsymCheck(t *testing.T) {
	tests := []struct {
		name    string
		call    string
		want    string // the instruction that replaces the call; "" for none
		wantErr string
	}{
		{name: "a kfunc", call: ksymExistsCall("%0", kfuncType, kfuncExists), want: "%0 = icmp ne ptr @main.bpfKfuncBpfTaskFromPid, null, !dbg !9"},
		{name: "a kernel symbol", call: ksymExistsCall("%0", "pointer:basic:uint8", "ptr @bpf_prog_active"), want: "%0 = icmp ne ptr @bpf_prog_active, null"},
		{name: "an unused result", call: ksymExistsCall("", "pointer:basic:uint8", "ptr @bpf_prog_active")},
		{
			name:    "a kconfig variable",
			call:    ksymExistsCall("%0", "pointer:basic:uint32", "ptr @LINUX_KERNEL_VERSION"),
			wantErr: "bpf.KsymExists can't check LINUX_KERNEL_VERSION, a kconfig variable, which loaders must resolve",
		},
		{
			name:    "a variable of the program's",
			call:    ksymExistsCall("%0", "pointer:basic:int32", "ptr @main.count"),
			wantErr: "bpf.KsymExists needs a kfunc or the address of a //go:extern variable",
		},
		{
			name:    "a pointer the program computes",
			call:    ksymExistsCall("%0", "pointer:basic:uint8", "ptr %ctx"),
			wantErr: "bpf.KsymExists needs a kfunc or the address of a //go:extern variable",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := ksymModule(t, tt.call)
			got, err := ksymCheck(m, m.Functions[0].Blocks[0].Instructions[0])
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == "" {
				if got != nil {
					t.Errorf("ksymCheck() = %q, want nil", got.String())
				}
				return
			}
			if got == nil || !strings.Contains(got.String(), tt.want) {
				t.Errorf("ksymCheck() = %v, want %q", got, tt.want)
			}
		})
	}
}

func TestKsymArg(t *testing.T) {
	tests := []struct {
		name string
		args string
		want string
	}{
		{"a func value", kfuncExists, "main.bpfKfuncBpfTaskFromPid"},
		{"a pointer", "ptr @bpf_prog_active", "bpf_prog_active"},
		{"a quoted name", `ptr @"example.com/pkg.bpfKfuncBpfTaskRelease"`, "example.com/pkg.bpfKfuncBpfTaskRelease"},
		{"a computed pointer", "ptr %p", ""},
		{"two globals", "ptr @a, ptr @b", ""},
		{"a constant expression", "ptr getelementptr (i8, ptr @a, i64 1)", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst := ir.ParseInstruction(ksymExistsCall("%0", "x", tt.args))
			if got := ksymArg(inst); got != tt.want {
				t.Errorf("ksymArg() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMakeWeak(t *testing.T) {
	tests := []struct {
		name string
		sym  string
		want bool
	}{
		{"a kfunc", "main.bpfKfuncBpfTaskFromPid", true},
		{"a kernel symbol", "bpf_prog_active", true},
		{"a kconfig variable", "LINUX_KERNEL_VERSION", false},
		{"a variable of the program's", "main.count", false},
		{"a function of the program's", "f", false},
		{"no symbol", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := ksymModule(t)
			if got := makeWeak(m, tt.sym); got != tt.want {
				t.Fatalf("makeWeak(%q) = %v, want %v", tt.sym, got, tt.want)
			}
			if out := ir.Serialize(m); tt.want != strings.Contains(out, "extern_weak") {
				t.Errorf("output has extern_weak: %v, want %v:\n%s", !tt.want, tt.want, out)
			}
		})
	}
}
