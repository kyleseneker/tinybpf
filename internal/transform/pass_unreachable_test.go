package transform

import (
	"bytes"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestRewriteUnreachableModule(t *testing.T) {
	const replaced = "replaced 1 unreachable terminator(s)"
	tests := []struct {
		name       string
		retType    string
		section    string
		body       string
		wantRet    string
		wantNoTrap bool
		wantDiag   string
		wantErr    string
	}{
		{name: "void return replaces unreachable", retType: "void", body: "entry:\n  unreachable", wantRet: "ret void", wantDiag: replaced},
		{name: "i32 return replaces unreachable", retType: "i32", body: "entry:\n  unreachable", wantRet: "ret i32 zeroinitializer", wantDiag: replaced},
		{name: "ptr return replaces unreachable", retType: "ptr", body: "entry:\n  unreachable", wantRet: "ret ptr zeroinitializer", wantDiag: replaced},
		{name: "aggregate return replaces unreachable", retType: "{ i32, i1 }", body: "entry:\n  unreachable", wantRet: "ret { i32, i1 } zeroinitializer", wantDiag: replaced},
		{name: "named struct return replaces unreachable", retType: "%main.event", body: "entry:\n  unreachable", wantRet: "ret %main.event zeroinitializer", wantDiag: replaced},
		{name: "no unreachable is no-op", retType: "i32", body: "entry:\n  ret i32 0"},
		{
			name:       "strips llvm.trap call",
			retType:    "i32",
			body:       "entry:\n  tail call void @llvm.trap()\n  unreachable",
			wantRet:    "ret i32 zeroinitializer",
			wantNoTrap: true,
			wantDiag:   "replaced 2 unreachable terminator(s)",
		},
		{
			name:     "panic path in a program returns 0",
			retType:  "i32",
			section:  "xdp",
			body:     "entry:\n  call void @tinybpf.panic(), !dbg !5\n  unreachable",
			wantRet:  "ret i32 zeroinitializer",
			wantDiag: "1 panic path(s) end their program with a return of 0",
		},
		{
			name:    "panic path left in a subprogram",
			retType: "i32",
			section: ".text",
			body:    "entry:\n  call void @tinybpf.panic()\n  unreachable",
			wantErr: "function test_fn can panic, but it is not inlined into a program",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			section := ""
			if tt.section != "" {
				section = ` section "` + tt.section + `"`
			}
			m, err := ir.Parse("declare void @llvm.trap()\n" + panicDeclare + "\n\ndefine " + tt.retType +
				" @test_fn()" + section + " {\n" + tt.body + "\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			fn := m.Functions[0]
			var buf bytes.Buffer
			err = rewriteUnreachableModule(m, &buf)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := buf.String(); tt.wantDiag == "" && got != "" || !strings.Contains(got, tt.wantDiag) {
				t.Errorf("diagnostic = %q, want %q", got, tt.wantDiag)
			}
			assertUnreachableRewritten(t, fn, tt.wantRet, tt.wantNoTrap)
		})
	}
}

// assertUnreachableRewritten checks that fn holds wantRet and, if wantNoTrap, no llvm.trap call.
func assertUnreachableRewritten(t *testing.T, fn *ir.Function, wantRet string, wantNoTrap bool) {
	t.Helper()
	if wantRet != "" && !blockContainsRaw(fn, wantRet) {
		t.Errorf("expected instruction %q in function body", wantRet)
	}
	if wantNoTrap && blockContainsTrap(fn) {
		t.Error("llvm.trap call survived")
	}
}

func blockContainsRaw(fn *ir.Function, want string) bool {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.String() == want {
				return true
			}
		}
	}
	return false
}

func blockContainsTrap(fn *ir.Function) bool {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.CalleeName() == "llvm.trap" {
				return true
			}
		}
	}
	return false
}

func TestDefaultRet(t *testing.T) {
	tests := []struct {
		retType string
		want    string
	}{
		{"", "ret void"},
		{"void", "ret void"},
		{"i32", "ret i32 zeroinitializer"},
		{"{ ptr, i64 }", "ret { ptr, i64 } zeroinitializer"},
	}
	for _, tt := range tests {
		t.Run(tt.retType, func(t *testing.T) {
			if got := defaultRet(tt.retType); got.String() != tt.want {
				t.Errorf("defaultRet(%q) = %q, want %q", tt.retType, got.String(), tt.want)
			}
		})
	}
}
