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
		{name: "i32 return replaces unreachable", retType: "i32", body: "entry:\n  unreachable", wantRet: "ret i32 0", wantDiag: replaced},
		{name: "ptr return replaces unreachable", retType: "ptr", body: "entry:\n  unreachable", wantRet: "ret ptr null", wantDiag: replaced},
		{name: "aggregate return replaces unreachable", retType: "{ i32, i1 }", body: "entry:\n  unreachable", wantRet: "ret { i32, i1 } zeroinitializer", wantDiag: replaced},
		{name: "named struct return replaces unreachable", retType: "%main.event", body: "entry:\n  unreachable", wantRet: "ret %main.event zeroinitializer", wantDiag: replaced},
		{name: "no unreachable is no-op", retType: "i32", body: "entry:\n  ret i32 0"},
		{
			name:       "strips llvm.trap call",
			retType:    "i32",
			body:       "entry:\n  tail call void @llvm.trap()\n  unreachable",
			wantRet:    "ret i32 0",
			wantNoTrap: true,
			wantDiag:   "replaced 2 unreachable terminator(s)",
		},
		{
			name:     "panic path in a program returns 0",
			retType:  "i32",
			section:  "xdp",
			body:     "entry:\n  call void @tinybpf.panic(), !dbg !5\n  unreachable",
			wantRet:  "ret i32 0",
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
			fn := &ir.Function{
				Name:    "test_fn",
				RetType: tt.retType,
				Section: tt.section,
				Raw:     "define " + tt.retType + " @test_fn() {",
				BodyRaw: strings.Split(tt.body, "\n"),
			}
			trapDecl := &ir.Declare{Name: "llvm.trap", Raw: "declare void @llvm.trap()"}
			panicDecl := &ir.Declare{Name: panicCallee, Raw: panicDeclare}
			m := &ir.Module{
				Functions: []*ir.Function{fn},
				Entries: []ir.TopLevelEntry{
					{Kind: ir.TopDeclare, Declare: trapDecl, Raw: trapDecl.Raw},
					{Kind: ir.TopDeclare, Declare: panicDecl, Raw: panicDecl.Raw},
					{Kind: ir.TopFunction, Function: fn, Raw: fn.Raw},
				},
			}
			var buf bytes.Buffer
			err := rewriteUnreachableModule(m, &buf)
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
			assertUnreachableRewritten(t, m, fn, tt.wantRet, tt.wantNoTrap)
		})
	}
}

// assertUnreachableRewritten checks that fn holds wantRet and, if wantNoTrap, no llvm.trap call, and that m no
// longer declares panicCallee.
func assertUnreachableRewritten(t *testing.T, m *ir.Module, fn *ir.Function, wantRet string, wantNoTrap bool) {
	t.Helper()
	ir.EnsureBlocks(fn)
	if wantRet != "" && !blockContainsRaw(fn, wantRet) {
		t.Errorf("expected instruction %q in function body", wantRet)
	}
	if wantNoTrap && blockContainsTrap(fn) {
		t.Error("llvm.trap call survived")
	}
	for _, e := range m.Entries {
		if e.Kind == ir.TopDeclare && !e.Removed && e.Declare.Name == panicCallee {
			t.Error("the panic declaration survived")
		}
	}
}

func blockContainsRaw(fn *ir.Function, want string) bool {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if strings.TrimSpace(inst.Raw) == want {
				return true
			}
		}
	}
	return false
}

func blockContainsTrap(fn *ir.Function) bool {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if isTrapCall(inst) {
				return true
			}
		}
	}
	return false
}
