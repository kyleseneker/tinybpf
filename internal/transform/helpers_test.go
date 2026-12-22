package transform

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestSnakeToCamel(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"bpf_map_lookup_elem", "bpfMapLookupElem"},
		{"bpf_get_current_pid_tgid", "bpfGetCurrentPidTgid"},
		{"bpf_l3_csum_replace", "bpfL3CsumReplace"},
		{"bpf_skc_to_tcp6_sock", "bpfSkcToTcp6Sock"},
		{"bpf_tcp_raw_gen_syncookie_ipv4", "bpfTcpRawGenSyncookieIpv4"},
		{"bpf_jiffies64", "bpfJiffies64"},
		{"bpf_d_path", "bpfDPath"},
		{"bpf_redirect", "bpfRedirect"},
		{"bpf_bind", "bpfBind"},
		{"bpf_loop", "bpfLoop"},
		{"trailing_", "trailing"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := snakeToCamel(tt.in); got != tt.want {
				t.Errorf("snakeToCamel(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestHelperGoName(t *testing.T) {
	tests := []struct {
		id   int
		want string
	}{
		{1, "bpfMapLookupElem"},
		{14, "bpfGetCurrentPidTgid"},
		{15, "bpfGetCurrentUidGid"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := helperGoName(tt.id); got != tt.want {
				t.Errorf("helperGoName(%d) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

func TestHelperCallee(t *testing.T) {
	tests := []struct {
		id   int64
		want string
	}{
		{1, "inttoptr (i64 1 to ptr)"},
		{211, "inttoptr (i64 211 to ptr)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := helperCallee(tt.id); got != tt.want {
				t.Errorf("helperCallee(%d) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

func TestCalleeHelperID(t *testing.T) {
	tests := []struct {
		callee string
		want   int64
		wantOK bool
	}{
		{"inttoptr (i64 1 to ptr)", 1, true},
		{"inttoptr (i64 211 to ptr)", 211, true},
		{"main.bpfMapLookupElem", 0, false},
		{"%fp", 0, false},
		{"inttoptr (i64 -1 to ptr)", 0, false},
		{"inttoptr (i64 +1 to ptr)", 0, false},
		{"inttoptr (i64 %x to ptr)", 0, false},
		{"inttoptr (i32 1 to ptr)", 0, false},
		{"inttoptr (i64 1 to ptr) ", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.callee, func(t *testing.T) {
			if got, ok := calleeHelperID(tt.callee); ok != tt.wantOK || (ok && got != tt.want) {
				t.Errorf("calleeHelperID(%q) = %d, %v, want %d, %v", tt.callee, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

// bpfPackageHelpers parses the bpf package's helpers.go, and returns the helpers it declares, by their helperKey, each
// with its result's type: the type's name for one named result, and "" otherwise.
func bpfPackageHelpers(t *testing.T) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "../../bpf/helpers.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	helpers := make(map[string]string)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		result := ""
		if r := fn.Type.Results; r != nil && len(r.List) == 1 {
			if id, ok := r.List[0].Type.(*ast.Ident); ok {
				result = id.Name
			}
		}
		helpers[helperKey("bpf"+fn.Name.Name)] = result
	}
	return helpers
}

func TestEachHelperCall(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []int64
	}{
		{"helpers", "  %k = alloca i32, align 4\n  %0 = call i64 inttoptr (i64 5 to ptr)()\n" +
			"  %1 = call ptr inttoptr (i64 1 to ptr)(ptr @counts, ptr %k)", []int64{5, 1}},
		{"other calls and instructions", "  %0 = call i64 @main.f(ptr @counts)\n  %1 = load i64, ptr %p, align 8", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := valuesFunc(t, tt.body)
			var got []int64
			eachHelperCall(m, func(id int64, inst *ir.Instruction, defs map[string]*ir.Instruction) {
				got = append(got, id)
				if defs[inst.SSAName] != inst {
					t.Errorf("helper %d: defs does not have its call, %s", id, inst.SSAName)
				}
			})
			if !slices.Equal(got, tt.want) {
				t.Errorf("eachHelperCall() found %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEachCall(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"calls, but no other instructions", "  %k = alloca i32, align 4\n  %0 = call i64 inttoptr (i64 5 to ptr)()\n" +
			"  %1 = call i64 @main.f(ptr %k)\n  %2 = load i64, ptr %p, align 8", []string{"%0", "%1"}},
		{"no calls", "  %0 = load i64, ptr %p, align 8", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := valuesFunc(t, tt.body)
			var got []string
			eachCall(m, func(inst *ir.Instruction, defs map[string]*ir.Instruction) {
				got = append(got, inst.SSAName)
				if defs[inst.SSAName] != inst {
					t.Errorf("defs does not have the call %s", inst.SSAName)
				}
			})
			if !slices.Equal(got, tt.want) {
				t.Errorf("eachCall() found %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBPFPackageMatchesHelperTable(t *testing.T) {
	declared := bpfPackageHelpers(t)
	for id, name := range bpfHelperNames {
		if _, ok := declared[helperKey(helperGoName(id))]; name != "" && !ok {
			t.Errorf("helper %d (bpf_%s) has no declaration in bpf/helpers.go; run go generate in internal/transform", id, name)
		}
	}
	if len(declared) != len(helperIDs) {
		t.Errorf("bpf/helpers.go declares %d helpers, the table has %d", len(declared), len(helperIDs))
	}
}
