package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestSymbolPackage(t *testing.T) {
	tests := []struct {
		name     string
		wantPkg  string
		wantData bool
	}{
		{"main.count", "main", false},
		{"(*main.rect).grow", "main", false},
		{"(main.rect).area", "main", false},
		{"main.prog$1", "main", false},
		{"main$string", "main", true},
		{"main$alloc.1", "main", true},
		{"runtime$pack.50", "runtime", true},
		{"runtime.alloc", "runtime", false},
		{"runtime/interrupt.In", "runtime/interrupt", false},
		{"(runtime.plainError).Error$invoke", "runtime", false},
		{"runtime.maximumFloat[basic:float32,basic:int32]", "runtime", false},
		{"github.com/kyleseneker/tinybpf/bpf.Printk", "github.com/kyleseneker/tinybpf/bpf", false},
		{"(*github.com/kyleseneker/tinybpf/bpf.Map[K, V]).Lookup[basic:uint32,named:main.stat]",
			"github.com/kyleseneker/tinybpf/bpf", false},
		{"reflect/types.type:named:github.com/a/b.T", "reflect/types", false},
		{"interface:{Error:func:{}{basic:string}}.Error$invoke", "", false},
		{"llvm.memset.p0.i64", "", false},
		{"tinygo_signal_handler", "", false},
		{"handle_connect", "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if pkg, data := symbolPackage(tt.name); pkg != tt.wantPkg || data != tt.wantData {
				t.Errorf("symbolPackage(%q) = %q, %v, want %q, %v", tt.name, pkg, data, tt.wantPkg, tt.wantData)
			}
		})
	}
}

func TestIsLLVMName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"llvm.memset.p0.i64", true},
		{"llvm.used", true},
		{"main.llvm", false},
		{"llvmx", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isLLVMName(tt.name); got != tt.want {
				t.Errorf("isLLVMName(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestIsRuntimeSymbol(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"main", true},
		{"__dynamic_loader", true},
		{"tinygo_signal_handler", true},
		{"runtime.runMain", true},
		{"runtime$string.43", true},
		{"(runtime.plainError).Error", true},
		{"runtime/interrupt.In", true},
		{"internal/task.start", true},
		{"internal/task.state", true},
		{"internal/bytealg.IndexByte", false},
		{"internal/stringslite.HasPrefix", false},
		{"runtimeish.f", false},
		{"reflect.typemap", false},
		{"llvm.used", false},
		{"main.events", false},
		{"my_program", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isRuntimeSymbol(tt.name); got != tt.want {
				t.Errorf("isRuntimeSymbol(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestIsRuntimeFuncInModule(t *testing.T) {
	src := `define double @fminimum(double %x, double %y) local_unnamed_addr #4 !dbg !1 {
  ret double %x
}
define noundef i32 @handle_connect(ptr %ctx) local_unnamed_addr #5 !dbg !2 {
  ret i32 0
}
define i32 @nodebug(ptr %ctx) {
  ret i32 0
}
!1 = distinct !DISubprogram(name: "runtime.fminimum", linkageName: "fminimum", spFlags: DISPFlagDefinition)
!2 = distinct !DISubprogram(name: "main.handle_connect", linkageName: "handle_connect", spFlags: DISPFlagDefinition)
`
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"fminimum": true, "handle_connect": false, "nodebug": false}
	for _, fn := range m.Functions {
		if got := isRuntimeFuncInModule(m, fn); got != want[fn.Name] {
			t.Errorf("isRuntimeFuncInModule(%s) = %v, want %v", fn.Name, got, want[fn.Name])
		}
	}
}

func TestIsStringComparison(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"runtime.stringEqual", true},
		{"runtime.stringLess", true},
		{"runtime.stringConcat", false},
		{"main.stringEqual", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isStringComparison(tt.name); got != tt.want {
				t.Errorf("isStringComparison(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestTinyGoDataKind(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"main$string", "string"},
		{"main$string.3", "string"},
		{"main$alloc.1", "alloc"},
		{"runtime$pack.46", "pack"},
		{"main.$string", ""},
		{"main.count", ""},
		{"main.prog$1", ""},
		{"count", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tinyGoDataKind(tt.name); got != tt.want {
				t.Errorf("tinyGoDataKind(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}
func TestIsMainVariable(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"main.count", true},
		{"main$string", false},
		{"example.com/pkg.count", false},
		{"mainx.count", false},
		{"count", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isMainVariable(tt.name); got != tt.want {
				t.Errorf("isMainVariable(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestIsUserFunc(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"prog", true},
		{"main.helper", true},
		{"(main.rect).area", true},
		{"(*main.rect).grow", true},
		{"main.prog$1", true},
		{"fmt.Sprintf", false},
		{"(*fmt.pp).doPrintf", false},
		{"github.com/kyleseneker/tinybpf/bpf.Printk", false},
		{"internal/stringslite.HasPrefix", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isUserFunc(tt.name); got != tt.want {
				t.Errorf("isUserFunc(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestIsGeneratedFunc(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"interface:{main.area:func:{}{basic:uint64}}.area$invoke", true},
		{"(main.sq).area$invoke", true},
		{"(main.sq).area$bound", true},
		{"main.helper$thunk", true},
		{"fmt.Sprintf", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isGeneratedFunc(tt.name); got != tt.want {
				t.Errorf("isGeneratedFunc(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestGoVarName(t *testing.T) {
	tests := []struct {
		sym  string
		want string
	}{
		{"main.count", "count"},
		{"example.com/pkg.count", "pkg.count"},
		{"github.com/a/b/c.v", "c.v"},
	}
	for _, tt := range tests {
		t.Run(tt.sym, func(t *testing.T) {
			if got := goVarName(tt.sym); got != tt.want {
				t.Errorf("goVarName(%q) = %q, want %q", tt.sym, got, tt.want)
			}
		})
	}
}

func TestGoName(t *testing.T) {
	tests := []struct {
		sym  string
		want string
	}{
		{"main.events", "events"},
		{"example.com/sub/counts.Counts", "Counts"},
		{"example.com/sub/v2.Counts", "Counts"},
		{"events", "events"},
		{"main.", ""},
	}
	for _, tt := range tests {
		t.Run(tt.sym, func(t *testing.T) {
			if got := goName(tt.sym); got != tt.want {
				t.Errorf("goName(%q) = %q, want %q", tt.sym, got, tt.want)
			}
		})
	}
}

func TestIsCoreTypeName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"main.bpfCoreTaskStruct", true},
		{"main.bpfCoreTaskStruct___old", true},
		{"main.bpfCore__SkBuff", true},
		{"example.com/vmlinux.bpfCoreTaskStruct", true},
		{"main.mybpfCoreTaskStruct", false},
		{"github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[main.bpfCoreTaskStruct]", false},
		{"task_struct", false},
		{"main.event", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isCoreTypeName(tt.name); got != tt.want {
				t.Errorf("isCoreTypeName(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestDeclOf(t *testing.T) {
	tests := []struct {
		name       string
		wantKind   declKind
		wantGoName string
	}{
		{"llvm.memset.p0.i64", intrinsicDecl, ""},
		{"tinybpf.panic", panicDecl, ""},
		{"main.bpfMapLookupElem", helperDecl, "bpfMapLookupElem"},
		{"example.com/lib.bpfMapLookupElem", helperDecl, "bpfMapLookupElem"},
		{"github.com/kyleseneker/tinybpf/bpf.MapLookupElem", helperDecl, "bpfMapLookupElem"},
		{"github.com/kyleseneker/tinybpf/bpf.coreTypeInfo", coreDecl, "coreTypeInfo"},
		{"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists", coreDecl, "CoreFieldExists"},
		{"main.bpfKfuncBpfTaskFromPid", kfuncDecl, "bpfKfuncBpfTaskFromPid"},
		{"example.com/kfuncs.bpfKfuncBpfTaskFromPid", kfuncDecl, "bpfKfuncBpfTaskFromPid"},
		{"github.com/kyleseneker/tinybpf/bpf.bpfKfuncBpfIterNumNew", kfuncDecl, "bpfKfuncBpfIterNumNew"},
		{"main.bpfCoreFieldExists", coreDecl, "bpfCoreFieldExists"},
		{"main.helper", otherDecl, ""},
		{"runtime.bpfAlloc", otherDecl, ""},
		{"(*main.T).bpfMapLookupElem", otherDecl, ""},
		{"main.bpfLookup[basic:uint32]", otherDecl, ""},
		{"main$bpf", otherDecl, ""},
		{"example.com/fork/bpf.GetCurrentPidTgid", otherDecl, ""},
		{"bpf_task_from_pid", otherDecl, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if kind, goName := declOf(tt.name); kind != tt.wantKind || goName != tt.wantGoName {
				t.Errorf("declOf(%q) = %d, %q, want %d, %q", tt.name, kind, goName, tt.wantKind, tt.wantGoName)
			}
		})
	}
}
