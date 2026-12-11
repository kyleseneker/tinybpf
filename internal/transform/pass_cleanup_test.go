package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCleanupModule(t *testing.T) {
	m, err := ir.Parse(`@used = internal global i32 1
@unused = internal global i32 2
@"main$string" = internal unnamed_addr constant [2 x i8] c"hi"
@events = global i32 0, section ".maps"

; Function Attrs: nounwind
declare i64 @main.bpfMapLookupElem(ptr, ptr, ptr) #1

declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)

define i32 @prog(ptr %ctx) #0 section "xdp" {
entry:
  %v = load i32, ptr @used, align 4
  call void @llvm.memset.p0.i64(ptr %ctx, i8 0, i64 4, i1 false)
  ret i32 %v
}

define internal i32 @main.dead(ptr %context) #1 section ".text" {
entry:
  ret i32 0
}

attributes #0 = { nounwind }
attributes #1 = { noinline }
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanupModule(m, testOpt(t)); err != nil {
		t.Fatal(err)
	}
	out := ir.Serialize(m)
	for _, want := range []string{"@used = internal global i32 1", "@events = global i32 0", "declare void @llvm.memset.p0.i64", "define i32 @prog"} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
	for _, absent := range []string{"@unused", "main$string", "bpfMapLookupElem", "@main.dead", "noinline"} {
		if strings.Contains(out, absent) {
			t.Errorf("output contains %q:\n%s", absent, out)
		}
	}
}
