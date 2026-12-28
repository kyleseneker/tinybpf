package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// panicsIR is a program and a subprogram, each with a panic path filled in by the test, plus the debug
// information that locates them.
const panicsIR = `declare void @abort() #1

define i32 @prog(ptr %ctx) #0 !dbg !10 {
entry:
  %p = call align 4 ptr @runtime.alloc(i64 8, ptr null, ptr undef)
  %isnil = icmp eq ptr %ctx, null
  br i1 %isnil, label %throw, label %ok

ok:
  %r = call i32 @main.helper(i32 1, ptr undef)
  ret i32 %r

throw:
PROG_PANIC
}

define internal i32 @main.helper(i32 %i, ptr %context) unnamed_addr #0 section ".text" !dbg !20 {
entry:
  %ok = icmp ult i32 %i, 4
  br i1 %ok, label %in, label %out

in:
  ret i32 %i

out:
HELPER_PANIC
}

attributes #0 = { nounwind }
attributes #1 = { noreturn }

!1 = !DIFile(filename: "probe.go", directory: "/src")
!10 = distinct !DISubprogram(name: "prog", scope: !1, file: !1, line: 3)
!11 = !DILocation(line: 7, column: 2, scope: !10)
!20 = distinct !DISubprogram(name: "main.helper", scope: !1, file: !1, line: 12)
!21 = distinct !DILexicalBlock(scope: !20, file: !1, line: 13)
!22 = !DILocation(line: 14, column: 9, scope: !21)
`

func TestPanicsModule(t *testing.T) {
	const ret = "  ret i32 0"
	tests := []struct {
		name        string
		progPanic   string
		helperPanic string
		want        []string
		notWant     []string
	}{
		{
			name:        "explicit panic in a program and a bounds check in a subprogram",
			progPanic:   "  call void @runtime._panic(ptr @t, ptr @v, ptr undef), !dbg !11\n  unreachable, !dbg !11",
			helperPanic: "  call void @runtime.lookupPanic(ptr undef), !dbg !22\n  unreachable, !dbg !22",
			want: []string{
				"  call void @tinybpf.panic(), !dbg !11",
				"  call void @tinybpf.panic(), !dbg !22",
				panicDeclare,
				// A runtime call that is not on a panic path stays.
				"@runtime.alloc(",
			},
			notWant: []string{"runtime._panic", "runtime.lookupPanic"},
		},
		{
			name:        "nil check",
			progPanic:   "  call void @runtime.nilPanic(ptr undef), !dbg !11\n    #dbg_value(ptr %ctx, !6, !DIExpression(), !11)\n  unreachable, !dbg !11",
			helperPanic: "  call void @runtime.nilPanic(ptr undef)\n  unreachable",
			// The call goes and the unreachable stays, so opt deletes the check.
			want:    []string{"throw:\n    #dbg_value(ptr %ctx, !6, !DIExpression(), !11)\n  unreachable, !dbg !11", "out:\n  unreachable"},
			notWant: []string{"runtime.nilPanic", "tinybpf.panic"},
		},
		{
			name:        "abort",
			progPanic:   "  call void @abort()\n  unreachable",
			helperPanic: ret,
			want:        []string{"  call void @tinybpf.panic()\n  unreachable", panicDeclare},
			notWant:     []string{"call void @abort()"},
		},
		{
			name:        "no panics",
			progPanic:   ret,
			helperPanic: ret,
			notWant:     []string{panicDeclare},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := strings.NewReplacer("PROG_PANIC", tt.progPanic, "HELPER_PANIC", tt.helperPanic).Replace(panicsIR)
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			panicsModule(m)
			out := ir.Serialize(m)
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("output does not contain %q:\n%s", w, out)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(out, w) {
					t.Errorf("output contains %q:\n%s", w, out)
				}
			}
		})
	}
}

// inlinedMeta adds to panicsIR's debug information locations in functions opt inlined into prog: !33 is line 26 of
// the bpf package's map.go, inlined at !11, and !43 line 5 of a function of package main, inlined at !11.
const inlinedMeta = `
!30 = !DIFile(filename: "map.go", directory: "/mod/github.com/kyleseneker/tinybpf/bpf")
!31 = distinct !DISubprogram(name: "__github_com_kyleseneker_tinybpf_bpf_Map_uint32__uint64___Lookup", scope: !30, file: !30, line: 25)
!32 = distinct !DILexicalBlock(scope: !31, file: !30, line: 26)
!33 = !DILocation(line: 26, column: 27, scope: !32, inlinedAt: !11)
!34 = distinct !DISubprogram(name: "(*github.com/kyleseneker/tinybpf/bpf.Map[K, V]).Lookup", scope: !30, file: !30, line: 25)
!35 = !DILocation(line: 26, column: 27, scope: !34, inlinedAt: !99)
!36 = !DILocation(line: 26, column: 27, scope: !34, inlinedAt: !33)
!40 = distinct !DISubprogram(name: "main.bump", scope: !1, file: !1, line: 4)
!43 = !DILocation(line: 5, column: 3, scope: !40, inlinedAt: !11)
!44 = distinct !DISubprogram(name: "runtime.stringEqual", linkageName: "runtime.stringEqual", scope: !30, file: !30, line: 24)
!45 = !DILocation(line: 29, column: 3, scope: !44, inlinedAt: !11)
`
