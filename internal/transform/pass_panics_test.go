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

define internal i32 @main.helper(i32 %i, ptr %context) unnamed_addr HELPER_ATTRS section ".text" !dbg !20 {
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
attributes #2 = { noinline nounwind }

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
		helperAttrs string
		want        []string
		notWant     []string
		wantErr     string
	}{
		{
			name:        "explicit panic in a program and a bounds check in a subprogram",
			progPanic:   "  call void @runtime._panic(ptr @t, ptr @v, ptr undef), !dbg !11\n  unreachable, !dbg !11",
			helperPanic: "  call void @runtime.lookupPanic(ptr undef), !dbg !22\n  unreachable, !dbg !22",
			helperAttrs: "#0",
			want: []string{
				"  call void @tinybpf.panic(), !dbg !11",
				"  call void @tinybpf.panic(), !dbg !22",
				panicDeclare,
				// Only the subprogram is inlined; the program is where a panic returns.
				`define internal i32 @main.helper(i32 %i, ptr %context) unnamed_addr #0 alwaysinline section ".text"`,
				"define i32 @prog(ptr %ctx) #0 !dbg !10 {",
				// A runtime call that is not on a panic path stays.
				"@runtime.alloc(",
			},
			notWant: []string{"runtime._panic", "runtime.lookupPanic"},
		},
		{
			name:        "nil check",
			progPanic:   "  call void @runtime.nilPanic(ptr undef), !dbg !11\n    #dbg_value(ptr %ctx, !6, !DIExpression(), !11)\n  unreachable, !dbg !11",
			helperPanic: "  call void @runtime.nilPanic(ptr undef)\n  unreachable",
			helperAttrs: "#2",
			// The call goes and the unreachable stays, so opt deletes the check; a subprogram with one, even marked
			// noinline, is not inlined.
			want:    []string{"throw:\n    #dbg_value(ptr %ctx, !6, !DIExpression(), !11)\n  unreachable, !dbg !11", "out:\n  unreachable"},
			notWant: []string{"runtime.nilPanic", "tinybpf.panic", "alwaysinline"},
		},
		{
			name:        "abort",
			progPanic:   "  call void @abort()\n  unreachable",
			helperPanic: ret,
			helperAttrs: "#0",
			want:        []string{"  call void @tinybpf.panic()\n  unreachable", panicDeclare},
			notWant:     []string{"call void @abort()", "alwaysinline"},
		},
		{
			name:        "no panics",
			progPanic:   ret,
			helperPanic: ret,
			helperAttrs: "#0",
			notWant:     []string{panicDeclare, "alwaysinline"},
		},
		{
			name:        "subprogram marked noinline",
			progPanic:   ret,
			helperPanic: "  call void @runtime.lookupPanic(ptr undef), !dbg !22\n  unreachable, !dbg !22",
			helperAttrs: "#2",
			wantErr:     "function main.helper can panic at probe.go:14 and is marked noinline",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := strings.NewReplacer("PROG_PANIC", tt.progPanic, "HELPER_PANIC", tt.helperPanic,
				"HELPER_ATTRS", tt.helperAttrs).Replace(panicsIR)
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			err = panicsModule(m)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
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

func TestAtSource(t *testing.T) {
	// sourceLoc gives the same location without " at ".
	m, err := ir.Parse(strings.NewReplacer("PROG_PANIC", "  ret i32 0", "HELPER_PANIC", "  ret i32 0",
		"HELPER_ATTRS", "#0").Replace(panicsIR))
	if err != nil {
		t.Fatal(err)
	}
	metaByID := metadataByID(m)
	tests := []struct {
		name, inst, want string
	}{
		{"subprogram scope", "  call void @f(), !dbg !11", " at probe.go:7"},
		{"lexical block scope", "  call void @f(), !dbg !22", " at probe.go:14"},
		{"no location", "  call void @f()", ""},
		{"not a location", "  call void @f(), !dbg !10", ""},
		{"missing node", "  call void @f(), !dbg !99", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := atSource(metaByID, tt.inst); got != tt.want {
				t.Errorf("atSource(%q) = %q, want %q", tt.inst, got, tt.want)
			}
			if got, want := sourceLoc(metaByID, tt.inst), strings.TrimPrefix(tt.want, " at "); got != want {
				t.Errorf("sourceLoc(%q) = %q, want %q", tt.inst, got, want)
			}
		})
	}
}

func TestIsAbortCallLine(t *testing.T) {
	tests := []struct {
		line string
		want bool
	}{
		{"  call void @abort()", true},
		{"  tail call void @abort() #3", true},
		{"  call void @abort(), !dbg !4", true},
		{"  call void @abortion()", false},
		{"  call i32 @abort()", false},
		{"  %x = load i32, ptr @abort", false},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			if got := isAbortCallLine(tt.line); got != tt.want {
				t.Errorf("isAbortCallLine(%q) = %v, want %v", tt.line, got, tt.want)
			}
		})
	}
}
