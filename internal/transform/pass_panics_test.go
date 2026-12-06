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
`

func TestAtSource(t *testing.T) {
	// sourceLoc gives the same location without " at ".
	m, err := ir.Parse(strings.NewReplacer("PROG_PANIC", "  ret i32 0", "HELPER_PANIC", "  ret i32 0",
		"HELPER_ATTRS", "#0").Replace(panicsIR) + inlinedMeta)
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
		{"inlined from the bpf package", "  call void @f(), !dbg !33", " at probe.go:7"},
		{"inlined from the bpf package, through the bpf package", "  call void @f(), !dbg !36", " at probe.go:7"},
		{"inlined from the bpf package at a missing node", "  call void @f(), !dbg !35", ""},
		{"inlined from package main", "  call void @f(), !dbg !43", " at probe.go:5"},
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

func TestLocSubprogram(t *testing.T) {
	m, err := ir.Parse(strings.NewReplacer("PROG_PANIC", "  ret i32 0", "HELPER_PANIC", "  ret i32 0",
		"HELPER_ATTRS", "#0").Replace(panicsIR) + inlinedMeta)
	if err != nil {
		t.Fatal(err)
	}
	metaByID := metadataByID(m)
	tests := []struct {
		name string
		loc  int
		want int // the subprogram's ID, or 0 for none
	}{
		{"subprogram scope", 11, 10},
		{"lexical block scope", 22, 20},
		{"lexical block of an inlined function", 33, 31},
		{"missing scope", 99, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loc := metaByID[tt.loc]
			if loc == nil {
				loc = &ir.MetadataNode{Kind: "DILocation", Fields: map[string]string{"scope": "!98"}}
			}
			gotID := 0
			if got := locSubprogram(metaByID, loc); got != nil {
				gotID = got.ID
			}
			if gotID != tt.want {
				t.Errorf("locSubprogram(!%d) = !%d, want !%d", tt.loc, gotID, tt.want)
			}
		})
	}
}

func TestIsBPFPackageFunc(t *testing.T) {
	tests := []struct {
		name string
		sp   *ir.MetadataNode
		want bool
	}{
		{"Go name", &ir.MetadataNode{Fields: map[string]string{"name": "(*github.com/kyleseneker/tinybpf/bpf.Map[K, V]).Lookup"}}, true},
		{"BTF identifier", &ir.MetadataNode{Fields: map[string]string{"name": "__github_com_kyleseneker_tinybpf_bpf_Map_uint32__uint64___Lookup"}}, true},
		{"linkage name", &ir.MetadataNode{Fields: map[string]string{"name": "Lookup", "linkageName": "github.com/kyleseneker/tinybpf/bpf.MapLookupElem"}}, true},
		{"package main", &ir.MetadataNode{Fields: map[string]string{"name": "main.bump"}}, false},
		{"package with the bpf package's path as a prefix", &ir.MetadataNode{Fields: map[string]string{"name": "github.com/kyleseneker/tinybpf/bpfx.F"}}, false},
		{"none", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isBPFPackageFunc(tt.sp); got != tt.want {
				t.Errorf("isBPFPackageFunc() = %v, want %v", got, tt.want)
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
