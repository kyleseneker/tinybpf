package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// forceInlineMeta locates line 14 of probe.go, in main.helper, at !22.
const forceInlineMeta = `
!1 = !DIFile(filename: "probe.go", directory: "/src")
!20 = distinct !DISubprogram(name: "main.helper", scope: !1, file: !1, line: 12)
!22 = !DILocation(line: 14, column: 9, scope: !20)
`

func TestForceInlineModule(t *testing.T) {
	const (
		panics    = "  call void @tinybpf.panic(), !dbg !22\n  unreachable"
		callsProg = "define i32 @caller(ptr %ctx) section \"xdp\" {\nentry:\n  %0 = call i32 @prog(ptr %ctx)\n  ret i32 %0\n}\n"
	)
	tests := []struct {
		name       string
		define     string
		body       string // the entry block's instructions, unreachable if empty
		attrs      string
		caller     string // another function
		wantInline bool
		wantErr    string
	}{
		{
			name:       "returns a named struct",
			define:     "define internal %main.event @main.newEvent(ptr %m, i64 %n, ptr %context) #0 {",
			wantInline: true,
		},
		{
			name:       "returns several values",
			define:     "define internal { i32, i1 } @main.parse(ptr %ctx, ptr %context) #0 {",
			wantInline: true,
		},
		{
			name:       "takes an aggregate by value",
			define:     "define internal i64 @main.sum([2 x i64] %a, ptr %context) #0 {",
			wantInline: true,
		},
		{
			name:       "six parameters with the context",
			define:     "define internal i64 @main.f(i64 %a, i64 %b, i64 %c, i64 %d, i64 %e, ptr %context) #0 {",
			wantInline: true,
		},
		{
			name:       "takes a function",
			define:     "define internal i64 @main.each(i32 %n, ptr %f.context, ptr %f.funcptr, ptr %context) #0 {",
			wantInline: true,
		},
		{
			name:   "five parameters with the context",
			define: "define internal i64 @main.f(i64 %a, i64 %b, i64 %c, i64 %d, ptr %context) #0 {",
		},
		{
			name:   "returns a scalar",
			define: "define internal i64 @main.pathAddr(ptr dereferenceable_or_null(52) %d, ptr %context) #0 {",
		},
		{
			name:    "marked noinline",
			define:  "define internal %main.event @main.newEvent(ptr %m, ptr %context) #0 {",
			attrs:   "noinline nounwind",
			wantErr: "function main.newEvent returns an aggregate, which a BPF call cannot do, and is marked noinline",
		},
		{
			name:       "subprogram that can panic",
			define:     `define internal i32 @main.helper(i32 %i, ptr %context) #0 section ".text" {`,
			body:       panics,
			wantInline: true,
		},
		{
			name:       "string comparison",
			define:     `define internal i1 @runtime.stringEqual(ptr %x, i64 %n, ptr %y, i64 %m, ptr %context) #0 section ".text" {`,
			wantInline: true,
		},
		{
			name:   "global function that can panic, which unreachable rejects",
			define: `define weak i32 @helper(i32 %i) #0 section ".text" {`,
			body:   panics,
		},
		{
			name:   "program that can panic, where the panic returns",
			define: `define i32 @prog(ptr %ctx) #0 section "xdp" {`,
			body:   panics,
		},
		{
			name:       "program that another calls",
			define:     `define i32 @prog(ptr %ctx) #0 section "xdp" {`,
			caller:     callsProg,
			wantInline: true,
		},
		{
			name:   "program marked noinline",
			define: `define i32 @prog(ptr %ctx) #0 section "xdp" {`,
			attrs:  "noinline nounwind",
		},
		{
			name:    "program that another calls, marked noinline",
			define:  `define i32 @prog(ptr %ctx) #0 section "xdp" !dbg !20 {`,
			attrs:   "noinline nounwind",
			caller:  callsProg,
			wantErr: "function prog is a program, which only the kernel can call, and is marked noinline (probe.go:12)",
		},
		{
			name:    "subprogram that can panic, marked noinline",
			define:  `define internal i32 @main.helper(i32 %i, ptr %context) #0 section ".text" {`,
			body:    panics,
			attrs:   "noinline nounwind",
			wantErr: "function main.helper can panic and is marked noinline (probe.go:14)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs := tt.attrs
			if attrs == "" {
				attrs = "nounwind"
			}
			body := tt.body
			if body == "" {
				body = "  unreachable"
			}
			src := tt.define + "\nentry:\n" + body + "\n}\n\n" + tt.caller + "\nattributes #0 = { " + attrs + " }\n" + forceInlineMeta
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			err = forceInlineModule(m)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(ir.Serialize(m), " alwaysinline "); got != tt.wantInline {
				t.Errorf("alwaysinline = %v, want %v:\n%s", got, tt.wantInline, ir.Serialize(m))
			}
		})
	}
}
