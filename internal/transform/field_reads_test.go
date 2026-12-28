package transform

import (
	"go/types"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// readsSource declares what the expressions TestDescriberDescribeReads reads, in place of EXPR, are of.
const readsSource = `package main

import "unsafe"

type bpfCoreRq struct{ Clock uint64 }

type bpfCoreCPU struct {
	Rq *bpfCoreRq
	bpfCoreRq
}

type bpfCoreNode struct{ *bpfCoreRq }

type plain struct{ A uint64 }

func rq() *bpfCoreRq

func prog(ctx unsafe.Pointer, rqs []bpfCoreRq) uint64 {
	var held bpfCoreRq
	_ = held
	return EXPR
}

func main() {}
`

// readsIR reads fields as TinyGo compiles a read, with BODY's instructions: LLVM names every struct of one uint64 for
// one of the runtime's, and an access is at its field's name, !20, or, to a struct that embeds the field, at the
// expression, !21.
const readsIR = `%runtime.stringIterator = type { i64 }

define i64 @main.prog(ptr %ctx) !dbg !10 {
entry:
BODY
  ret i64 0
}

!10 = distinct !DISubprogram(name: "main.prog", file: !11, spFlags: DISPFlagDefinition)
!11 = !DIFile(filename: "main.go", directory: "DIR")
!20 = !DILocation(line: LINE, column: FIELD, scope: !10)
!21 = !DILocation(line: LINE, column: EXPR, scope: !10)
!22 = !DILocation(line: LINE, column: INNER, scope: !10)
`

func TestDescriberDescribeReads(t *testing.T) {
	const read = "  %1 = getelementptr inbounds %runtime.stringIterator, ptr %ctx, i32 0, i32 0, !dbg !20"
	tests := []struct {
		name string
		expr string
		body string
		want []string // each pointer recorded, and the struct it points to
	}{
		{name: "a conversion", expr: "(*bpfCoreRq)(ctx).Clock", body: read, want: []string{"%ctx main.bpfCoreRq"}},
		{name: "a call's result", expr: "rq().Clock", body: read, want: []string{"%ctx main.bpfCoreRq"}},
		{name: "a dereference", expr: "(*rq()).Clock", body: read, want: []string{"%ctx main.bpfCoreRq"}},
		{name: "an element of a slice", expr: "rqs[1].Clock", body: read, want: []string{"%ctx main.bpfCoreRq"}},
		{name: "a variable's field", expr: "held.Clock", body: read, want: []string{"%ctx main.bpfCoreRq"}},
		{name: "no bpfCore struct", expr: "(*plain)(ctx).A", body: read},
		{
			name: "a bpfCore struct and another, both of a layout",
			expr: "(*plain)(ctx).A + (*bpfCoreRq)(ctx).Clock",
			body: "  %0 = getelementptr inbounds %runtime.stringIterator, ptr %ctx, i32 0, i32 0, !dbg !22\n" + read,
			want: []string{"%ctx main.plain", "%ctx main.bpfCoreRq"},
		},
		{
			name: "a pointer in a field",
			expr: "(*bpfCoreCPU)(ctx).Rq.Clock",
			body: `  %0 = getelementptr inbounds { ptr, %runtime.stringIterator }, ptr %ctx, i32 0, i32 0, !dbg !22
  %2 = load ptr, ptr %0, align 8
  %1 = getelementptr inbounds %runtime.stringIterator, ptr %2, i32 0, i32 0, !dbg !20`,
			want: []string{"%ctx main.bpfCoreCPU", "%2 main.bpfCoreRq"},
		},
		{
			name: "a field promoted from an embedded struct, which its access holds",
			expr: "(*bpfCoreCPU)(ctx).Clock",
			body: `  %0 = getelementptr inbounds { ptr, %runtime.stringIterator }, ptr %ctx, i32 0, i32 1, !dbg !21
  %1 = getelementptr inbounds %runtime.stringIterator, ptr %0, i32 0, i32 0, !dbg !20`,
			want: []string{"%ctx main.bpfCoreCPU"},
		},
		{
			name: "a field promoted from an embedded pointer",
			expr: "(*bpfCoreNode)(ctx).Clock",
			body: `  %0 = getelementptr inbounds { ptr }, ptr %ctx, i32 0, i32 0, !dbg !21
  %2 = load ptr, ptr %0, align 8
  %1 = getelementptr inbounds %runtime.stringIterator, ptr %2, i32 0, i32 0, !dbg !20`,
			want: []string{"%ctx main.bpfCoreNode", "%2 main.bpfCoreRq"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source := strings.Replace(readsSource, "EXPR", tt.expr, 1)
			prog := loadProgram(t, source)
			before, _, _ := strings.Cut(source, tt.expr)
			line := strings.Count(before, "\n") + 1
			expr := len(before) - strings.LastIndex(before, "\n")
			column := func(i int) string { return strconv.Itoa(expr + i + 1) }
			src := strings.NewReplacer("BODY", tt.body, "LINE", strconv.Itoa(line), "FIELD", column(strings.LastIndex(tt.expr, ".")),
				"EXPR", strconv.Itoa(expr), "INNER", column(strings.Index(tt.expr, ".")),
				"DIR", filepath.Dir(prog.Position(prog.Func("main", "main").Pos()).Filename)).Replace(readsIR)
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			d := &describer{m: m, prog: prog, sizes: types.SizesFor("gc", "amd64"), typedefs: goTypedefs(m)}
			if err := d.describeReads(); err != nil {
				t.Fatal(err)
			}
			var got []string
			insts := m.Functions[0].Blocks[0].Instructions
			for i, inst := range insts {
				value, _, pointee, loc := pointerRecord(m, inst)
				if pointee == nil {
					continue
				}
				got = append(got, value+" "+pointee.Fields["name"])
				if next := insts[i+1]; !isFieldGEP(next) || location(m, next) != loc {
					t.Errorf("record %s is not just before the access at its position", inst)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("records = %q, want %q:\n%s", got, tt.want, ir.Serialize(m))
			}
		})
	}
}

func TestDescriberStructType(t *testing.T) {
	const source = `package main

import "unsafe"

type bpfCoreRlimit struct{ RlimCur, RlimMax uint64 }

type bpfCoreSignal struct {
	Flags  uint32
	Live   bool
	Parent *bpfCoreSignal
	Data   unsafe.Pointer
	Rlim   [16]bpfCoreRlimit
	Common struct{ Port uint16 }
	Ops    func()
	Kind   bpfCoreSignalKind
}

type bpfCoreSignalKind int32

func local() any {
	type bpfCoreRlimit struct{ RlimCur uint64 }
	return bpfCoreRlimit{}
}

func main() {}
`
	pkg := loadProgram(t, source).Func("main", "main").Pkg()
	global := func(name string) types.Type { return pkg.Scope().Lookup(name).Type() }
	fn := pkg.Scope().Lookup("local").(*types.Func)
	tests := []struct {
		name     string
		typ      types.Type
		irType   string
		typedefs map[string]string
		want     []string
		wantErr  string
	}{
		{
			name: "a struct TinyGo does not describe", typ: global("bpfCoreSignal"),
			irType: "{ i32, i1, ptr, ptr, [16 x { i64, i64 }], { i16 }, { ptr, ptr }, i32 }",
			want: []string{
				`name: "main.bpfCoreSignal", size: 2496,`,
				`name: "Flags", baseType: !`, `size: 32, offset: 0)`,
				`name: "Live", baseType: !`, `size: 8, offset: 32)`,
				`name: "Parent", baseType: !`, `size: 64, offset: 64)`,
				`name: "Rlim", baseType: !`, `size: 2048, offset: 192)`,
				`tag: DW_TAG_array_type, baseType: !`, `!DISubrange(count: 16, lowerBound: 0)`,
				`name: "main.bpfCoreRlimit", size: 128,`, `name: "RlimMax", baseType: !`,
				`name: "Common", baseType: !`, `name: "Port", baseType: !`,
				`name: "Ops", baseType: !`, `size: 128, offset: 2304)`, // a func is two words
				`!DICompositeType(tag: DW_TAG_structure_type, size: 128, elements: !{})`,
				`name: "Kind", baseType: !`, `!DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreSignalKind", baseType: !`,
			},
		},
		{name: "a struct TinyGo describes", typ: global("bpfCoreRlimit"), irType: "{ i64, i64 }",
			typedefs: map[string]string{"main.bpfCoreRlimit": "!7"}, want: []string{"!7"}},
		{name: "a function's struct of the name of one TinyGo describes", typ: fn.Scope().Lookup("bpfCoreRlimit").Type(),
			irType: "{ i64 }", typedefs: map[string]string{"main.bpfCoreRlimit": "!7"},
			want: []string{`name: "main.bpfCoreRlimit", size: 64,`}},
		{name: "an IR type of other fields", typ: global("bpfCoreRlimit"), irType: "{ i64 }",
			wantErr: "bpfCoreRlimit is { i64 }, which has other fields"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("")
			if err != nil {
				t.Fatal(err)
			}
			d := &describer{m: m, sizes: types.SizesFor("gc", "amd64"), typedefs: tt.typedefs}
			ref, err := d.structType(tt.typ, mustParseType(t, tt.irType), newIRLayout(m))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("structType error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tt.want {
				if got := ref + "\n" + ir.Serialize(m); !strings.Contains(got, want) {
					t.Errorf("structType lacks %q:\n%s", want, got)
				}
			}
		})
	}
}
