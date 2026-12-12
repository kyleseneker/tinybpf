package transform

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// progArrayIR is TinyGo's output for a bpf.ProgArray, main.progs, whose Programs is PROGRAMS, a slice of the array
// main$alloc.1, which holds the closure context and then the function of each program, with FUNC last, and
// main.parse, a function whose parameters after its context are PARAMS.
const progArrayIR = `%"github.com/kyleseneker/tinybpf/bpf.ProgArray" = type { i32, i32, { ptr, i64, i64 } }

@main.progs = internal global %"github.com/kyleseneker/tinybpf/bpf.ProgArray" { i32 4, i32 0, { ptr, i64, i64 } PROGRAMS }, align 8
@"main$alloc.1" = internal global [4 x ptr] [ptr null, ptr null, ptr null, ptr FUNC], align 8

define internal i32 @main.parse(ptr %ctx, PARAMS) unnamed_addr #0 !dbg !20 {
entry:
  ret i32 0
}

define i32 @tracker(ptr %ctx) #0 {
entry:
  %0 = call i64 @"github.com/kyleseneker/tinybpf/bpf.TailCall"(ptr %ctx, ptr @main.progs, i32 1, ptr undef)
  ret i32 0
}

declare i64 @"github.com/kyleseneker/tinybpf/bpf.TailCall"(ptr, ptr, i32, ptr)

attributes #0 = { nounwind }

!9 = !DIFile(filename: "x.go", directory: "/")
!20 = distinct !DISubprogram(name: "main.parse", linkageName: "main.parse", scope: !9, file: !9, type: !21, unit: !100, spFlags: DISPFlagDefinition)
!21 = !DISubroutineType(types: !{})
` + debugUnit

// progArraySrc returns progArrayIR with its placeholders replaced.
func progArraySrc(programs, fn, params string) string {
	return strings.NewReplacer("PROGRAMS", programs, "FUNC", fn, "PARAMS", params).Replace(progArrayIR)
}

func TestProgArraysModule(t *testing.T) {
	tests := []struct {
		name         string
		src          string
		want         []string
		wantPrograms []string
		wantErr      string
	}{
		{
			name: "program at an index",
			src:  progArraySrc(`{ ptr @"main$alloc.1", i64 2, i64 2 }`, "@main.parse", "ptr %context"),
			want: []string{
				`@"main$alloc.1" = internal global [2 x ptr] [ptr null, ptr @parse], align 8`,
				`define i32 @parse(ptr %ctx) unnamed_addr #0 !dbg !20 {`,
			},
			wantPrograms: []string{"parse"},
		},
		{
			name: "no Programs",
			src:  progArraySrc("zeroinitializer", "@main.parse", "ptr %context"),
			want: []string{
				`@"main$alloc.1" = internal global [4 x ptr] [ptr null, ptr null, ptr null, ptr @main.parse], align 8`,
				`define internal i32 @main.parse(ptr %ctx, ptr %context)`,
			},
		},
		{
			name:    "function that is not in the program",
			src:     progArraySrc(`{ ptr @"main$alloc.1", i64 2, i64 2 }`, "@main.missing", "ptr %context"),
			wantErr: "bpf.ProgArray main.progs: its Programs[1], @main.missing, is not a function defined in the program",
		},
		{
			name:    "function with more than its context",
			src:     progArraySrc(`{ ptr @"main$alloc.1", i64 2, i64 2 }`, "@main.parse", "i64 %x, ptr %context"),
			wantErr: "Programs[1]: program parse takes 2 arguments",
		},
		{
			name: "function whose program name another symbol has",
			src: strings.Replace(progArraySrc(`{ ptr @"main$alloc.1", i64 2, i64 2 }`, "@main.parse", "ptr %context"),
				"attributes #0", "define i32 @parse(ptr %ctx) #0 {\nentry:\n  ret i32 0\n}\n\nattributes #0", 1),
			wantErr: "program main.parse and parse would both be named parse in the object",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			programs := make(programSet)
			err = progArraysModule(m, programs)
			if tt.wantErr != "" {
				var de *diag.Errors
				if !errors.As(err, &de) || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("progArraysModule error = %v, want a diag error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Sorted(maps.Keys(programs)); !reflect.DeepEqual(got, tt.wantPrograms) {
				t.Errorf("programs = %v, want %v", got, tt.wantPrograms)
			}
			requireText(t, ir.Serialize(m), tt.want, nil)
		})
	}
}

func TestLowerProgArray(t *testing.T) {
	tests := []struct {
		name        string
		programs    string
		fn          string
		params      string
		wantType    string
		wantInit    string
		wantRenames []symbolRename
		wantErr     string
	}{
		{
			name:        "program at an index",
			programs:    `{ ptr @"main$alloc.1", i64 2, i64 2 }`,
			fn:          "@main.parse",
			params:      "ptr %context",
			wantType:    "[2 x ptr]",
			wantInit:    "[ptr null, ptr @parse]",
			wantRenames: []symbolRename{{old: "main.parse", new: "parse"}},
		},
		{
			name:     "only empty indexes",
			programs: `{ ptr @"main$alloc.1", i64 1, i64 1 }`,
			fn:       "@main.parse",
			params:   "ptr %context",
			wantType: "[1 x ptr]",
			wantInit: "[ptr null]",
		},
		{
			name:     "no Programs",
			programs: "zeroinitializer",
			fn:       "@main.parse",
			params:   "ptr %context",
			wantType: "[4 x ptr]",
			wantInit: "[ptr null, ptr null, ptr null, ptr @main.parse]",
		},
		{
			name:     "Programs whose elements are not a global",
			programs: `{ ptr @"main$alloc.9", i64 2, i64 2 }`,
			fn:       "@main.parse",
			params:   "ptr %context",
			wantErr:  `field 2's elements, @"main$alloc.9", are not a global`,
		},
		{
			name:     "Programs longer than their array",
			programs: `{ ptr @"main$alloc.1", i64 3, i64 3 }`,
			fn:       "@main.parse",
			params:   "ptr %context",
			wantErr:  "its Programs hold 4 pointers, not the 6 of 3 functions",
		},
		{
			name:     "function that is not in the program",
			programs: `{ ptr @"main$alloc.1", i64 2, i64 2 }`,
			fn:       "@main.missing",
			params:   "ptr %context",
			wantErr:  "Programs[1], @main.missing, is not a function defined in the program",
		},
		{
			name:     "function with more than its context",
			programs: `{ ptr @"main$alloc.1", i64 2, i64 2 }`,
			fn:       "@main.parse",
			params:   "i64 %x, ptr %context",
			wantErr:  "Programs[1]: program parse takes 2 arguments; a program takes only its context",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(progArraySrc(tt.programs, tt.fn, tt.params))
			if err != nil {
				t.Fatal(err)
			}
			globals := m.GlobalsByName()
			funcs := m.FunctionsByName()
			renames, err := lowerProgArray(globals["main.progs"], globals, funcs, make(programSet))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("lowerProgArray error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(renames, tt.wantRenames) {
				t.Errorf("renames = %v, want %v", renames, tt.wantRenames)
			}
			backing := globals["main$alloc.1"]
			if backing.Type != tt.wantType || backing.Initializer != tt.wantInit {
				t.Errorf("backing = %s %s, want %s %s", backing.Type, backing.Initializer, tt.wantType, tt.wantInit)
			}
		})
	}
}
