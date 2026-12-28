package transform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestLoadedPointersModule(t *testing.T) {
	const load = "  %p = load ptr, ptr @saved, align 8\n"
	tests := []struct {
		name    string
		body    string
		wantErr []string
	}{
		{
			name: "pointer that the program has",
			body: "  %v = load i32, ptr %ctx, align 4, !dbg !11",
		},
		{
			name:    "pointer in a variable",
			body:    load + "  %v = load i32, ptr %p, align 4, !dbg !11",
			wantErr: []string{"prog uses a pointer that it reads from variable saved (probe.go:7)"},
		},
		{
			name: "pointer in a variable that is not read through",
			body: load + "  %set = icmp eq ptr %p, null\n" +
				"  %0 = call i64 inttoptr (i64 113 to ptr)(ptr %ctx, i32 8, ptr %p), !dbg !11",
		},
		{
			name: "one that opt repeats, and another",
			body: load + "  store i32 1, ptr %p, align 4, !dbg !11\n  store i32 2, ptr %p, align 4, !dbg !11\n" +
				"  store i32 3, ptr %p, align 4",
			wantErr: []string{
				"prog uses a pointer that it reads from variable saved (probe.go:7)",
				"prog uses a pointer that it reads from variable saved",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := mustParse(t, "@saved = global ptr null, section \".bss\", align 8\n\n"+
				"define i32 @prog(ptr %ctx) !dbg !10 {\nentry:\n"+tt.body+"\n  ret i32 0\n}\n"+panicsMetaOnly())
			err := loadedPointersModule(m)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("loadedPointersModule() = %v, want nil", err)
				}
				return
			}
			var errs *diag.Errors
			if !errors.As(err, &errs) {
				t.Fatalf("loadedPointersModule() = %v, want diag.Errors", err)
			}
			var got []string
			for _, e := range errs.Errs {
				got = append(got, e.Error())
			}
			if !slices.Equal(got, tt.wantErr) {
				t.Errorf("errors = %q, want %q", got, tt.wantErr)
			}
			if errs.Stage != diag.StageOpt || !strings.Contains(errs.Hint, "with a switch") {
				t.Errorf("stage, hint = %v, %q", errs.Stage, errs.Hint)
			}
		})
	}
}

func TestAccessedAddresses(t *testing.T) {
	for line, want := range map[string][]string{
		"%v = load i32, ptr %a, align 4":                                             {"%a"},
		"store ptr %b, ptr %a, align 8":                                              {"%a"},
		"%v = atomicrmw add ptr %a, i64 1 seq_cst, align 8":                          {"%a"},
		"%v = cmpxchg ptr %a, i32 0, i32 1 seq_cst seq_cst, align 4":                 {"%a"},
		"call void @llvm.memset.p0.i64(ptr align 8 %a, i8 0, i64 8, i1 false)":       {"%a"},
		"call void @llvm.memcpy.p0.p0.i64(ptr align 8 %a, ptr %b, i64 8, i1 false)":  {"%a", "%b"},
		"call void @llvm.memmove.p0.p0.i64(ptr align 8 %a, ptr %b, i64 8, i1 false)": {"%a", "%b"},
		"%v = call i64 inttoptr (i64 113 to ptr)(ptr %a, i32 8, ptr %b)":             nil,
		"%v = getelementptr i8, ptr %a, i64 8":                                       nil,
		"%v = icmp eq ptr %a, null":                                                  nil,
	} {
		if got := accessedAddresses(ir.ParseInstruction("  " + line)); !slices.Equal(got, want) {
			t.Errorf("accessedAddresses(%s) = %q, want %q", line, got, want)
		}
	}
}

func TestLoadedFrom(t *testing.T) {
	const body = `@saved = global ptr null, section ".bss", align 8
@task = external global ptr, section ".ksyms", align 8
define i32 @prog(ptr %ctx, i64 %n, i1 %c) {
entry:
  %names = alloca [4 x { ptr, i64 }], align 8
  %variable = load ptr, ptr @saved, align 8
  %field = getelementptr i8, ptr %variable, i64 8
  %symbol = load ptr, ptr @task, align 8
  %value = call ptr inttoptr (i64 1 to ptr)(ptr @m, ptr %ctx)
  %in = getelementptr i8, ptr %value, i64 16
  %map = load ptr, ptr %in, align 8
  %at = getelementptr { ptr, i64 }, ptr %names, i64 %n
  %name = load ptr, ptr %at, align 8
  %char = getelementptr i8, ptr %name, i64 %n
  %second = getelementptr i8, ptr %names, i64 16
  %known = load ptr, ptr %second, align 8
  %kernel = load ptr, ptr %ctx, align 8
  %either = select i1 %c, ptr %known, ptr %variable
  %one = select i1 %c, ptr %second, ptr %at
  %chosen = load ptr, ptr %one, align 8
  %fixed = select i1 %c, ptr %second, ptr %names
  %safe = load ptr, ptr %fixed, align 8
  %string = insertvalue { ptr, i64 } { ptr poison, i64 4 }, ptr %name, 0
  %strings = select i1 %c, { ptr, i64 } { ptr @m, i64 4 }, { ptr, i64 } %string
  %data = extractvalue { ptr, i64 } %strings, 0
  %rest = getelementptr i8, ptr %data, i64 1
  %pair = load { ptr, i64 }, ptr %at, align 8
  %first = extractvalue { ptr, i64 } %pair, 0
  %slice = insertvalue { ptr, i64 } { ptr poison, i64 4 }, ptr %names, 0
  %slices = select i1 %c, { ptr, i64 } zeroinitializer, { ptr, i64 } %slice
  %array = extractvalue { ptr, i64 } %slices, 0
  %element = getelementptr { ptr, i64 }, ptr %array, i64 %n
  %last = load ptr, ptr %element, align 8
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %tail = phi { ptr, i64 } [ %string, %entry ], [ %shorter, %loop ]
  %head = extractvalue { ptr, i64 } %tail, 0
  %after = getelementptr i8, ptr %head, i64 1
  %shorter = insertvalue { ptr, i64 } %tail, ptr %after, 0
  %each = getelementptr { ptr, i64 }, ptr %names, i64 %i
  %counted = load ptr, ptr %each, align 8
  %next = add i64 %i, 1
  %more = icmp ult i64 %next, 4
  br i1 %more, label %loop, label %done
done:
  ret i32 0
}
`
	const (
		variable = "variable saved"
		value    = "a map's value or other memory from a helper"
		array    = "a local array at an index computed at run time"
	)
	m := mustParse(t, body)
	f := newPlaces(m).of(m.Functions[0])
	for ptr, want := range map[string]string{
		"%variable": variable, "%field": variable, "%either": variable, "%map": value, "%name": array, "%char": array,
		"%chosen": array, "%data": array, "%rest": array, "%first": array, "%last": array, "%after": array, "%safe": "",
		"%symbol": "", "%value": "", "%known": "", "%kernel": "", "%counted": "", "%names": "", "@saved": "", "null": "",
	} {
		if got := f.loadedFrom(ptr); got != want {
			t.Errorf("loadedFrom(%s) = %q, want %q", ptr, got, want)
		}
	}
}
