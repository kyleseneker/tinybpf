package transform

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// extractIR has two programs, entry and other_prog; functions entry reaches directly and through others; a function
// only a variable of package main points to, one only another package's variable points to, and one nothing reaches;
// a runtime function entry calls; and variables of package main, of another package, and of the runtime.
const extractIR = `@callback = global ptr @timer_fn
@main.handlers = global ptr @dead_fn
@main.unused = internal global i32 7
@"example.com/pkg.unused" = internal global i32 7
@runtime.heapSize = internal global i64 0

define i32 @entry(ptr %ctx) {
entry:
  %v = call i32 @main.worker(ptr undef)
  call void @"main.(*event).fill"(ptr %ctx, ptr undef)
  call void @runtime.nilPanic(ptr undef)
  ret i32 %v
}

define internal i32 @main.worker(ptr %context) {
entry:
  %v = call i32 @main.nested(ptr undef)
  ret i32 %v
}

define internal i32 @main.nested(ptr %context) {
entry:
  ret i32 1
}

define internal void @"main.(*event).fill"(ptr %e, ptr %context) {
entry:
  ret void
}

define internal i32 @timer_fn(ptr %context) {
entry:
  ret i32 0
}

define internal i32 @dead_fn(ptr %context) {
entry:
  ret i32 0
}

define internal i32 @main.unusedFunc(ptr %context) {
entry:
  ret i32 0
}

define void @runtime.nilPanic(ptr %context) {
entry:
  %h = load i64, ptr @runtime.heapSize, align 8
  ret void
}

define i32 @other_prog(ptr %ctx) {
entry:
  ret i32 0
}
`

func TestExtractProgramsModule(t *testing.T) {
	subprograms := []string{"dead_fn", "main.(*event).fill", "main.nested", "main.worker"}
	tests := []struct {
		name         string
		programs     []string
		sections     map[string]string
		verbose      bool
		wantLog      string
		wantPrograms []string
		wantRemoved  []string
		wantErr      string
	}{
		{
			name:     "named program keeps what it reaches",
			programs: []string{"entry"},
			verbose:  true,
			wantLog: "[transform] keeping program: entry\n[transform] keeping subprogram: dead_fn\n" +
				"[transform] keeping subprogram: main.(*event).fill\n[transform] keeping subprogram: main.nested\n" +
				"[transform] keeping subprogram: main.worker\n",
			wantPrograms: []string{"entry"},
			wantRemoved:  []string{"main.unusedFunc", "other_prog", "timer_fn"},
		},
		{
			name:    "exported functions are the programs, reported in name order",
			verbose: true,
			wantLog: "[transform] auto-detected 2 programs: [entry other_prog] (use --program to select explicitly)\n" +
				"[transform] keeping program: entry\n[transform] keeping program: other_prog\n",
			wantPrograms: []string{"entry", "other_prog"},
			wantRemoved:  []string{"main.unusedFunc", "timer_fn"},
		},
		{
			name:         "quiet without verbose",
			wantPrograms: []string{"entry", "other_prog"},
			wantRemoved:  []string{"main.unusedFunc", "timer_fn"},
		},
		{
			name:         "section for a program left out",
			programs:     []string{"entry"},
			sections:     map[string]string{"entry": "xdp", "other_prog": "tc"},
			wantPrograms: []string{"entry"},
			wantRemoved:  []string{"main.unusedFunc", "other_prog", "timer_fn"},
		},
		{
			name:     "section for a function the package lacks",
			programs: []string{"entry"},
			sections: map[string]string{"entry": "xdp", "entyr": "tc"},
			wantErr:  "section tc is mapped to entyr, which is not a function of the program's package",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(extractIR)
			if err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			opts := Options{Programs: tt.programs, Sections: tt.sections, Verbose: tt.verbose, Stdout: &log, Opt: testOpt(t)}
			err = extractProgramsModule(m, opts, nil)
			if tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("extractProgramsModule error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if !strings.HasPrefix(log.String(), tt.wantLog) || !tt.verbose && log.Len() > 0 {
				t.Errorf("log = %q, want it to start with %q", log.String(), tt.wantLog)
			}
			requireFunctions(t, m, tt.wantPrograms, subprograms, tt.wantRemoved)
			// The runtime function's call stays, for panics to rewrite, and its body and what only it used go. The
			// variables of package main stay, with the linkage they had; another package's, which nothing uses, goes.
			requireText(t, ir.Serialize(m), []string{
				"call void @runtime.nilPanic(ptr undef)", "declare void @runtime.nilPanic(ptr)",
				"@main.unused = internal global i32 7", "@main.handlers = global ptr @dead_fn",
			}, []string{"@runtime.heapSize", "@callback", `@"example.com/pkg.unused"`})
		})
	}
}

// requireFunctions fails t unless m defines each of programs, with no section yet, and each of subprograms, in .text,
// and none of removed.
func requireFunctions(t *testing.T, m *ir.Module, programs, subprograms, removed []string) {
	t.Helper()
	defined := map[string]*ir.Function{}
	for _, fn := range m.Functions {
		defined[fn.Name] = fn
	}
	for _, name := range programs {
		if fn := defined[name]; fn == nil || fn.Section != "" {
			t.Errorf("program %s: want kept, with no section yet, got %+v", name, fn)
		}
	}
	for _, name := range subprograms {
		if fn := defined[name]; fn == nil || fn.Section != ".text" {
			t.Errorf("subprogram %s: want kept in .text, got %+v", name, fn)
		}
	}
	for _, name := range removed {
		if defined[name] != nil {
			t.Errorf("%s: want removed", name)
		}
	}
}

func TestBuildProgramSet(t *testing.T) {
	tests := []struct {
		name     string
		funcs    []*ir.Function
		globals  []*ir.Global
		programs []string
		targets  []string
		wantSet  map[string]bool
		wantErr  string
	}{
		{
			name:     "explicit valid names",
			funcs:    []*ir.Function{{Name: "my_prog"}, {Name: "runtime.run"}},
			programs: []string{"my_prog"},
			wantSet:  map[string]bool{"my_prog": true},
		},
		{
			name: "explicit missing name lists the exported functions",
			funcs: []*ir.Function{
				{Name: "zeta"}, {Name: "my_prog"}, {Name: "runtime.run"},
				{Name: "main.helper", Raw: "define internal i32 @main.helper(ptr %context) {"},
			},
			programs: []string{"my_porg"},
			wantErr:  "program my_porg is not a function of the package; its exported functions are my_prog, zeta",
		},
		{
			name:     "explicit missing name in a package without exports",
			funcs:    []*ir.Function{{Name: "runtime.run"}},
			programs: []string{"my_prog"},
			wantErr:  "program my_prog is not a function of the package; it exports no functions",
		},
		{
			name:    "auto-detect skips runtime",
			funcs:   []*ir.Function{{Name: "handle"}, {Name: "runtime.run"}},
			wantSet: map[string]bool{"handle": true},
		},
		{
			name:    "all runtime returns error",
			funcs:   []*ir.Function{{Name: "runtime.run"}},
			wantErr: "the package exports no functions, so it has no programs",
		},
		{
			name:     "explicit names with struct_ops programs",
			funcs:    []*ir.Function{{Name: "my_prog"}, {Name: "running", Section: "struct_ops/running"}, {Name: "main.helper"}},
			programs: []string{"my_prog"},
			wantSet:  map[string]bool{"my_prog": true, "running": true},
		},
		{
			name:     "explicit names without a tail-call target",
			funcs:    []*ir.Function{{Name: "tracker"}, {Name: "parse"}},
			programs: []string{"tracker"},
			targets:  []string{"parse"},
			wantSet:  map[string]bool{"tracker": true, "parse": true},
		},
		{
			name:    "auto-detect with a tail-call target",
			funcs:   []*ir.Function{{Name: "tracker"}, {Name: "parse"}},
			targets: []string{"parse"},
			wantSet: map[string]bool{"tracker": true, "parse": true},
		},
		{
			name:    "no programs with a struct_ops map",
			funcs:   []*ir.Function{{Name: "runtime.run"}},
			globals: []*ir.Global{{Name: "main.minimalSched", Section: structOpsSection}},
			wantSet: map[string]bool{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Functions: tt.funcs, Globals: tt.globals}
			got, err := buildProgramSet(m, tt.programs, tt.targets)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("buildProgramSet error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			for k := range tt.wantSet {
				if !got[k] {
					t.Errorf("missing program %q in set", k)
				}
			}
		})
	}
}

func TestExportKeptGlobals(t *testing.T) {
	m, err := ir.Parse(`%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }
@main.count = internal global i64 0
@main.events = internal global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer
@"example.com/pkg.counts" = internal global %"github.com/kyleseneker/tinybpf/bpf.MapDef" zeroinitializer
@main.ops = internal global [8 x i8] zeroinitializer, section ".struct_ops.link"
@main.handlers = global ptr null
@"main$string" = internal unnamed_addr constant [2 x i8] c"hi"
@"example.com/pkg.unused" = internal global i32 7
@main.extern = external global i32
`)
	if err != nil {
		t.Fatal(err)
	}
	kept, internal := exportKeptGlobals(m)
	if want := []string{"main.count", "main.events", "example.com/pkg.counts", "main.ops", "main.handlers"}; !slices.Equal(kept, want) {
		t.Errorf("exportKeptGlobals() kept = %q, want %q", kept, want)
	}
	if want := []string{"main.count", "main.events", "example.com/pkg.counts", "main.ops"}; !slices.Equal(internal, want) {
		t.Errorf("exportKeptGlobals() internal = %q, want %q", internal, want)
	}
	wantLinkage := map[string]string{
		"main.count": "global", "main.events": "global", "example.com/pkg.counts": "global", "main.ops": "global",
		"main.handlers": "global", "main$string": "internal unnamed_addr constant",
		"example.com/pkg.unused": "internal global", "main.extern": "external global",
	}
	for _, g := range m.Globals {
		if g.Linkage != wantLinkage[g.Name] {
			t.Errorf("%s has linkage %q, want %q", g.Name, g.Linkage, wantLinkage[g.Name])
		}
	}
}

func TestInternalizeGlobals(t *testing.T) {
	m, err := ir.Parse("@main.count = global i64 0\n@main.handlers = global ptr null\n")
	if err != nil {
		t.Fatal(err)
	}
	internalizeGlobals(m, []string{"main.count"})
	if got, want := ir.Serialize(m), "@main.count = internal global i64 0\n@main.handlers = global ptr null"; !strings.Contains(got, want) {
		t.Errorf("module = %q, want it to contain %q", got, want)
	}
}

func TestPlaceSubprograms(t *testing.T) {
	m, err := ir.Parse(`define i32 @prog(ptr %ctx) {
entry:
  ret i32 0
}

define internal i32 @main.helper(ptr %context) {
entry:
  ret i32 0
}

define internal i32 @main.placed(ptr %context) section ".text.hot" {
entry:
  ret i32 0
}
`)
	if err != nil {
		t.Fatal(err)
	}
	got := placeSubprograms(m, map[string]bool{"prog": true})
	if len(got) != 2 || !got["main.helper"] || !got["main.placed"] {
		t.Errorf("placeSubprograms() = %v, want main.helper and main.placed", got)
	}
	for fn, want := range map[string]string{"prog": "", "main.helper": ".text", "main.placed": ".text.hot"} {
		if i := slices.IndexFunc(m.Functions, func(f *ir.Function) bool { return f.Name == fn }); m.Functions[i].Section != want {
			t.Errorf("%s in section %q, want %q", fn, m.Functions[i].Section, want)
		}
	}
}
