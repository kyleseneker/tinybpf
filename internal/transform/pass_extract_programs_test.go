package transform

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// extractIR has two programs, entry and other_prog; functions entry reaches directly and through others; a function
// only a variable of package main points to, one only another package's variable points to, and one nothing reaches;
// two runtime functions entry calls, one of which compares strings; and variables of package main, of another package, and of the runtime.
const extractIR = `@callback = global ptr @timer_fn
@main.handlers = global ptr @dead_fn
@main.unused = internal global i32 7
@"example.com/pkg.unused" = internal global i32 7
@runtime.heapSize = internal global i64 0

define i32 @entry(ptr %ctx) {
entry:
  %v = call i32 @main.worker(ptr undef)
  call void @"main.(*event).fill"(ptr %ctx, ptr undef)
  %equal = call i1 @runtime.stringEqual(ptr %ctx, i64 1, ptr %ctx, i64 1, ptr undef)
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

define internal i1 @runtime.stringEqual(ptr %x, i64 %n, ptr %y, i64 %m, ptr %context) {
entry:
  ret i1 true
}

define i32 @other_prog(ptr %ctx) {
entry:
  ret i32 0
}
`

func TestExtractProgramsModule(t *testing.T) {
	subprograms := []string{"dead_fn", "main.(*event).fill", "main.nested", "main.worker", "runtime.stringEqual"}
	tests := []struct {
		name         string
		programs     map[string]string
		placed       map[string]string // the sections the IR places functions in
		exported     string            // a function //export marks, beside the programs
		verbose      bool
		wantLog      string
		wantPrograms []string
		wantRemoved  []string
		wantErr      string
	}{
		{
			name:     "named program keeps what it reaches",
			programs: map[string]string{"entry": "xdp"},
			verbose:  true,
			wantLog: "[transform] keeping program: entry\n[transform] keeping subprogram: dead_fn\n" +
				"[transform] keeping subprogram: main.(*event).fill\n[transform] keeping subprogram: main.nested\n" +
				"[transform] keeping subprogram: main.worker\n[transform] keeping subprogram: runtime.stringEqual\n",
			wantPrograms: []string{"entry"},
			wantRemoved:  []string{"main.unusedFunc", "other_prog", "timer_fn"},
		},
		{
			name:    "exported functions are the programs, reported in name order",
			placed:  map[string]string{"entry": "xdp", "other_prog": "tc"},
			verbose: true,
			wantLog: "[transform] auto-detected 2 programs: [entry other_prog]\n" +
				"[transform] keeping program: entry\n[transform] keeping program: other_prog\n",
			wantPrograms: []string{"entry", "other_prog"},
			wantRemoved:  []string{"main.unusedFunc", "timer_fn"},
		},
		{
			name:         "exported function that is no program is global",
			programs:     map[string]string{"entry": "xdp"},
			exported:     "dead_fn",
			wantPrograms: []string{"entry"},
			wantRemoved:  []string{"main.unusedFunc", "other_prog", "timer_fn"},
		},
		{
			name:         "exported function nothing calls is removed",
			programs:     map[string]string{"entry": "xdp"},
			exported:     "timer_fn",
			wantPrograms: []string{"entry"},
			wantRemoved:  []string{"main.unusedFunc", "other_prog", "timer_fn"},
		},
		{
			name:         "quiet without verbose",
			placed:       map[string]string{"entry": "xdp", "other_prog": "tc"},
			wantPrograms: []string{"entry", "other_prog"},
			wantRemoved:  []string{"main.unusedFunc", "timer_fn"},
		},
		{
			name:         "named program in the section the IR places it in",
			programs:     map[string]string{"entry": ""},
			placed:       map[string]string{"entry": "xdp", "other_prog": "tc"},
			wantPrograms: []string{"entry"},
			wantRemoved:  []string{"main.unusedFunc", "other_prog", "timer_fn"},
		},
		{
			name:     "program the package lacks",
			programs: map[string]string{"entry": "xdp", "entyr": "tc"},
			wantErr:  "program entyr is not an exported function of the package",
		},
		{
			name:     "program without a section",
			programs: map[string]string{"entry": ""},
			wantErr:  "program entry has no section",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(extractIR)
			if err != nil {
				t.Fatal(err)
			}
			for name, fn := range m.FunctionsByName() {
				fn.Section = tt.placed[name]
				if name == tt.exported {
					fn.Linkage = ""
				}
			}
			var log bytes.Buffer
			opts := Options{Programs: tt.programs, Verbose: tt.verbose, Stdout: &log, Opt: testOpt(t)}
			err = extractProgramsModule(m, opts, make(programSet))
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
			requireGlobal(t, m, tt.exported)
			// nilPanic's call stays, for panics to rewrite, and its body and what only it used go. The
			// variables of package main stay, with the linkage they had; another package's, which nothing uses, goes.
			requireText(t, ir.Serialize(m), []string{
				"call void @runtime.nilPanic(ptr undef)", "declare void @runtime.nilPanic(ptr)",
				"@main.unused = internal global i32 7", "@main.handlers = global ptr @dead_fn",
			}, []string{"@runtime.heapSize", "@callback", `@"example.com/pkg.unused"`})
		})
	}
}

// requireFunctions fails t unless m defines each of programs, in a section of its own, and each of subprograms, in
// .text, and none of removed.
func requireFunctions(t *testing.T, m *ir.Module, programs, subprograms, removed []string) {
	t.Helper()
	defined := m.FunctionsByName()
	for _, name := range programs {
		if fn := defined[name]; fn == nil || !isProgram(fn) {
			t.Errorf("program %s: want kept, in its section, got %+v", name, fn)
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

// requireGlobal fails t unless exported is the only function of m that is global, with weak linkage, if m defines it.
func requireGlobal(t *testing.T, m *ir.Module, exported string) {
	t.Helper()
	for _, fn := range m.Functions {
		if global := isGlobalFunc(fn); global != (fn.Name == exported) || global && fn.Linkage != "weak" {
			t.Errorf("%s has linkage %q, and is global: %v", fn.Name, fn.Linkage, global)
		}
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
@license = internal global [4 x i8] c"MIT\00", section "license"
`)
	if err != nil {
		t.Fatal(err)
	}
	kept, internal := exportKeptGlobals(m)
	if want := []string{"main.count", "main.events", "example.com/pkg.counts", "main.ops", "main.handlers", "license"}; !slices.Equal(kept, want) {
		t.Errorf("exportKeptGlobals() kept = %q, want %q", kept, want)
	}
	if want := []string{"main.count", "main.events", "example.com/pkg.counts", "main.ops", "license"}; !slices.Equal(internal, want) {
		t.Errorf("exportKeptGlobals() internal = %q, want %q", internal, want)
	}
	wantLinkage := map[string]string{
		"main.count": "global", "main.events": "global", "example.com/pkg.counts": "global", "main.ops": "global",
		"main.handlers": "global", "main$string": "internal unnamed_addr constant",
		"example.com/pkg.unused": "internal global", "main.extern": "external global", "license": "global",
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

func TestPlaceFunctions(t *testing.T) {
	tests := []struct {
		name            string
		funcs           []*ir.Function
		sections        map[string]string
		programType     string
		wantSections    []string
		wantSubprograms []string
		wantErr         string
	}{
		{
			name: "programs in their sections and the rest in .text",
			funcs: []*ir.Function{
				{Name: "prog"}, {Name: "running", Section: "struct_ops/running"}, {Name: "main.helper"},
				{Name: "main.placed", Section: ".text"},
			},
			sections:        map[string]string{"prog": "xdp"},
			wantSections:    []string{"xdp", "struct_ops/running", ".text", ".text"},
			wantSubprograms: []string{"main.helper", "main.placed"},
		},
		{
			name:    "program without a section",
			funcs:   []*ir.Function{{Name: "prog"}, {Name: "running", Section: "struct_ops/running"}},
			wantErr: "program prog has no section",
		},
		{
			name: "function in a section of its own that is no program",
			funcs: []*ir.Function{
				{Name: "prog"}, {Name: "running", Section: "struct_ops/running"},
				{Name: "main.hot", Section: ".text.hot"},
			},
			sections: map[string]string{"prog": "xdp"},
			wantErr:  "function main.hot is in section .text.hot, but it is no program",
		},
		{
			name: "every program that is not of the program type",
			funcs: []*ir.Function{
				{Name: "prog", Section: "xdp"}, {Name: "running", Section: "struct_ops/running"}, {Name: "main.helper"},
			},
			programType: "tc",
			wantErr: "2 problems:\n  program prog is in section xdp, which is not of Config.ProgramType \"tc\"\n" +
				"  program running is in section struct_ops/running, which is not of Config.ProgramType \"tc\"",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Functions: tt.funcs}
			got, err := placeFunctions(m, programSet{"prog": true, "running": true}, tt.sections, tt.programType)
			if tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("placeFunctions error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if want := tt.wantSubprograms; !slices.Equal(slices.Sorted(maps.Keys(got)), want) {
				t.Errorf("placeFunctions() = %v, want %v", got, want)
			}
			for i, fn := range m.Functions {
				if fn.Section != tt.wantSections[i] {
					t.Errorf("%s in section %q, want %q", fn.Name, fn.Section, tt.wantSections[i])
				}
			}
		})
	}
}

func TestAssignProgramSection(t *testing.T) {
	tests := []struct {
		name        string
		section     string
		sec         string
		programType string
		wantSection string
		wantErr     string
	}{
		{name: "section from map", sec: "kprobe/sys_connect", wantSection: "kprobe/sys_connect"},
		{name: "program without a section", wantErr: "program prog has no section"},
		{name: "program keeps its section", section: "struct_ops/prog", wantSection: "struct_ops/prog"},
		{name: "mapped to the section it has", section: "xdp", sec: "xdp", wantSection: "xdp"},
		{
			name: "mapped to a section other than the one it has", section: "xdp", sec: "xdp/other", wantSection: "xdp",
			wantErr: "program prog is in section xdp, so it cannot be mapped to xdp/other",
		},
		{
			name: "mapped to a struct_ops section without a variable that holds it", sec: "struct_ops.s/prog",
			wantErr: "program prog is mapped to section struct_ops.s/prog, but no bpf.StructOps variable holds it",
		},
		{name: "section from map, of the type", sec: "kprobe/sys_connect", programType: "kprobe", wantSection: "kprobe/sys_connect"},
		{name: "its own section, of the type", section: "xdp", programType: "xdp", wantSection: "xdp"},
		{
			name: "its own section, not of the type", section: "xdp", programType: "tc", wantSection: "xdp",
			wantErr: `program prog is in section xdp, which is not of Config.ProgramType "tc"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{Name: "prog", Section: tt.section}
			err := assignProgramSection(fn, tt.sec, tt.programType)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("assignProgramSection error = %v, want %q", err, tt.wantErr)
			}
			if fn.Section != tt.wantSection {
				t.Errorf("Section = %q, want %q", fn.Section, tt.wantSection)
			}
		})
	}
}

func TestAddPrograms(t *testing.T) {
	tests := []struct {
		name    string
		funcs   []*ir.Function
		globals []*ir.Global
		names   []string
		held    []string // the programs variables hold
		wantSet programSet
		wantErr string
	}{
		{
			name:    "explicit valid names",
			funcs:   []*ir.Function{{Name: "my_prog"}, {Name: "runtime.run"}},
			names:   []string{"my_prog"},
			wantSet: programSet{"my_prog": true},
		},
		{
			name: "explicit missing name lists the exported functions",
			funcs: []*ir.Function{
				{Name: "zeta"}, {Name: "my_prog"}, {Name: "runtime.run"},
				{Name: "main.helper", Linkage: "internal", RetType: "i32", Params: "ptr %context"},
			},
			names:   []string{"my_porg"},
			wantErr: "program my_porg is not an exported function of the package; its exported functions are my_prog, zeta",
		},
		{
			name:    "explicit missing name in a package without exports",
			funcs:   []*ir.Function{{Name: "runtime.run"}},
			names:   []string{"my_prog"},
			wantErr: "program my_prog is not an exported function of the package; it exports no functions",
		},
		{
			name:    "explicit name of a function that is not exported",
			funcs:   []*ir.Function{{Name: "my_prog"}, {Name: "main.helper", Linkage: "internal", Params: "ptr %context"}},
			names:   []string{"main.helper"},
			wantErr: "program main.helper is not an exported function of the package; its exported functions are my_prog",
		},
		{
			name:    "auto-detect skips runtime",
			funcs:   []*ir.Function{{Name: "handle"}, {Name: "runtime.run"}},
			wantSet: programSet{"handle": true},
		},
		{
			name:    "all runtime returns error",
			funcs:   []*ir.Function{{Name: "runtime.run"}},
			wantErr: "the package exports no functions, so it has no programs",
		},
		{
			name:    "explicit names keep the programs variables hold",
			funcs:   []*ir.Function{{Name: "my_prog"}, {Name: "running", Section: "struct_ops/running"}, {Name: "main.helper"}},
			names:   []string{"my_prog"},
			held:    []string{"running"},
			wantSet: programSet{"my_prog": true, "running": true},
		},
		{
			name:    "auto-detect with a program a variable holds",
			funcs:   []*ir.Function{{Name: "tracker"}, {Name: "parse"}},
			held:    []string{"parse"},
			wantSet: programSet{"tracker": true, "parse": true},
		},
		{
			name:    "no programs with a struct_ops map",
			funcs:   []*ir.Function{{Name: "runtime.run"}},
			globals: []*ir.Global{{Name: "main.minimalSched", Section: structOpsSection}},
			wantSet: programSet{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Functions: tt.funcs, Globals: tt.globals}
			programs := make(programSet)
			for _, name := range tt.held {
				programs[name] = true
			}
			err := addPrograms(m, tt.names, programs)
			if tt.wantErr != "" || err != nil {
				if err == nil || tt.wantErr == "" || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("addPrograms error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if !maps.Equal(programs, tt.wantSet) {
				t.Errorf("programs = %v, want %v", programs, tt.wantSet)
			}
		})
	}
}
