package transform

import (
	"bytes"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestExtractProgramsModule(t *testing.T) {
	tests := []struct {
		name        string
		funcs       []*ir.Function
		entries     []ir.TopLevelEntry
		programs    []string
		verbose     bool
		wantOutput  string
		wantSilent  bool
		wantRemoved []bool
	}{
		{
			name:       "verbose logs kept programs",
			funcs:      []*ir.Function{{Name: "my_prog"}},
			programs:   []string{"my_prog"},
			verbose:    true,
			wantOutput: "keeping program: my_prog",
		},
		{
			name:       "verbose logs kept programs in name order",
			funcs:      []*ir.Function{{Name: "prog_c"}, {Name: "prog_a"}, {Name: "prog_b"}},
			verbose:    true,
			wantOutput: "keeping program: prog_a\n[transform] keeping program: prog_b\n[transform] keeping program: prog_c\n",
		},
		{
			name:       "quiet without verbose",
			funcs:      []*ir.Function{{Name: "prog_b"}, {Name: "prog_a"}},
			wantSilent: true,
		},
		{
			name:       "verbose reports the programs it detected, in name order",
			funcs:      []*ir.Function{{Name: "prog_b"}, {Name: "prog_a"}},
			verbose:    true,
			wantOutput: "auto-detected 2 programs: [prog_a prog_b] (use --program to select explicitly)",
		},
		{
			name:  "marks runtime function entries removed",
			funcs: []*ir.Function{{Name: "keep_me"}, {Name: "runtime.run"}},
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "keep_me"}},
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "runtime.run"}},
			},
			wantRemoved: []bool{false, true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Wire up entries to point to the same function objects
			entries := tt.entries
			if entries == nil {
				for _, fn := range tt.funcs {
					entries = append(entries, ir.TopLevelEntry{Kind: ir.TopFunction, Function: fn})
				}
			} else {
				// Sync Function pointers between entries and funcs list
				for i := range entries {
					if entries[i].Function != nil {
						for _, fn := range tt.funcs {
							if fn.Name == entries[i].Function.Name {
								entries[i].Function = fn
							}
						}
					}
				}
			}
			m := &ir.Module{Functions: tt.funcs, Entries: entries}

			var buf bytes.Buffer
			err := extractProgramsModule(m, tt.programs, nil, tt.verbose, &buf)
			if err != nil {
				t.Fatal(err)
			}

			if tt.wantSilent && buf.Len() > 0 {
				t.Errorf("expected no output, got: %q", buf.String())
			}
			if tt.wantOutput != "" && !strings.Contains(buf.String(), tt.wantOutput) {
				t.Errorf("expected output containing %q, got: %q", tt.wantOutput, buf.String())
			}
			for i, want := range tt.wantRemoved {
				if m.Entries[i].Removed != want {
					t.Errorf("entry %d Removed = %v, want %v", i, m.Entries[i].Removed, want)
				}
			}
		})
	}
}

const subprogramIR = `@callback = global ptr @timer_fn
@main.unusedVar = global ptr @dead_fn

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

define internal i32 @main.unused(ptr %context) {
entry:
  ret i32 0
}

define void @runtime.nilPanic(ptr %context) {
entry:
  ret void
}

define i32 @other_prog(ptr %ctx) {
entry:
  ret i32 0
}
`

func TestExtractProgramsKeepsSubprograms(t *testing.T) {
	tests := []struct {
		name         string
		programs     []string
		wantPrograms []string
		wantText     []string
		wantRemoved  []string
	}{
		{
			name:         "explicit program keeps reachable user functions",
			programs:     []string{"entry"},
			wantPrograms: []string{"entry"},
			wantText:     []string{"main.worker", "main.nested", "main.(*event).fill", "timer_fn", "dead_fn"},
			wantRemoved:  []string{"main.unused", "runtime.nilPanic", "other_prog"},
		},
		{
			name:         "auto-detect skips internal functions",
			wantPrograms: []string{"entry", "other_prog"},
			wantText:     []string{"main.worker", "main.nested", "main.(*event).fill", "timer_fn", "dead_fn"},
			wantRemoved:  []string{"main.unused", "runtime.nilPanic"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(subprogramIR)
			if err != nil {
				t.Fatal(err)
			}
			if err := extractProgramsModule(m, tt.programs, nil, false, &bytes.Buffer{}); err != nil {
				t.Fatal(err)
			}
			checkSelection(t, m, tt.wantPrograms, tt.wantText, tt.wantRemoved)
		})
	}
}

func checkSelection(t *testing.T, m *ir.Module, programs, text, removed []string) {
	t.Helper()
	byName := map[string]*ir.Function{}
	for _, fn := range m.Functions {
		byName[fn.Name] = fn
	}
	for _, name := range programs {
		if fn := byName[name]; fn == nil || fn.Removed || fn.Section != "" {
			t.Errorf("program %s: want kept with no section yet, got %+v", name, fn)
		}
	}
	for _, name := range text {
		if fn := byName[name]; fn == nil || fn.Removed || fn.Section != ".text" {
			t.Errorf("subprogram %s: want kept in .text, got %+v", name, fn)
		}
	}
	for _, name := range removed {
		if fn := byName[name]; fn == nil || !fn.Removed {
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

func TestMarkRuntimeGlobalsRemoved(t *testing.T) {
	tests := []struct {
		name        string
		globalNames []string
		wantRemoved []bool
	}{
		{
			name:        "removes runtime, string, and core globals but keeps user globals",
			globalNames: []string{"runtime.scheduler", ".string", "__bpf_core_foo", "my_global"},
			wantRemoved: []bool{true, true, true, false},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var globals []*ir.Global
			var entries []ir.TopLevelEntry
			for _, name := range tt.globalNames {
				g := &ir.Global{Name: name}
				globals = append(globals, g)
				entries = append(entries, ir.TopLevelEntry{Kind: ir.TopGlobal, Global: g})
			}
			m := &ir.Module{Globals: globals, Entries: entries}
			markRuntimeGlobalsRemoved(m)
			for i, want := range tt.wantRemoved {
				if m.Entries[i].Removed != want {
					t.Errorf("%s: Removed = %v, want %v", tt.globalNames[i], m.Entries[i].Removed, want)
				}
			}
		})
	}
}

func TestMarkGlobalRemoved(t *testing.T) {
	tests := []struct {
		name         string
		globalName   string
		wantRemoved0 bool
		wantRemoved1 bool
	}{
		{
			name:         "marks matching global entry removed",
			globalName:   "runtime.scheduler",
			wantRemoved0: true,
			wantRemoved1: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &ir.Global{Name: tt.globalName}
			m := &ir.Module{
				Entries: []ir.TopLevelEntry{
					{Kind: ir.TopGlobal, Global: g},
					{Kind: ir.TopFunction},
				},
			}
			markGlobalRemoved(m, g)
			if m.Entries[0].Removed != tt.wantRemoved0 {
				t.Errorf("entry 0 Removed = %v, want %v", m.Entries[0].Removed, tt.wantRemoved0)
			}
			if m.Entries[1].Removed != tt.wantRemoved1 {
				t.Errorf("entry 1 Removed = %v, want %v", m.Entries[1].Removed, tt.wantRemoved1)
			}
		})
	}
}
