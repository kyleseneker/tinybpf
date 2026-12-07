package transform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// mapArgumentsGlobals are the variables of TestMapArgumentsModule's and TestNotMap's cases: a map, and a variable.
const mapArgumentsGlobals = `@counts = global { ptr, ptr, ptr, ptr, ptr, ptr } zeroinitializer, section ".maps", align 8
@total = global i64 0, align 8

`

func TestMapArgumentsModule(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr []string
	}{
		{
			name: "map",
			body: "  %0 = call ptr inttoptr (i64 1 to ptr)(ptr nonnull @counts, ptr %key)",
		},
		{
			name: "variable, at the line of the program that inlined the map's method",
			body: "  %0 = call ptr inttoptr (i64 1 to ptr)(ptr nonnull @total, ptr %key), !dbg !33",
			wantErr: []string{
				"bpf_map_lookup_elem is given variable total, not a map (probe.go:7)",
			},
		},
		{
			name: "local variable, as the map argument after the first",
			body: "  %m = alloca [48 x i8], align 8\n" +
				"  %0 = call i64 inttoptr (i64 12 to ptr)(ptr %ctx, ptr %m, i32 0), !dbg !11",
			wantErr: []string{"bpf_tail_call is given a local variable, not a map (probe.go:7)"},
		},
		{
			name: "helper without a map",
			body: "  %0 = call i64 inttoptr (i64 14 to ptr)()",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := mapArgumentsGlobals + "define i32 @prog(ptr %ctx, ptr %key) !dbg !10 {\nentry:\n" + tt.body +
				"\n  ret i32 0\n}\n" + panicsMetaOnly() + inlinedMeta
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			err = mapArgumentsModule(m)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("mapArgumentsModule() = %v, want nil", err)
				}
				return
			}
			var errs *diag.Errors
			if !errors.As(err, &errs) {
				t.Fatalf("mapArgumentsModule() = %v, want diag.Errors", err)
			}
			var got []string
			for _, e := range errs.Errs {
				got = append(got, e.Error())
			}
			if !slices.Equal(got, tt.wantErr) {
				t.Errorf("errors = %q, want %q", got, tt.wantErr)
			}
			if errs.Stage != diag.StageOpt || errs.PassName != "map-arguments" || !strings.Contains(errs.Hint, "m := counts") {
				t.Errorf("stage, pass, hint = %v, %q, %q", errs.Stage, errs.PassName, errs.Hint)
			}
		})
	}
}

// panicsMetaOnly returns the debug information of panicsIR, the lines that start with !.
func panicsMetaOnly() string {
	var meta []string
	for _, line := range strings.Split(panicsIR, "\n") {
		if strings.HasPrefix(line, "!") {
			meta = append(meta, line)
		}
	}
	return "\n" + strings.Join(meta, "\n") + "\n"
}

func TestMapArgument(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantID  int64
		wantArg string
		wantOK  bool
	}{
		{"first argument", "  %0 = call ptr inttoptr (i64 1 to ptr)(ptr nonnull @counts, ptr %key)", 1, "@counts", true},
		{"second argument", "  %0 = call i64 inttoptr (i64 25 to ptr)(ptr %ctx, ptr @events, i64 0, ptr %key, i64 4)", 25, "@events", true},
		{"helper without a map", "  %0 = call i64 inttoptr (i64 14 to ptr)()", 0, "", false},
		{"too few arguments", "  %0 = call i64 inttoptr (i64 12 to ptr)(ptr %ctx)", 0, "", false},
		{"not a helper", "  %0 = call i64 @main.f(ptr @counts)", 0, "", false},
		{"not a call", "  %0 = load i64, ptr @total, align 8", 0, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @g(ptr %ctx, ptr %key) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			ir.EnsureBlocks(m.Functions[0])
			id, arg, ok := mapArgument(m.Functions[0].Blocks[0].Instructions[0])
			if id != tt.wantID || arg != tt.wantArg || ok != tt.wantOK {
				t.Errorf("mapArgument() = %d, %q, %v, want %d, %q, %v", id, arg, ok, tt.wantID, tt.wantArg, tt.wantOK)
			}
		})
	}
}

func TestOperandValue(t *testing.T) {
	tests := []struct {
		arg  string
		want string
	}{
		{"ptr @counts", "@counts"},
		{"ptr nonnull dereferenceable_or_null(32) %2", "%2"},
		{`ptr @"example.com/pkg.Counts"`, `@"example.com/pkg.Counts"`},
		{"ptr getelementptr inbounds (i8, ptr @total, i64 8)", "@total"},
		{"ptr null", "null"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.arg, func(t *testing.T) {
			if got := operandValue(tt.arg); got != tt.want {
				t.Errorf("operandValue(%q) = %q, want %q", tt.arg, got, tt.want)
			}
		})
	}
}

func TestNotMap(t *testing.T) {
	tests := []struct {
		name string
		body string // defines %v
		v    string
		want string
	}{
		{"map", "", "@counts", ""},
		{"variable", "", "@total", "variable total"},
		{"function", "", "@g", ""},
		{"nil", "", "null", "nil"},
		{"parameter", "", "%p", ""},
		{"local variable", "  %v = alloca [48 x i8], align 8", "%v", "a local variable"},
		{"getelementptr of a variable", "  %v = getelementptr inbounds i8, ptr @total, i64 8", "%v", "variable total"},
		{"select between maps", "  %v = select i1 %c, ptr @counts, ptr @counts", "%v", ""},
		{"select of a variable", "  %v = select i1 %c, ptr @counts, ptr @total", "%v", "variable total"},
		{"phi of maps", "  br label %next\nnext:\n  %v = phi ptr [ @counts, %entry ], [ %v, %next ]", "%v", ""},
		{"phi of a local variable", "  %a = alloca i64, align 8\n  br label %next\nnext:\n" +
			"  %v = phi ptr [ @counts, %entry ], [ %a, %next ]", "%v", "a local variable"},
		{"load", "  %v = load ptr, ptr %p, align 8", "%v", ""},
		{"result of a lookup", "  %v = call ptr inttoptr (i64 1 to ptr)(ptr @counts, ptr %p)", "%v", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(mapArgumentsGlobals + "define void @g(ptr %p, i1 %c) {\nentry:\n" + tt.body +
				"\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			globals := make(map[string]*ir.Global)
			for _, g := range m.Globals {
				globals[g.Name] = g
			}
			defs := make(map[string]*ir.Instruction)
			ir.EnsureBlocks(m.Functions[0])
			for _, block := range m.Functions[0].Blocks {
				for _, inst := range block.Instructions {
					defs[inst.SSAName] = inst
				}
			}
			if got := notMap(tt.v, defs, globals, make(map[string]bool)); got != tt.want {
				t.Errorf("notMap(%q) = %q, want %q", tt.v, got, tt.want)
			}
		})
	}
}

func TestChosenValues(t *testing.T) {
	tests := []struct {
		raw  string
		want []string
	}{
		{"  %v = phi ptr [ @a, %entry ], [ %b, %loop ]", []string{"@a", "%b"}},
		{"  %v = select i1 %c, ptr @a, ptr %b, !dbg !4", []string{"@a", "%b"}},
		{"  %v = load ptr, ptr %p, align 8", nil},
		{"  call void @f()", nil},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			if got := chosenValues(tt.raw); !slices.Equal(got, tt.want) {
				t.Errorf("chosenValues(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}
