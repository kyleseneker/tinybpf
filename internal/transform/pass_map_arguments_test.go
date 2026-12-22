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
			if errs.Stage != diag.StageOpt || !strings.Contains(errs.Hint, "m := counts") {
				t.Errorf("stage, hint = %v, %q", errs.Stage, errs.Hint)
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
		name   string
		id     int64
		args   []string
		want   string
		wantOK bool
	}{
		{"first argument", 1, []string{"ptr nonnull @counts", "ptr %key"}, "@counts", true},
		{"second argument", 25, []string{"ptr %ctx", "ptr @events", "i64 0", "ptr %key", "i64 4"}, "@events", true},
		{"helper without a map", 14, nil, "", false},
		{"too few arguments", 12, []string{"ptr %ctx"}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := &ir.CallInst{}
			for _, arg := range tt.args {
				call.Args = append(call.Args, ir.ParseOperand(arg))
			}
			if got, ok := mapArgument(tt.id, call); got != tt.want || ok != tt.wantOK {
				t.Errorf("mapArgument(%d) = %q, %v, want %q, %v", tt.id, got, ok, tt.want, tt.wantOK)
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
			if got := notMap(tt.v, ssaDefs(m.Functions[0]), m.GlobalsByName()); got != tt.want {
				t.Errorf("notMap(%q) = %q, want %q", tt.v, got, tt.want)
			}
		})
	}
}
