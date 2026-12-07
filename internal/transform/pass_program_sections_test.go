package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestAssignProgramSectionsModule(t *testing.T) {
	tests := []struct {
		name         string
		fn           *ir.Function
		sections     map[string]string
		wantSection  string
		wantModified bool
		wantErr      string
	}{
		{
			name:         "section from map",
			fn:           &ir.Function{Name: "kprobe_connect", Raw: "define i32 @kprobe_connect(ptr %ctx) #0 {"},
			sections:     map[string]string{"kprobe_connect": "kprobe/sys_connect"},
			wantSection:  "kprobe/sys_connect",
			wantModified: true,
		},
		{
			name:    "program without a section",
			fn:      &ir.Function{Name: "xdp_prog", Raw: "define i32 @xdp_prog(ptr %ctx) {"},
			wantErr: "program xdp_prog has no section",
		},
		{
			name:        "struct_ops program keeps its section",
			fn:          &ir.Function{Name: "sched_init", Section: "struct_ops/sched_init", Raw: `define i32 @sched_init(ptr %ctx) section "struct_ops/sched_init" {`},
			wantSection: "struct_ops/sched_init",
		},
		{
			name:        "mapped to the section it has",
			fn:          &ir.Function{Name: "xdp_prog", Section: "xdp", Raw: `define i32 @xdp_prog(ptr %ctx) section "xdp" {`},
			sections:    map[string]string{"xdp_prog": "xdp"},
			wantSection: "xdp",
		},
		{
			name:        "mapped to a section other than the one it has",
			fn:          &ir.Function{Name: "xdp_prog", Section: "xdp", Raw: `define i32 @xdp_prog(ptr %ctx) section "xdp" {`},
			sections:    map[string]string{"xdp_prog": "xdp/other"},
			wantSection: "xdp",
			wantErr:     "program xdp_prog is in section xdp, so it cannot be mapped to xdp/other",
		},
		{
			name:        "struct_ops program mapped to another section",
			fn:          &ir.Function{Name: "sched_init", Section: "struct_ops/sched_init", Raw: `define i32 @sched_init(ptr %ctx) section "struct_ops/sched_init" {`},
			sections:    map[string]string{"sched_init": "kprobe/sched_init"},
			wantSection: "struct_ops/sched_init",
			wantErr:     "program sched_init is in section struct_ops/sched_init, so it cannot be mapped to kprobe/sched_init",
		},
		{
			name:        "subprogram is not a program",
			fn:          &ir.Function{Name: "main.helper", Section: ".text", Raw: `define internal i32 @main.helper(ptr %context) section ".text" {`},
			wantSection: ".text",
		},
		{
			name:     "program left out by Programs",
			fn:       &ir.Function{Name: "tc_prog", Removed: true, Raw: "define i32 @tc_prog(ptr %ctx) {"},
			sections: map[string]string{"tc_prog": "tc"},
		},
		{
			name:     "section for a function the module lacks",
			fn:       &ir.Function{Name: "xdp_prog", Removed: true, Raw: "define i32 @xdp_prog(ptr %ctx) {"},
			sections: map[string]string{"xdp_porg": "xdp"},
			wantErr:  "section xdp is mapped to xdp_porg, which is not a function of the program's package",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{
				Functions: []*ir.Function{tt.fn},
				Entries:   []ir.TopLevelEntry{{Kind: ir.TopFunction, Function: tt.fn, Removed: tt.fn.Removed}},
			}
			err := assignProgramSectionsModule(m, tt.sections)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("assignProgramSectionsModule error = %v, want %q", err, tt.wantErr)
			}
			if tt.fn.Section != tt.wantSection {
				t.Errorf("Section = %q, want %q", tt.fn.Section, tt.wantSection)
			}
			if tt.fn.Modified != tt.wantModified {
				t.Errorf("Modified = %v, want %v", tt.fn.Modified, tt.wantModified)
			}
		})
	}
}
