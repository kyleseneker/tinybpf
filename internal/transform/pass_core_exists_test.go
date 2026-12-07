package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestAddCoreExistsIntrinsics(t *testing.T) {
	tests := []struct {
		name      string
		field     bool
		wantDecls int
	}{
		{"none needed", false, 0},
		{"field", true, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: []ir.TopLevelEntry{{Kind: ir.TopFunction}}}
			addCoreExistsIntrinsics(m, tt.field)
			decls := 0
			for _, e := range m.Entries {
				if e.Kind == ir.TopDeclare {
					decls++
				}
			}
			if decls != tt.wantDecls {
				t.Errorf("declares = %d, want %d", decls, tt.wantDecls)
			}
		})
	}
}

func TestStripCoreExistsDeclsFromModule(t *testing.T) {
	tests := []struct {
		name        string
		declNames   []string
		wantRemoved []bool
	}{
		{
			name:        "strips core exists decls but keeps others",
			declNames:   []string{"main.bpfCoreFieldExists", "main.bpfCoreTypeExists", "main.bpfGetCurrentPidTgid"},
			wantRemoved: []bool{true, true, false},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var entries []ir.TopLevelEntry
			for _, name := range tt.declNames {
				entries = append(entries, ir.TopLevelEntry{
					Kind:    ir.TopDeclare,
					Declare: &ir.Declare{Name: name},
				})
			}
			m := &ir.Module{Entries: entries}
			stripCoreExistsDeclsFromModule(m)
			for i, want := range tt.wantRemoved {
				if m.Entries[i].Removed != want {
					t.Errorf("%s: Removed = %v, want %v", tt.declNames[i], m.Entries[i].Removed, want)
				}
			}
		})
	}
}

func TestRewriteCoreExistsInFunc(t *testing.T) {
	tests := []struct {
		name      string
		bodyRaw   []string
		wantField bool
		wantErr   string
	}{
		{
			name: "field of a relocated access",
			bodyRaw: []string{
				"entry:",
				"  %0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreTaskStruct) %t, i32 1, i32 1), !llvm.preserve.access.index !2",
				"  %1 = call i32 @main.bpfCoreFieldExists(ptr %0, ptr undef)",
				"  ret i32 %1",
			},
			wantField: true,
		},
		{
			name: "field access in an earlier block, far back",
			bodyRaw: append(append([]string{
				"entry:",
				"  %0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreTaskStruct) %t, i32 1, i32 1), !llvm.preserve.access.index !2",
			}, strings.Split(strings.Repeat("  %x = add i32 1, 1\n", 40), "\n")...),
				"next:",
				"  %1 = call i32 @main.bpfCoreFieldExists(ptr %0, ptr undef)",
				"  ret i32 %1"),
			wantField: true,
		},
		{
			name: "address that is not a relocated field access",
			bodyRaw: []string{
				"entry:",
				"  %0 = getelementptr inbounds %main.event, ptr %e, i32 0, i32 1",
				"  %1 = call i32 @main.bpfCoreFieldExists(ptr %0, ptr undef)",
				"  ret i32 %1",
			},
			wantErr: "bpfCoreFieldExists needs the address of a field of a bpfCore struct",
		},
		{
			name: "argument that is not an SSA value",
			bodyRaw: []string{
				"entry:",
				"  %1 = call i32 @main.bpfCoreFieldExists(ptr null, ptr undef)",
				"  ret i32 %1",
			},
			wantErr: "bpfCoreFieldExists needs the address of a field of a bpfCore struct",
		},
		{
			name: "unparsed bpfCore Exists call produces error",
			bodyRaw: []string{
				"entry:",
				"  call void @main.bpfCoreFieldExists(badargs)",
			},
			wantErr: "bpfCoreFieldExists needs the address of a field of a bpfCore struct",
		},
		{
			name: "bpfCoreTypeExists, whose argument carries no type",
			bodyRaw: []string{
				"entry:",
				"  %0 = call i32 @main.bpfCoreTypeExists(ptr %t, ptr undef)",
				"  ret i32 %0",
			},
			wantErr: "use bpf.CoreTypeExists[T]()",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{Name: "f", BodyRaw: tt.bodyRaw}
			ir.EnsureBlocks(fn)
			var errs []error
			gotField := rewriteCoreExistsInFunc(fn, &errs)
			if tt.wantErr != "" {
				if len(errs) != 1 || !strings.Contains(errs[0].Error(), tt.wantErr) {
					t.Fatalf("errs = %v, want one containing %q", errs, tt.wantErr)
				}
				return
			}
			if len(errs) != 0 {
				t.Fatalf("unexpected errors: %v", errs)
			}
			if gotField != tt.wantField {
				t.Errorf("needField = %v, want %v", gotField, tt.wantField)
			}
			out := ir.Serialize(&ir.Module{Functions: []*ir.Function{fn}, Entries: []ir.TopLevelEntry{{Kind: ir.TopFunction, Function: fn}}})
			if want := "call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 2)"; !strings.Contains(out, want) {
				t.Errorf("output does not contain %q:\n%s", want, out)
			}
		})
	}
}
