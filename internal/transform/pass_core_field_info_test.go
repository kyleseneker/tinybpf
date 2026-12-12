package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// fieldAccess is a relocated access to a bpfCore struct's field, as core-access makes it, whose address is %0.
const fieldAccess = "  %0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreTaskStruct) " +
	"%t, i32 1, i32 1), !llvm.preserve.access.index !2"

func TestRewriteCoreFieldInfoModule(t *testing.T) {
	tests := []struct {
		name    string
		body    []string
		want    string // in the output; "" for no intrinsic
		wantErr string
	}{
		{
			name: "CoreFieldExists",
			body: []string{fieldAccess, "  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists\"(ptr %0, ptr undef)"},
			want: "call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 2)",
		},
		{
			name: "CoreFieldSize",
			body: []string{fieldAccess, "  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldSize\"(ptr %0, ptr undef)"},
			want: "call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 1)",
		},
		{
			name: "CoreFieldOffset",
			body: []string{fieldAccess, "  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldOffset\"(ptr %0, ptr undef)"},
			want: "call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 0)",
		},
		{
			name: "a check the program declares",
			body: []string{fieldAccess, "  %1 = call i32 @main.bpfCoreFieldExists(ptr %0, ptr undef)"},
			wantErr: "bpfCoreFieldExists has no body, and the CO-RE checks are the bpf package's; call one, such as " +
				"bpf.CoreFieldExists",
		},
		{
			name: "a CO-RE marker another pass rewrites",
			body: []string{"  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.coreTypeInfo\"(i64 0, ptr undef)"},
		},
		{
			name:    "an argument that is no field's address",
			body:    []string{"  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldSize\"(ptr %t, ptr undef)"},
			wantErr: "bpf.CoreFieldSize needs the address of a field of a bpfCore struct",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f(ptr %t) {\nentry:\n" + strings.Join(tt.body, "\n") + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			err = rewriteCoreFieldInfoModule(m)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			if tt.want == "" {
				if strings.Contains(out, "preserve.field.info") {
					t.Errorf("output has the field-info intrinsic:\n%s", out)
				}
				return
			}
			if !strings.Contains(out, tt.want) || !strings.Contains(out, fieldInfoIntrinsicDecl) {
				t.Errorf("output has no %q and the intrinsic's declaration:\n%s", tt.want, out)
			}
		})
	}
}

func TestRewriteFieldInfoInst(t *testing.T) {
	tests := []struct {
		name    string
		body    []string
		wantErr bool
	}{
		{name: "a field of a relocated access", body: []string{fieldAccess, "  %1 = call i32 @c(ptr %0, ptr undef)"}},
		{
			name: "a field access in an earlier block, far back",
			body: append(append([]string{fieldAccess}, strings.Split(strings.Repeat("  %x = add i32 1, 1\n", 40), "\n")...),
				"  br label %next", "next:", "  %1 = call i32 @c(ptr %0, ptr undef)"),
		},
		{
			name:    "an address that is not a relocated field access",
			body:    []string{"  %0 = getelementptr inbounds %main.event, ptr %t, i32 0, i32 1", "  %1 = call i32 @c(ptr %0, ptr undef)"},
			wantErr: true,
		},
		{name: "an argument that is not an SSA value", body: []string{"  %1 = call i32 @c(ptr null, ptr undef)"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f(ptr %t) {\nentry:\n" + strings.Join(tt.body, "\n") + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			fn := m.Functions[0]
			last := fn.Blocks[len(fn.Blocks)-1]
			inst := last.Instructions[len(last.Instructions)-2]
			err = rewriteFieldInfoInst(m, fn, inst, "CoreFieldOffset", 0)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, want one: %v", err, tt.wantErr)
			}
			if tt.wantErr {
				if want := "bpf.CoreFieldOffset needs the address of a field of a bpfCore struct read through a typed " +
					"pointer variable"; !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want one with %q", err, want)
				}
				return
			}
			if got, want := inst.String(), "%1 = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 0)"; !strings.Contains(got, want) {
				t.Errorf("instruction = %q, want %q", got, want)
			}
		})
	}
}
