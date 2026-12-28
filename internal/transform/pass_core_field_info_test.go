package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// fieldAccess is a relocated access to a bpfCore struct's field, as core-access makes it, whose address is %0.
const fieldAccess = "  %0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreTaskStruct) " +
	"%t, i32 1, i32 1), !llvm.preserve.access.index !2"

// readBitfieldCall is a call to bpf.CoreReadBitfield, named name, of the field address arg.
func readBitfieldCall(name, arg string) string {
	return "  " + name + " = call i64 @\"github.com/kyleseneker/tinybpf/bpf.CoreReadBitfield\"(ptr " + arg +
		", ptr undef)"
}

// fieldInfoFunc parses body as the entry block of a function of a pointer %t, which the test fails if it can't.
func fieldInfoFunc(t *testing.T, body []string) *ir.Module {
	t.Helper()
	m, err := ir.Parse("define void @f(ptr %t) {\nentry:\n" + strings.Join(body, "\n") + "\n  ret void\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRewriteCoreFieldInfoModule(t *testing.T) {
	tests := []struct {
		name    string
		body    []string
		want    []string // in the output, in order
		wantErr string
	}{
		{
			name: "a check",
			body: []string{fieldAccess, "  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists\"(ptr %0, ptr undef)"},
			want: []string{fieldInfoIntrinsicDecl, "%1 = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 2)"},
		},
		{
			name: "two bit field reads, each after its relocations",
			body: []string{fieldAccess, readBitfieldCall("%1", "%0"), readBitfieldCall("%2", "%0")},
			want: []string{
				fieldInfoIntrinsicDecl,
				"%bitfield.0.offset = ", "%bitfield.0.rshift = ", "%1 = call i64 @\"github.com/kyleseneker/tinybpf/bpf.coreReadBitfield\"",
				"%bitfield.1.offset = ", "%bitfield.1.rshift = ", "%2 = call i64 @\"github.com/kyleseneker/tinybpf/bpf.coreReadBitfield\"",
			},
		},
		{
			name: "the offset of a field in an element at an index that is not a constant, of an array in another",
			body: []string{
				fieldAccess,
				"  %1 = getelementptr i8, ptr %0, i64 %element.0.offset",
				"  %2 = getelementptr i8, ptr %1, i64 %element.1.offset",
				"  %3 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreRlimit) %2, i32 1, i32 1)",
				"  %4 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldOffset\"(ptr %3, ptr undef), !dbg !7",
			},
			want: []string{
				"  %field.0.0 = call i32 @llvm.bpf.preserve.field.info.p0(ptr %3, i64 0)\n  %field.0.0.sum = add i32 0, %field.0.0\n",
				"  %field.0.1 = trunc i64 %element.1.offset to i32\n  %field.0.1.sum = add i32 %field.0.0.sum, %field.0.1\n",
				"  %field.0.2 = trunc i64 %element.0.offset to i32\n  %field.0.2.sum = add i32 %field.0.1.sum, %field.0.2\n",
				"  %field.0.3 = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 0)\n  %4 = add i32 %field.0.2.sum, %field.0.3, !dbg !7\n",
			},
		},
		{
			name: "no CO-RE field function",
			body: []string{"  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.coreTypeInfo\"(i64 0, ptr undef)"},
		},
		{
			name: "each call that fails",
			body: []string{
				"  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldSize\"(ptr %t, ptr undef)",
				readBitfieldCall("%2", "%t"),
			},
			wantErr: "bpf.CoreReadBitfield needs the address",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := fieldInfoFunc(t, tt.body)
			err := rewriteCoreFieldInfoModule(m)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), "bpf.CoreFieldSize") {
					t.Fatalf("error = %v, want one with %q and bpf.CoreFieldSize", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			if len(tt.want) == 0 && strings.Contains(out, "preserve.field.info") {
				t.Errorf("output has the field-info intrinsic:\n%s", out)
			}
			rest := out
			for _, w := range tt.want {
				i := strings.Index(rest, w)
				if i < 0 {
					t.Fatalf("output has no %q after what came before it:\n%s", w, out)
				}
				rest = rest[i+len(w):]
			}
		})
	}
}

func TestRewriteFieldInfoCall(t *testing.T) {
	tests := []struct {
		name      string
		call      string
		want      string // the call after the rewrite, or "" if unchanged
		wantInfos int
		wantErr   string
	}{
		{
			name: "CoreFieldExists",
			call: "  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists\"(ptr %0, ptr undef)",
			want: "%1 = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 2)",
		},
		{
			name: "CoreFieldSize",
			call: "  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldSize\"(ptr %0, ptr undef)",
			want: "%1 = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 1)",
		},
		{
			name: "CoreFieldOffset",
			call: "  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldOffset\"(ptr %0, ptr undef)",
			want: "%1 = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 0)",
		},
		{
			name:      "CoreReadBitfield",
			call:      readBitfieldCall("%1", "%0"),
			want:      "%1 = call i64 @\"github.com/kyleseneker/tinybpf/bpf.coreReadBitfield\"(ptr %t, ",
			wantInfos: len(bitfieldInfoKinds),
		},
		{
			name: "a CO-RE marker another pass rewrites",
			call: "  %1 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.coreTypeInfo\"(i64 0, ptr undef)",
		},
		{name: "a helper", call: "  %1 = call i64 @\"github.com/kyleseneker/tinybpf/bpf.KtimeGetNs\"(ptr undef)"},
		{
			name: "a check the program declares",
			call: "  %1 = call i32 @main.bpfCoreFieldExists(ptr %0, ptr undef)",
			wantErr: "bpfCoreFieldExists has no body, and the CO-RE checks are the bpf package's; call one, such as " +
				"bpf.CoreFieldExists",
		},
		{
			name:    "an argument that is no field's address",
			call:    readBitfieldCall("%1", "%t"),
			wantErr: "bpf.CoreReadBitfield needs the address of a field of a bpfCore struct",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := fieldInfoFunc(t, []string{fieldAccess, tt.call})
			fn := m.Functions[0]
			inst := fn.Blocks[0].Instructions[1]
			before := inst.String()
			infos, err := rewriteFieldInfoCall(m, fn, inst, 0)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(infos) != tt.wantInfos {
				t.Errorf("%d instructions before the call, want %d", len(infos), tt.wantInfos)
			}
			got := inst.String()
			if tt.want == "" {
				if got != before {
					t.Errorf("call = %q, want it unchanged", got)
				}
				return
			}
			if !strings.Contains(got, tt.want) {
				t.Errorf("call = %q, want %q", got, tt.want)
			}
			if out := ir.Serialize(m); !strings.Contains(out, fieldInfoIntrinsicDecl) {
				t.Errorf("output has no %q:\n%s", fieldInfoIntrinsicDecl, out)
			}
		})
	}
}

func TestFieldAddress(t *testing.T) {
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
			m := fieldInfoFunc(t, tt.body)
			fn := m.Functions[0]
			last := fn.Blocks[len(fn.Blocks)-1]
			inst := last.Instructions[len(last.Instructions)-2]
			ref, err := fieldAddress(m, fn, inst, "CoreFieldOffset")
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, want one: %v", err, tt.wantErr)
			}
			if tt.wantErr {
				if want := "bpf.CoreFieldOffset needs the address of a field of a bpfCore struct read through a typed " +
					"pointer"; !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want one with %q", err, want)
				}
				return
			}
			if ref != "%0" {
				t.Errorf("fieldAddress = %q, want %%0", ref)
			}
		})
	}
}

func TestReadBitfield(t *testing.T) {
	m := fieldInfoFunc(t, []string{fieldAccess, readBitfieldCall("%1", "%0") + ", !dbg !7"})
	fn := m.Functions[0]
	inst := fn.Blocks[0].Instructions[1]
	infos := readBitfield(fn, inst, "%0", 3)
	var got []string
	for _, info := range infos {
		got = append(got, strings.TrimSpace(info.String()))
	}
	want := []string{
		"%bitfield.3.offset = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 0)",
		"%bitfield.3.size = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 1)",
		"%bitfield.3.signed = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 3)",
		"%bitfield.3.lshift = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 4)",
		"%bitfield.3.rshift = call i32 @llvm.bpf.preserve.field.info.p0(ptr %0, i64 5)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("relocations =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got, want := strings.TrimSpace(inst.String()), "%1 = call i64 @\"github.com/kyleseneker/tinybpf/bpf.coreReadBitfield\""+
		"(ptr %t, i32 %bitfield.3.offset, i32 %bitfield.3.size, i32 %bitfield.3.signed, i32 %bitfield.3.lshift, "+
		"i32 %bitfield.3.rshift, ptr undef), !dbg !7"; got != want {
		t.Errorf("call = %q, want %q", got, want)
	}
}

func TestAccessRoot(t *testing.T) {
	tests := []struct {
		name string
		body []string // the access whose root is wanted is last
		want string
	}{
		{name: "a field of the pointer", body: []string{fieldAccess}, want: "%t"},
		{
			name: "a field of a struct nested by value",
			body: []string{
				fieldAccess,
				"  %1 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreSockCommon) %0, i32 2, i32 2)",
			},
			want: "%t",
		},
		{
			name: "a field of an element of an array",
			body: []string{
				fieldAccess,
				"  %1 = call ptr @llvm.preserve.array.access.index.p0.p0(ptr elementtype([4 x %main.bpfCoreRlimit]) %0, i32 1, i32 2)",
				"  %2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreRlimit) %1, i32 1, i32 1)",
			},
			want: "%t",
		},
		{
			name: "a field of an element at an index that is not a constant",
			body: []string{
				fieldAccess,
				"  %1 = getelementptr i8, ptr %0, i64 %i",
				"  %2 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreRlimit) %1, i32 1, i32 1)",
			},
			want: "%1",
		},
		{
			name: "a pointer that is no access",
			body: []string{"  %p = load ptr, ptr %t"},
			want: "%p",
		},
		{
			name: "a field of a struct a field points to",
			body: []string{
				fieldAccess,
				"  %p = load ptr, ptr %0",
				"  %1 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr elementtype(%main.bpfCoreTaskStruct) %p, i32 0, i32 0)",
			},
			want: "%p",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := fieldInfoFunc(t, tt.body)
			fn := m.Functions[0]
			insts := fn.Blocks[0].Instructions
			if got := accessRoot(fn, insts[len(insts)-2].SSAName); got != tt.want {
				t.Errorf("accessRoot = %q, want %q", got, tt.want)
			}
		})
	}
}
