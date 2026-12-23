package transform

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestRewriteHelpersModule(t *testing.T) {
	const bpfPkg = `@"github.com/kyleseneker/tinybpf/bpf.`
	tests := []struct {
		name   string
		src    string
		want   []string
		absent []string
	}{
		{
			name: "camel case helper",
			src:  "define i64 @prog() {\nentry:\n  %0 = call i64 @main.bpfGetCurrentUidGid(ptr undef)\n  ret i64 %0\n}\n",
			want: []string{"%0 = call i64 inttoptr (i64 15 to ptr)()"},
		},
		{
			name: "Go initialisms",
			src:  "define i64 @prog() {\nentry:\n  %0 = call i64 @main.bpfGetCurrentUIDGID(ptr undef)\n  ret i64 %0\n}\n",
			want: []string{"%0 = call i64 inttoptr (i64 15 to ptr)()"},
		},
		{
			name: "snake case helper",
			src:  "define i64 @prog() {\nentry:\n  %0 = call i64 @main.bpf_get_current_uid_gid(ptr undef)\n  ret i64 %0\n}\n",
			want: []string{"%0 = call i64 inttoptr (i64 15 to ptr)()"},
		},
		{
			name: "bpf package helper",
			src: "declare i64 " + bpfPkg + "GetCurrentUIDGID\"(ptr)\n\n" +
				"define i64 @prog() {\nentry:\n  %0 = call i64 " + bpfPkg + "GetCurrentUIDGID\"(ptr undef)\n  ret i64 %0\n}\n",
			want: []string{"%0 = call i64 inttoptr (i64 15 to ptr)()"},
		},
		{
			name: "bpf package function with a body is not a helper",
			src: "define i64 " + bpfPkg + "Printk\"(ptr %format, i64 %len, ptr %context) {\nentry:\n  ret i64 0\n}\n\n" +
				"define i64 @prog() {\nentry:\n  %0 = call i64 " + bpfPkg + "Printk\"(ptr null, i64 0, ptr undef)\n  ret i64 %0\n}\n",
			want: []string{"%0 = call i64 " + bpfPkg + "Printk\"(ptr null, i64 0, ptr undef)"},
		},
		{
			name: "main function with a body is not a helper",
			src: "define i64 @main.bpfWrapper(ptr %context) {\nentry:\n  ret i64 0\n}\n\n" +
				"define i64 @prog() {\nentry:\n  %0 = call i64 @main.bpfWrapper(ptr undef)\n  ret i64 %0\n}\n",
			want: []string{"%0 = call i64 @main.bpfWrapper(ptr undef)"},
		},
		{
			name: "unexported bpf package marker is not a helper",
			src: "declare i32 " + bpfPkg + "coreTypeInfo\"(ptr, i64, ptr)\n\n" +
				"define i32 @prog() {\nentry:\n  %0 = call i32 " + bpfPkg + "coreTypeInfo\"(ptr null, i64 0, ptr undef)\n  ret i32 %0\n}\n",
			want:   []string{"%0 = call i32 " + bpfPkg + "coreTypeInfo\"(ptr null, i64 0, ptr undef)"},
			absent: []string{"inttoptr"},
		},
		{
			name: "tail calls are not merged",
			src: "define i64 @prog() {\nentry:\n  call void " + bpfPkg + "TailCall\"(ptr null, ptr null, i32 1, ptr undef), !dbg !5\n" +
				"  call void " + bpfPkg + "TailCall\"(ptr null, ptr null, i32 2, ptr undef) #3\n  ret i64 0\n}\n",
			want: []string{
				"call void inttoptr (i64 12 to ptr)(ptr null, ptr null, i32 1) nomerge, !dbg !5",
				"call void inttoptr (i64 12 to ptr)(ptr null, ptr null, i32 2) nomerge #3",
			},
		},
		{
			name: "map update result is its lower 32 bits sign-extended, as kernels before 6.4 leave the upper ones zero",
			src: "define i64 @prog() {\nentry:\n  %0 = call i64 @main.bpfMapUpdateElem(ptr null, ptr null, ptr null, i64 1, ptr undef)\n" +
				"  %1 = icmp eq i64 %0, -17\n  ret i64 %0\n}\n",
			want: []string{
				"%helper.0 = call i64 inttoptr (i64 2 to ptr)(ptr null, ptr null, ptr null, i64 1)",
				"%helper.0.lo = trunc i64 %helper.0 to i32", "%0 = sext i32 %helper.0.lo to i64", "%1 = icmp eq i64 %0, -17",
			},
		},
		{
			name: "each sign-extended result gets its own name",
			src: "define i64 @prog() {\nentry:\n  %0 = call i64 @main.bpfMapDeleteElem(ptr null, ptr null, ptr undef)\n" +
				"  %1 = call i64 @main.bpfMapPushElem(ptr null, ptr null, i64 0, ptr undef)\n  ret i64 %1\n}\n",
			want: []string{"%0 = sext i32 %helper.0.lo to i64", "%1 = sext i32 %helper.1.lo to i64"},
		},
		{
			name:   "unused map update result",
			src:    "define void @prog() {\nentry:\n  call i64 @main.bpfMapUpdateElem(ptr null, ptr null, ptr null, i64 0, ptr undef)\n  ret void\n}\n",
			want:   []string{"call i64 inttoptr (i64 2 to ptr)(ptr null, ptr null, ptr null, i64 0)"},
			absent: []string{"sext"},
		},
		{
			name:   "helper whose result is 64 bits on every kernel",
			src:    "define i64 @prog() {\nentry:\n  %0 = call i64 @main.bpfKtimeGetNs(ptr undef)\n  ret i64 %0\n}\n",
			want:   []string{"%0 = call i64 inttoptr (i64 5 to ptr)()"},
			absent: []string{"sext"},
		},
		{
			name:   "CO-RE intrinsic and kfunc are not helpers",
			src:    "define i64 @prog() {\nentry:\n  %0 = call i32 @\"github.com/kyleseneker/tinybpf/bpf.CoreFieldExists\"(ptr null, ptr undef)\n  %1 = call ptr @main.bpfKfuncBpfTaskFromPid(i32 1, ptr undef)\n  ret i64 0\n}\n",
			want:   []string{"bpf.CoreFieldExists\"(", "@main.bpfKfuncBpfTaskFromPid("},
			absent: []string{"inttoptr"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			if err := rewriteHelpersModule(m); err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in:\n%s", want, out)
				}
			}
			for _, absent := range tt.absent {
				if strings.Contains(out, absent) {
					t.Errorf("unexpected %q in:\n%s", absent, out)
				}
			}
		})
	}
}

func TestRewriteHelpersMultiError(t *testing.T) {
	tests := []struct {
		name       string
		bodyLines  []string
		wantCount  int
		wantSubstr []string
	}{
		{
			name: "two unknown helpers collected",
			bodyLines: []string{
				"  %0 = call i64 @main.bpfFakeHelperAlpha(ptr undef)",
				"  %1 = call i64 @main.bpfFakeHelperBeta(ptr undef)",
			},
			wantCount:  2,
			wantSubstr: []string{"bpfFakeHelperAlpha", "bpfFakeHelperBeta"},
		},
		{
			name: "fuzzy suggestion included",
			bodyLines: []string{
				"  %0 = call i64 @main.bpfMapLookpElem(ptr undef)",
			},
			wantCount:  1,
			wantSubstr: []string{"did you mean"},
		},
		{
			name: "valid helper no error",
			bodyLines: []string{
				"  %0 = call i64 @main.bpfGetCurrentPidTgid(ptr undef)",
			},
			wantCount: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @f() {\n" + strings.Join(tt.bodyLines, "\n") + "\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			err = rewriteHelpersModule(m)
			if tt.wantCount == 0 {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error")
			}
			var merr *diag.Errors
			if !errors.As(err, &merr) {
				t.Fatalf("expected *diag.Errors, got %T: %v", err, err)
			}
			if len(merr.Errs) != tt.wantCount {
				t.Fatalf("expected %d errors, got %d: %v", tt.wantCount, len(merr.Errs), merr.Errs)
			}
			msg := err.Error()
			for _, sub := range tt.wantSubstr {
				if !strings.Contains(msg, sub) {
					t.Errorf("missing %q in error:\n%s", sub, msg)
				}
			}
			if !diag.IsStage(err, diag.StageTransform) {
				t.Error("expected StageTransform")
			}
		})
	}
}

// callInst returns the first instruction of the last function a module of src defines, and the module.
func callInst(t *testing.T, src string) (*ir.Instruction, *ir.Module) {
	t.Helper()
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	fn := m.Functions[len(m.Functions)-1]
	return fn.Blocks[0].Instructions[0], m
}

func TestRewriteHelperInst(t *testing.T) {
	tests := []struct {
		name       string
		call       string
		defined    map[string]*ir.Function
		wantID     int64
		wantCallee string
		wantErr    string
	}{
		{"helper", "%0 = call i64 @main.bpfMapUpdateElem(ptr null, ptr null, ptr null, i64 0, ptr undef)", nil, 2, "inttoptr (i64 2 to ptr)", ""},
		{"function with a body", "%0 = call i64 @main.bpfWrapper(ptr undef)", map[string]*ir.Function{"main.bpfWrapper": {}}, 0, "main.bpfWrapper", ""},
		{"unknown helper", "%0 = call i64 @main.bpfMapUpdateElm(ptr undef)", nil, 0, "main.bpfMapUpdateElm", "did you mean"},
		{"helper of another package", `%0 = call i64 @"example.com/lib.bpfGetCurrentPidTgid"(ptr undef)`, nil, 14,
			"inttoptr (i64 14 to ptr)", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst, m := callInst(t, "define i64 @prog() {\nentry:\n  "+tt.call+"\n  ret i64 0\n}\n")
			id, err := rewriteHelperInst(m, inst, tt.defined)
			if (err != nil) != (tt.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("rewriteHelperInst() error = %v, want one containing %q", err, tt.wantErr)
			}
			if id != tt.wantID || inst.Call.Callee != tt.wantCallee || inst.Call.Indirect != (tt.wantID != 0) {
				t.Errorf("rewriteHelperInst() = %d, callee %q, indirect %v; want %d, callee %q", id, inst.Call.Callee,
					inst.Call.Indirect, tt.wantID, tt.wantCallee)
			}
		})
	}
}

func TestHelperName(t *testing.T) {
	tests := []struct {
		name    string
		defined map[string]*ir.Function
		want    string
		wantOK  bool
	}{
		{"main.bpfGetCurrentPidTgid", nil, "bpfGetCurrentPidTgid", true},
		{"example.com/lib.bpfGetCurrentPidTgid", nil, "bpfGetCurrentPidTgid", true},
		{"github.com/kyleseneker/tinybpf/bpf.GetCurrentPidTgid", nil, "bpfGetCurrentPidTgid", true},
		{"main.bpfWrapper", map[string]*ir.Function{"main.bpfWrapper": {}}, "", false},
		{"main.bpfKfuncBpfTaskFromPid", nil, "bpfKfuncBpfTaskFromPid", false},
		{"main.helper", nil, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := helperName(tt.name, tt.defined); ok != tt.wantOK || ok && got != tt.want {
				t.Errorf("helperName(%q) = %q, %v, want %q, %v", tt.name, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestSignExtendResult(t *testing.T) {
	tests := []struct {
		name     string
		call     string
		helperID int64
		n        int
		wantName string
		want     []string
	}{
		{
			name: "numbered result", call: "%5 = call i64 inttoptr (i64 2 to ptr)(ptr null, ptr null, ptr null, i64 0)", helperID: 2,
			wantName: "%helper.0", want: []string{"%helper.0.lo = trunc i64 %helper.0 to i32", "%5 = sext i32 %helper.0.lo to i64"},
		},
		{
			name: "named result of a later call", call: "%ret = call i64 inttoptr (i64 3 to ptr)(ptr null, ptr null)", helperID: 3, n: 3,
			wantName: "%helper.3", want: []string{"%helper.3.lo = trunc i64 %helper.3 to i32", "%ret = sext i32 %helper.3.lo to i64"},
		},
		{name: "unused result", call: "call i64 inttoptr (i64 2 to ptr)(ptr null, ptr null, ptr null, i64 0)", helperID: 2},
		{name: "helper whose result is 64 bits on every kernel", call: "%0 = call i64 inttoptr (i64 5 to ptr)()", helperID: 5, wantName: "%0"},
		{name: "not a helper", call: "%0 = call i64 @main.bpfWrapper(ptr undef)", wantName: "%0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst, _ := callInst(t, "define i64 @prog() {\nentry:\n  "+tt.call+"\n  ret i64 0\n}\n")
			got := signExtendResult(inst, tt.helperID, tt.n)
			if inst.SSAName != tt.wantName {
				t.Errorf("call named %q, want %q", inst.SSAName, tt.wantName)
			}
			raws := make([]string, len(got))
			for i, g := range got {
				raws[i] = g.String()
			}
			if strings.Join(raws, "\n") != strings.Join(tt.want, "\n") {
				t.Errorf("signExtendResult() = %q, want %q", raws, tt.want)
			}
		})
	}
}

// TestIntResultHelpers checks that the bpf package declares each of intResultHelpers with an int64 result, the i64 that
// signExtendResult sign-extends; a narrower result would leave a negative error positive on kernels before 6.4.
func TestIntResultHelpers(t *testing.T) {
	results := bpfPackageHelpers(t)
	for _, id := range slices.Sorted(maps.Keys(intResultHelpers)) {
		goName := helperGoName(int(id))
		t.Run(goName, func(t *testing.T) {
			if got := results[helperKey(goName)]; got != "int64" {
				t.Errorf("%s returns %q, want int64", goName, got)
			}
		})
	}
}

func TestUnknownHelperErr(t *testing.T) {
	tests := []struct {
		name, loc, want string
	}{
		{"bpfMapUpdateElm", "prog.go:12", "unknown BPF helper bpfMapUpdateElm (prog.go:12); did you mean bpfMapUpdateElem?"},
		{"bpfMapUpdateElm", "", "unknown BPF helper bpfMapUpdateElm; did you mean bpfMapUpdateElem?"},
		{"bpfNothingLikeAHelper", "prog.go:12", "unknown BPF helper bpfNothingLikeAHelper (prog.go:12)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := unknownHelperErr(tt.name, tt.loc).Error(); got != tt.want {
				t.Errorf("unknownHelperErr(%q, %q) = %q, want %q", tt.name, tt.loc, got, tt.want)
			}
		})
	}
}
