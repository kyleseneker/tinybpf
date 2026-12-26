package transform

import (
	"errors"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestRewriteBPFCalls(t *testing.T) {
	const bpfPkg = `@"github.com/kyleseneker/tinybpf/bpf.`
	const module = "define i64 @prog(ptr %ctx) {\nentry:\nBODY  ret i64 0\n}\n"
	tests := []struct {
		name    string
		body    string
		want    string // the body it leaves
		wantErr []string
	}{
		{
			name: "a call becomes its rewrite's instructions",
			body: "  %0 = call i64 " + bpfPkg + "Twice\"(ptr undef), !dbg !5\n",
			want: "  %a = add i64 1, 1\n  %0 = add i64 %a, 0\n",
		},
		{
			name: "a call of an instance of a generic function is removed",
			body: "  %0 = call i64 " + bpfPkg + "Gone[basic:int32]\"(ptr undef)\n",
		},
		{
			name: "other calls are left",
			body: "  %0 = call i64 " + bpfPkg + "TwiceAsMany\"(ptr undef)\n  %1 = call i64 @main.Twice(ptr undef)\n",
			want: "  %0 = call i64 " + bpfPkg + "TwiceAsMany\"(ptr undef)\n  %1 = call i64 @main.Twice(ptr undef)\n",
		},
		{
			name: "each error",
			body: "  %0 = call i64 " + bpfPkg + "Fails\"(ptr undef)\n" +
				"  store ptr " + bpfPkg + "Twice\", ptr %ctx, align 8\n" +
				"  call void @main.each(ptr " + bpfPkg + "Gone[basic:int32]\", ptr undef)\n",
			wantErr: []string{
				"it fails",
				"bpf.Twice is used other than by a call; call it",
				"bpf.Gone is used other than by a call; call it",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parse := func(body string) *ir.Module {
				m, err := ir.Parse(strings.Replace(module, "BODY", body, 1))
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			m := parse(tt.body)
			errs := rewriteBPFCalls(m, map[string]callRewrite{
				"Twice": func(inst *ir.Instruction) ([]*ir.Instruction, error) {
					return []*ir.Instruction{
						ir.ParseInstruction("  %a = add i64 1, 1"), ir.ParseInstruction("  " + inst.SSAName + " = add i64 %a, 0"),
					}, nil
				},
				"Gone":  func(*ir.Instruction) ([]*ir.Instruction, error) { return nil, nil },
				"Fails": func(*ir.Instruction) ([]*ir.Instruction, error) { return nil, errors.New("it fails") },
			})
			if len(errs) != len(tt.wantErr) {
				t.Fatalf("errors = %v, want %q", errs, tt.wantErr)
			}
			for i, want := range tt.wantErr {
				if errs[i].Error() != want {
					t.Errorf("error %d = %q, want %q", i, errs[i], want)
				}
			}
			if got, want := ir.Serialize(m), ir.Serialize(parse(tt.want)); len(errs) == 0 && got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestBPFIdent(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"github.com/kyleseneker/tinybpf/bpf.CanLoop", "CanLoop"},
		{"github.com/kyleseneker/tinybpf/bpf.CoreEnumValue[named:main.bpfCoreCgroupSubsysID]", "CoreEnumValue"},
		{"github.com/kyleseneker/tinybpf/bpf.ksymExists", "ksymExists"},
		{"main.CanLoop", ""},
		{"main.KsymExists[pointer:basic:uint8]", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := bpfIdent(tt.name); got != tt.want {
				t.Errorf("bpfIdent() = %q, want %q", got, tt.want)
			}
		})
	}
}
