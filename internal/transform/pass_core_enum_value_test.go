package transform

import (
	"strconv"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// enumValueIR is a module whose function @f runs BODY, with the string constants a program passes enum checks.
const enumValueIR = `@"main$string" = internal unnamed_addr constant [14 x i8] c"memory_cgrp_id", align 1
@"main$string.1" = internal unnamed_addr constant [11 x i8] c"cpu_cgrp_id", align 1
@"main$string.2" = internal unnamed_addr constant [5 x i8] c"a\0Ab c", align 1
@main.name = global [3 x i8] c"abc", align 1

define void @f(ptr %p, i64 %n) {
entry:
BODY
  ret void
}
`

// enumCall returns a call, defining %name, to the CO-RE enum check check of the type typeArg, passing args.
func enumCall(name, check, typeArg, args string) string {
	return "  " + name + ` = call i64 @"github.com/kyleseneker/tinybpf/bpf.` + check + "[" + typeArg + `]"(` + args +
		", ptr undef)"
}

// parseEnumValueIR parses enumValueIR with body.
func parseEnumValueIR(t *testing.T, body ...string) *ir.Module {
	t.Helper()
	m, err := ir.Parse(strings.Replace(enumValueIR, "BODY", strings.Join(body, "\n"), 1))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRewriteCoreEnumValueModule(t *testing.T) {
	const memory = `ptr @"main$string", i64 14`
	tests := []struct {
		name    string
		body    []string
		want    []string
		wantErr string
	}{
		{
			name: "a value and an existence check of one enum",
			body: []string{
				enumCall("%0", "CoreEnumValue", "named:main.bpfCoreCgroupSubsysID", memory),
				enumCall("%1", "CoreEnumValueExists", "named:main.bpfCoreCgroupSubsysID", `ptr @"main$string.1", i64 11`),
			},
			want: []string{
				`%0 = call i64 @llvm.bpf.preserve.enum.value(i32 0, ptr @"github.com/kyleseneker/tinybpf/bpf$enum.0", i64 1), !llvm.preserve.access.index !`,
				`%1 = call i64 @llvm.bpf.preserve.enum.value(i32 1, ptr @"github.com/kyleseneker/tinybpf/bpf$enum.1", i64 0), !llvm.preserve.access.index !`,
				`@"github.com/kyleseneker/tinybpf/bpf$enum.0" = private unnamed_addr constant [17 x i8] c"memory_cgrp_id:0\00", align 1`,
				`@"github.com/kyleseneker/tinybpf/bpf$enum.1" = private unnamed_addr constant [14 x i8] c"cpu_cgrp_id:1\00", align 1`,
				`name: "cgroup_subsys_id"`,
				enumValueIntrinsicDecl,
			},
		},
		{name: "no enum checks", want: []string{"define void @f"}},
		{
			name:    "a check that is not called",
			body:    []string{`  store ptr @"github.com/kyleseneker/tinybpf/bpf.CoreEnumValue[named:main.bpfCoreCgroupSubsysID]", ptr %p, align 8`},
			wantErr: "bpf.CoreEnumValue is used other than by a call; call it",
		},
		{
			name:    "a name that is not a constant",
			body:    []string{enumCall("%0", "CoreEnumValue", "named:main.bpfCoreCgroupSubsysID", "ptr %p, i64 %n")},
			wantErr: `bpf.CoreEnumValue[bpfCoreCgroupSubsysID] needs the enumerator's name as a constant string, such as "memory_cgrp_id"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseEnumValueIR(t, tt.body...)
			err := rewriteCoreEnumValueModule(m)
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
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output has no %q:\n%s", want, out)
				}
			}
			if len(tt.body) == 0 && strings.Contains(out, enumValueIntrinsic) {
				t.Errorf("output has the intrinsic:\n%s", out)
			}
		})
	}
}

func TestEnumValueCalls(t *testing.T) {
	m := parseEnumValueIR(t,
		enumCall("%0", "CoreEnumValue", "named:main.bpfCoreCgroupSubsysID", `ptr @"main$string", i64 14`),
		`  %1 = call i64 @"github.com/kyleseneker/tinybpf/bpf.CoreTypeSize[named:main.bpfCoreTaskStruct]"(ptr undef)`,
		enumCall("%2", "CoreEnumValueExists", "named:main.event", `ptr @"main$string", i64 14`),
		`  store ptr @"github.com/kyleseneker/tinybpf/bpf.CoreEnumValueExists[named:main.bpfCoreCgroupSubsysID]", ptr %p, align 8`)
	calls, errs := enumValueCalls(m)
	if len(calls) != 1 || calls[0].name != "memory_cgrp_id" || calls[0].flag != 1 ||
		calls[0].typeName != "main.bpfCoreCgroupSubsysID" || calls[0].inst.SSAName != "%0" {
		t.Errorf("calls = %+v, want CoreEnumValue's", calls)
	}
	if len(errs) != 2 || !strings.Contains(errs[0].Error(), "main.event is not a bpfCore type") ||
		!strings.Contains(errs[1].Error(), "bpf.CoreEnumValueExists is used other than by a call") {
		t.Errorf("errs = %v, want the type's and the store's", errs)
	}
}

func TestEnumCheck(t *testing.T) {
	tests := []struct {
		name      string
		wantCheck string
		wantFlag  int
	}{
		{"github.com/kyleseneker/tinybpf/bpf.CoreEnumValue[named:main.bpfCoreCgroupSubsysID]", "CoreEnumValue", 1},
		{"github.com/kyleseneker/tinybpf/bpf.CoreEnumValueExists[named:main.bpfCoreCgroupSubsysID]", "CoreEnumValueExists", 0},
		{"github.com/kyleseneker/tinybpf/bpf.CoreEnumValue", "", 0},
		{"github.com/kyleseneker/tinybpf/bpf.CoreTypeSize[named:main.bpfCoreTaskStruct]", "", 0},
		{"main.CoreEnumValue[named:main.bpfCoreCgroupSubsysID]", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if check, flag := enumCheck(tt.name); check != tt.wantCheck || flag != tt.wantFlag {
				t.Errorf("enumCheck = %q, %d, want %q, %d", check, flag, tt.wantCheck, tt.wantFlag)
			}
		})
	}
}

func TestEnumValueCallOf(t *testing.T) {
	tests := []struct {
		name    string
		call    string
		want    string // the enumerator
		wantErr string
	}{
		{name: "a constant name", call: enumCall("%0", "CoreEnumValue", "named:main.bpfCoreCgroupSubsysID", `ptr @"main$string", i64 14`),
			want: "memory_cgrp_id"},
		{name: "a type that is not a bpfCore type", call: enumCall("%0", "CoreEnumValue", "basic:int32", `ptr @"main$string", i64 14`),
			wantErr: "bpf.CoreEnumValue[basic:int32]: basic:int32 is not a bpfCore type; name the kernel's enum with one"},
		{name: "a name that is not a constant", call: enumCall("%0", "CoreEnumValue", "named:main.bpfCoreCgroupSubsysID", "ptr %p, i64 %n"),
			wantErr: "needs the enumerator's name as a constant string"},
		{name: "a name that is no identifier", call: enumCall("%0", "CoreEnumValue", "named:main.bpfCoreCgroupSubsysID", `ptr @"main$string.1", i64 0`),
			wantErr: "needs the enumerator's name as a constant string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := parseEnumValueIR(t, tt.call)
			inst := m.Functions[0].Blocks[0].Instructions[0]
			c, err := enumValueCallOf(m, m.GlobalsByName(), inst, "CoreEnumValue", 1)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || c.name != tt.want || c.inst != inst || c.flag != 1 {
				t.Errorf("enumValueCallOf = %+v, %v, want %q", c, err, tt.want)
			}
		})
	}
}

func TestConstantString(t *testing.T) {
	m := parseEnumValueIR(t)
	tests := []struct {
		name, ptr, length string
		want              string
		wantOK            bool
	}{
		{"a string constant", `@"main$string"`, "14", "memory_cgrp_id", true},
		{"a prefix of one", `@"main$string"`, "6", "memory", true},
		{"longer than the constant", `@"main$string"`, "15", "", false},
		{"one with an escape", `@"main$string.2"`, "5", "", false},
		{"a variable", "@main.name", "3", "", false},
		{"a local value", "%p", "14", "", false},
		{"a length that is not a constant", `@"main$string"`, "%n", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := constantString(m.GlobalsByName(), tt.ptr, tt.length); got != tt.want || ok != tt.wantOK {
				t.Errorf("constantString(%s, %s) = %q, %v, want %q, %v", tt.ptr, tt.length, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestEnumTypes(t *testing.T) {
	m := parseEnumValueIR(t)
	calls := []enumValueCall{
		{typeName: "main.bpfCoreCgroupSubsysID", name: "memory_cgrp_id"},
		{typeName: "main.bpfCoreBpfMapType", name: "BPF_MAP_TYPE_RINGBUF"},
		{typeName: "main.bpfCoreCgroupSubsysID", name: "cpu_cgrp_id"},
		{typeName: "main.bpfCoreCgroupSubsysID", name: "memory_cgrp_id"},
	}
	enums := enumTypes(m, calls)
	tests := []struct {
		typeName, kernelName string
		names                []string
	}{
		{"main.bpfCoreCgroupSubsysID", "cgroup_subsys_id", []string{"memory_cgrp_id", "cpu_cgrp_id"}},
		{"main.bpfCoreBpfMapType", "bpf_map_type", []string{"BPF_MAP_TYPE_RINGBUF"}},
	}
	for _, tt := range tests {
		t.Run(tt.typeName, func(t *testing.T) {
			e := enums[tt.typeName]
			if e == nil || strings.Join(e.names, ",") != strings.Join(tt.names, ",") {
				t.Fatalf("enum = %+v, want enumerators %q", e, tt.names)
			}
			comp := m.Meta(e.ref)
			if comp == nil || comp.Fields["tag"] != "DW_TAG_enumeration_type" || comp.Fields["name"] != tt.kernelName {
				t.Fatalf("debug type = %+v, want enum %s", comp, tt.kernelName)
			}
			for i, en := range elements(m, comp) {
				if en.Fields["name"] != tt.names[i] || en.Fields["value"] != strconv.Itoa(i) {
					t.Errorf("enumerator %d = %+v, want %s = %d", i, en, tt.names[i], i)
				}
			}
		})
	}
}
