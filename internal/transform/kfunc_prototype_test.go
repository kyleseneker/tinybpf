package transform

import (
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// kfuncSource declares the kfuncs of kfuncIR.
const kfuncSource = `package main

import "unsafe"

type bpfCoreTaskStruct struct{ Pid int32 }

func bpfKfuncBpfTaskFromPid(pid int32) *bpfCoreTaskStruct
func bpfKfuncBpfTaskRelease(task *bpfCoreTaskStruct)
func bpfKfuncBpfObjDropImpl(p, meta unsafe.Pointer)
func bpfKfuncBpfName(s string)
func bpfKfuncBpfWqSetCallback(wq unsafe.Pointer, callback func(value unsafe.Pointer) int32, flags uint32) int32

func main() {}
`

// kfuncIR declares kfuncs as TinyGo does, with no debug info, and a function, with some.
const kfuncIR = `declare ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)

declare void @main.bpfKfuncBpfTaskRelease(ptr, ptr)

declare void @main.bpfKfuncBpfObjDropImpl(ptr, ptr, ptr)

!0 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !1)
!1 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, elements: !{})
`

func TestDescriberDescribeKfunc(t *testing.T) {
	prog := loadProgram(t, kfuncSource)
	tests := []struct {
		name    string
		decl    string
		want    string // in the prototype's subroutine type's tuple of types
		wantErr string
	}{
		{name: "a result and a parameter", decl: "declare ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)",
			want: `name: "bpf_task_from_pid"`},
		{name: "no result", decl: "declare void @main.bpfKfuncBpfTaskRelease(ptr, ptr)", want: "!{null, "},
		{name: "a function", decl: "declare i32 @main.bpfKfuncBpfWqSetCallback(ptr, ptr, ptr, i32, ptr)",
			want: `name: "bpf_wq_set_callback"`},
		{name: "no Go declaration", decl: "declare void @main.bpfKfuncBpfNoSuchKfunc(ptr)",
			wantErr: "kfunc bpfKfuncBpfNoSuchKfunc has no Go declaration in package main"},
		{name: "a parameter of no C type", decl: "declare void @main.bpfKfuncBpfName(ptr, i64, ptr)",
			wantErr: "kfunc bpfKfuncBpfName: its parameter s is a string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.decl + "\n")
			if err != nil {
				t.Fatal(err)
			}
			d := &describer{m: m, prog: prog, sizes: types.SizesFor("gc", "amd64"), typedefs: goTypedefs(m)}
			err = d.describeKfunc(m.Entries[0].Declare)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("describeKfunc error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			sp := m.Meta(m.Entries[0].Declare.Metadata.Get("dbg"))
			if sp == nil || sp.Kind != "DISubprogram" || !strings.Contains(ir.Serialize(m), tt.want) {
				t.Errorf("prototype %v, want a DISubprogram with %q:\n%s", sp, tt.want, ir.Serialize(m))
			}
		})
	}
}

func TestDescriberSubroutineType(t *testing.T) {
	param := func(name string, typ types.Type) *types.Var { return types.NewParam(token.NoPos, nil, name, typ) }
	i32, str := types.Typ[types.Int32], types.Typ[types.String]
	tests := []struct {
		name    string
		params  []*types.Var
		results []*types.Var
		want    []string // the names, or for a pointer the tags, of the result's type and the parameters'
		wantErr string
	}{
		{"a result and parameters", []*types.Var{param("p", types.Typ[types.UnsafePointer]), param("n", types.Typ[types.Uint32])},
			[]*types.Var{param("", i32)}, []string{"int32", "DW_TAG_pointer_type", "uint32"}, ""},
		{"neither", nil, nil, []string{""}, ""},
		{"a parameter of no C type", []*types.Var{param("s", str)}, nil, nil, "its parameter s is a string"},
		{"a result of no C type", nil, []*types.Var{param("", str)}, nil, "its result is a string"},
		{"two results", nil, []*types.Var{param("", i32), param("", i32)}, nil,
			"it returns 2 values, and a C function returns at most one"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("")
			if err != nil {
				t.Fatal(err)
			}
			d := &describer{m: m, sizes: types.SizesFor("gc", "amd64"), typedefs: map[string]string{}}
			ref, err := d.subroutineType(types.NewSignatureType(nil, nil, nil, types.NewTuple(tt.params...),
				types.NewTuple(tt.results...), false), d.debugType)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("subroutineType error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			refs, _ := m.Tuple(m.Meta(ref).Fields["types"])
			var got []string
			for _, r := range refs {
				mn := m.Meta(r)
				switch {
				case mn == nil: // null, for no result
					got = append(got, "")
				case mn.Kind == "DIBasicType":
					got = append(got, mn.Fields["name"])
				default:
					got = append(got, mn.Fields["tag"])
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("types = %q, want %q:\n%s", got, tt.want, ir.Serialize(m))
			}
		})
	}
}

func TestDescriberParamType(t *testing.T) {
	fn := func(params ...types.Type) types.Type {
		var vars []*types.Var
		for _, p := range params {
			vars = append(vars, types.NewParam(token.NoPos, nil, "x", p))
		}
		return types.NewSignatureType(nil, nil, nil, types.NewTuple(vars...), nil, false)
	}
	named := types.NewNamed(types.NewTypeName(token.NoPos, types.NewPackage("main", "main"), "workFunc", nil), fn(), nil)
	tests := []struct {
		name    string
		typ     types.Type
		want    string // the kind of what the parameter points to, or "" if it is no pointer
		wantErr string
	}{
		{"an integer", types.Typ[types.Int32], "", ""},
		{"a function", fn(types.Typ[types.UnsafePointer]), "DISubroutineType", ""},
		{"a named function type", named, "DISubroutineType", ""},
		{"a function of a parameter with no C type", fn(types.Typ[types.String]), "",
			"a function, and its parameter x is a string"},
		{"a function that takes a function", fn(fn()), "", "a function, and its parameter x is a func()"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("")
			if err != nil {
				t.Fatal(err)
			}
			d := &describer{m: m, sizes: types.SizesFor("gc", "amd64"), typedefs: map[string]string{}}
			ref, err := d.paramType(tt.typ)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("paramType error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if target := m.Meta(m.Meta(ref).Fields["baseType"]); target != nil {
				got = target.Kind
			}
			if got != tt.want {
				t.Errorf("paramType points to %q, want %q:\n%s", got, tt.want, ir.Serialize(m))
			}
		})
	}
}

func TestCType(t *testing.T) {
	m, err := ir.Parse(`!0 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!1 = !DIBasicType(name: "byte", size: 8, encoding: DW_ATE_unsigned)
!2 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!3 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!4 = !DICompositeType(tag: DW_TAG_structure_type, name: "task_struct", size: 32, elements: !{})
!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !4)
!6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64)
!7 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64)
!8 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!9 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, elements: !{})
!10 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.options", baseType: !9)
!11 = !DISubroutineType(types: !{!0, !8, !6})
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !11, size: 64)
!13 = !DISubroutineType(types: !{null, !12, !1})
!14 = !DISubroutineType(types: !{!3})
!15 = !DICompositeType(tag: DW_TAG_union_type, name: "bpf_attr", size: 32, elements: !{})
`)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct{ ref, want string }{
		{"null", "void"},
		{"!0", "int32"},
		{"!1", "uint8"},
		{"!2", "int8"},
		{"!3", "bool"},
		{"!6", "struct task_struct *"},
		{"!7", "struct task_struct **"},
		{"!8", "void *"},
		{"!10", "struct"},
		{"!13", "void (int32 (void *, struct task_struct *) *, uint8)"},
		{"!14", "bool (void)"},
		{"!15", "union bpf_attr"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := cType(m, tt.ref); got != tt.want {
				t.Errorf("cType(%s) = %q, want %q", tt.ref, got, tt.want)
			}
		})
	}
}
