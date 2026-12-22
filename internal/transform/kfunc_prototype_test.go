package transform

import (
	"context"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/gosrc"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// loadProgram type-checks source, the main package of a module of its own, for amd64.
func loadProgram(t *testing.T, source string) *gosrc.Program {
	t.Helper()
	dir := t.TempDir()
	testutil.WriteFile(t, dir, "go.mod", "module m\n\ngo 1.26\n")
	testutil.WriteFile(t, dir, "main.go", source)
	p, err := gosrc.Load(context.Background(), dir, ".", []string{"GOOS=linux", "GOARCH=amd64", "GOWORK=off"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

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

func TestDescribeKfuncs(t *testing.T) {
	tests := []struct {
		name    string
		ir      string
		source  string // the program's Go; none if empty
		want    []string
		wantErr string
	}{
		{
			name:   "kfuncs, by their Go declarations",
			ir:     kfuncIR,
			source: kfuncSource,
			want: []string{
				`declare !dbg !`,
				`name: "bpf_task_from_pid"`, `name: "bpf_task_release"`, `name: "bpf_obj_drop_impl"`,
				`baseType: !0, size: 64`, // TinyGo's bpfCoreTaskStruct
				`name: "int32", size: 32, encoding: DW_ATE_signed`,
				`!DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)`,
				`filename: "main.go"`,
			},
		},
		{
			name: "no kfuncs",
			ir:   "declare ptr @main.bpfMapLookupElem(ptr, ptr)\n",
			want: []string{"declare ptr @main.bpfMapLookupElem(ptr, ptr)"},
		},
		{
			name: "kfuncs already described",
			ir:   "declare !dbg !0 ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)\n\n!0 = !DISubprogram(name: \"bpf_task_from_pid\")\n",
			want: []string{"declare !dbg !0 ptr @main.bpfKfuncBpfTaskFromPid(i32, ptr)"},
		},
		{
			name:    "a kfunc of a type with no C type",
			ir:      "declare void @main.bpfKfuncBpfName(ptr, i64, ptr)\n",
			source:  kfuncSource,
			wantErr: "kfunc bpfKfuncBpfName: its parameter s is a string, which has no C type a loader can match (",
		},
		{
			name:    "IR that does not parse",
			ir:      "declare\n",
			wantErr: "parse TinyGo's output",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "prog.ll")
			testutil.WriteFile(t, filepath.Dir(path), "prog.ll", tt.ir)
			var prog *gosrc.Program
			if tt.source != "" {
				prog = loadProgram(t, tt.source)
			}
			err := DescribeKfuncs(path, "amd64", prog)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("DescribeKfuncs error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tt.want {
				if !strings.Contains(string(data), want) {
					t.Errorf("IR lacks %q:\n%s", want, data)
				}
			}
		})
	}
}

func TestGoTypedefs(t *testing.T) {
	m, err := ir.Parse(kfuncIR)
	if err != nil {
		t.Fatal(err)
	}
	got := goTypedefs(m)
	if len(got) != 1 || got["main.bpfCoreTaskStruct"] != "!0" {
		t.Errorf("goTypedefs = %v, want main.bpfCoreTaskStruct's !0", got)
	}
}

func TestKfuncDescriberDescribe(t *testing.T) {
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
			d := &kfuncDescriber{m: m, prog: prog, sizes: types.SizesFor("gc", "amd64"), typedefs: goTypedefs(m)}
			err = d.describe(m.Entries[0].Declare)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("describe error = %v, want one containing %q", err, tt.wantErr)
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

func TestKfuncDescriberSubroutineType(t *testing.T) {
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
			d := &kfuncDescriber{m: m, sizes: types.SizesFor("gc", "amd64"), typedefs: map[string]string{}}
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

func TestKfuncDescriberParamType(t *testing.T) {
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
			d := &kfuncDescriber{m: m, sizes: types.SizesFor("gc", "amd64"), typedefs: map[string]string{}}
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

func TestKfuncDescriberDebugType(t *testing.T) {
	main := types.NewPackage("main", "main")
	task := types.NewNamed(types.NewTypeName(token.NoPos, main, "bpfCoreTaskStruct", nil),
		types.NewStruct([]*types.Var{types.NewField(token.NoPos, main, "Pid", types.Typ[types.Int32], false)}, nil), nil)
	pid := types.NewNamed(types.NewTypeName(token.NoPos, main, "pidT", nil), types.Typ[types.Uint32], nil)
	tests := []struct {
		name    string
		typ     types.Type
		want    string
		wantErr string
	}{
		{"an int32", types.Typ[types.Int32], `!DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)`, ""},
		{"a uint64", types.Typ[types.Uint64], `!DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)`, ""},
		{"an int, of the architecture's width", types.Typ[types.Int], `name: "int", size: 64`, ""},
		{"a bool", types.Typ[types.Bool], `encoding: DW_ATE_boolean`, ""},
		{"unsafe.Pointer", types.Typ[types.UnsafePointer], "baseType: null, size: 64", ""},
		{"a named integer", pid, `name: "uint32", size: 32`, ""},
		{"a pointer to a bpfCore struct", types.NewPointer(task),
			`!DICompositeType(tag: DW_TAG_structure_type, name: "task_struct", size: 32, elements: !{})`, ""},
		{"a pointer to an integer", types.NewPointer(types.Typ[types.Uint8]), `name: "uint8", size: 8`, ""},
		{"a string", types.Typ[types.String], "", "a string, which has no C type a loader can match"},
		{"a struct", task, "", "a main.bpfCoreTaskStruct, which has no C type"},
		{"a pointer to a func", types.NewPointer(types.NewSignatureType(nil, nil, nil, nil, nil, false)), "",
			"a pointer to a func()"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("")
			if err != nil {
				t.Fatal(err)
			}
			d := &kfuncDescriber{m: m, sizes: types.SizesFor("gc", "amd64"), typedefs: map[string]string{}}
			ref, err := d.debugType(tt.typ)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("debugType error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || m.Meta(ref) == nil || !strings.Contains(ir.Serialize(m), tt.want) {
				t.Errorf("debugType = %q, %v; want a type with %q:\n%s", ref, err, tt.want, ir.Serialize(m))
			}
		})
	}
}

func TestKfuncDescriberPointee(t *testing.T) {
	main := types.NewPackage("main", "main")
	other := types.NewPackage("example.com/p", "p")
	bpf := types.NewPackage(bpfPackage, "bpf")
	named := func(pkg *types.Package, name string, u types.Type) *types.Named {
		return types.NewNamed(types.NewTypeName(token.NoPos, pkg, name, nil), u, nil)
	}
	tests := []struct {
		name     string
		typ      types.Type
		typedefs map[string]string
		want     string
	}{
		{"TinyGo's typedef", named(main, "bpfCoreTaskStruct", types.NewStruct(nil, nil)),
			map[string]string{"main.bpfCoreTaskStruct": "!7"}, "!7"},
		{"a bpfCore struct TinyGo does not describe", named(main, "bpfCoreTaskStruct", types.NewStruct(nil, nil)), nil,
			`name: "task_struct"`},
		{"a kernel struct of the bpf package", named(bpf, "BpfWq", types.NewStruct(nil, nil)), nil, `name: "bpf_wq"`},
		{"another package's struct", named(other, "event", types.NewStruct(nil, nil)), nil,
			`name: "example.com/p.event"`},
		{"an integer", types.Typ[types.Uint32], nil, `name: "uint32"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("")
			if err != nil {
				t.Fatal(err)
			}
			d := &kfuncDescriber{m: m, sizes: types.SizesFor("gc", "amd64"), typedefs: tt.typedefs}
			ref, err := d.pointee(tt.typ)
			if err != nil {
				t.Fatal(err)
			}
			if ref != tt.want && !strings.Contains(ir.Serialize(m), tt.want) {
				t.Errorf("pointee = %q, want %q or a type with it:\n%s", ref, tt.want, ir.Serialize(m))
			}
		})
	}
}

func TestGoTypeName(t *testing.T) {
	tests := []struct {
		pkg  *types.Package
		want string
	}{
		{types.NewPackage("example.com/prog/bpf", "main"), "main.T"},
		{types.NewPackage("example.com/kfuncs", "kfuncs"), "example.com/kfuncs.T"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			typ := types.NewNamed(types.NewTypeName(token.NoPos, tt.pkg, "T", nil), types.NewStruct(nil, nil), nil)
			if got := goTypeName(typ); got != tt.want {
				t.Errorf("goTypeName = %q, want %q", got, tt.want)
			}
		})
	}
}
