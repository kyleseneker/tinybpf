package object

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/kyleseneker/tinybpf/internal/llvm/llvmtest"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// progFunc is a program's FUNC.
var progFunc = &btf.Func{Name: "main_prog", Linkage: btf.GlobalFunc,
	Type: &btf.FuncProto{Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}}}

// progKsyms is a program's .ksyms DATASEC, as llc emits it for bpf_prog_active, a //go:extern kernel symbol.
var progKsyms = &btf.Datasec{Name: ".ksyms", Vars: []btf.VarSecinfo{{Size: 1, Type: &btf.Var{Name: "bpf_prog_active",
	Type: &btf.Void{}, Linkage: btf.ExternVar}}}}

// ksymObject returns the path of an object whose program passes bpf_prog_active, a //go:extern kernel symbol, to the
// kfunc bpf_task_release, as llc compiles them.
func ksymObject(t *testing.T) string {
	t.Helper()
	ir := strings.Replace(testutil.KfuncIR(t.TempDir()), "ptr null", "ptr @bpf_prog_active", 1)
	return llvmtest.Object(t, `@bpf_prog_active = external global i8, section ".ksyms", !dbg !12
`+ir+`!12 = !DIGlobalVariableExpression(var: !13, expr: !DIExpression())
!13 = distinct !DIGlobalVariable(name: "bpf_prog_active", scope: !0, file: !1, isLocal: false, isDefinition: false)
`)
}

func TestFileKfuncBTF(t *testing.T) {
	tests := []struct {
		name      string
		object    func(t *testing.T) []byte
		wantKsyms []string
		wantErr   string
	}{
		{
			name:      "llc's BTF, with the kfunc appended",
			object:    func(t *testing.T) []byte { t.Helper(); return readFile(t, debugObject(t)) },
			wantKsyms: []string{"bpf_task_release"},
		},
		{
			name:      "llc's BTF, with the kfunc listed after a //go:extern kernel symbol",
			object:    func(t *testing.T) []byte { t.Helper(); return readFile(t, ksymObject(t)) },
			wantKsyms: []string{"bpf_prog_active", "bpf_task_release"},
		},
		{
			name:    "no BTF",
			object:  func(*testing.T) []byte { return testutil.ELF{}.Bytes() },
			wantErr: "object calls kfuncs [bpf_task_release] but has no .BTF section",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := Parse(tt.object(t))
			if err != nil {
				t.Fatal(err)
			}
			got, added, err := f.KfuncBTF(testutil.KfuncKernel(t), []string{"bpf_task_release"})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("KfuncBTF error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || added != 1 {
				t.Fatalf("KfuncBTF added %d, error %v; want 1, nil", added, err)
			}
			orig, err := f.section(".BTF")
			if err != nil {
				t.Fatal(err)
			}
			requireKeptIDs(t, orig, got)
			requireExternKsyms(t, got, tt.wantKsyms)
		})
	}
}

func TestAppendKfuncBTF(t *testing.T) {
	release := &btf.Func{Name: "bpf_task_release", Linkage: btf.ExternFunc, Type: &btf.FuncProto{Return: &btf.Void{}}}
	u64 := &btf.Int{Name: "uint64", Size: 8}
	progTask := &btf.Struct{Name: "task_struct", Size: 8, Members: []btf.Member{{Name: "Tgid", Type: u64}}}
	progVar := func(typ btf.Type) *btf.Var { return &btf.Var{Name: "v", Type: typ, Linkage: btf.GlobalVar} }
	tests := []struct {
		name           string
		prog           []byte
		kfuncs         []string
		wantAdded      int
		wantKsyms      []string
		wantComposites []string
		wantParam      string
		wantErr        string
	}{
		{
			name:           "adds an extern FUNC for each kfunc, with a memberless task_struct, and lists them in .ksyms",
			prog:           testutil.BTF(t, progFunc),
			kfuncs:         []string{"bpf_task_from_pid", "bpf_task_release"},
			wantAdded:      2,
			wantKsyms:      []string{"bpf_task_from_pid", "bpf_task_release"},
			wantComposites: []string{"struct task_struct (0 members)"},
			wantParam:      "struct task_struct (0 members)",
		},
		{
			name:           "a kfunc's task_struct is the program's own",
			prog:           testutil.BTF(t, progFunc, progVar(progTask)),
			kfuncs:         []string{"bpf_task_from_pid", "bpf_task_release"},
			wantAdded:      2,
			wantKsyms:      []string{"bpf_task_from_pid", "bpf_task_release"},
			wantComposites: []string{"struct task_struct (1 members)"},
			wantParam:      "struct task_struct (1 members)",
		},
		{
			name:           "a kfunc's task_struct is not the program's union of that name",
			prog:           testutil.BTF(t, progFunc, progVar(&btf.Union{Name: "task_struct", Size: 8, Members: []btf.Member{{Name: "Tgid", Type: u64}}})),
			kfuncs:         []string{"bpf_task_release"},
			wantAdded:      1,
			wantKsyms:      []string{"bpf_task_release"},
			wantComposites: []string{"union task_struct (1 members)", "struct task_struct (0 members)"},
			wantParam:      "struct task_struct (0 members)",
		},
		{
			name:      "lists a declared FUNC in .ksyms without adding another",
			prog:      testutil.BTF(t, progFunc, release),
			kfuncs:    []string{"bpf_task_release"},
			wantKsyms: []string{"bpf_task_release"},
		},
		{
			name:   "no change when .ksyms lists every kfunc",
			prog:   testutil.BTF(t, release, &btf.Datasec{Name: ".ksyms", Vars: []btf.VarSecinfo{{Type: release}}}),
			kfuncs: []string{"bpf_task_release"},
		},
		{
			name:      "lists a kfunc in a .ksyms DATASEC without it",
			prog:      testutil.BTF(t, release, &btf.Datasec{Name: ".ksyms", Vars: []btf.VarSecinfo{{Type: release}}}),
			kfuncs:    []string{"bpf_task_release", "bpf_task_from_pid"},
			wantAdded: 1,
			wantKsyms: []string{"bpf_task_release", "bpf_task_from_pid"},
		},
		{
			name:      "lists kfuncs after a //go:extern kernel symbol, in a .ksyms DATASEC before other types",
			prog:      testutil.BTF(t, progKsyms, progFunc),
			kfuncs:    []string{"bpf_task_release"},
			wantAdded: 1,
			wantKsyms: []string{"bpf_prog_active", "bpf_task_release"},
		},
		{
			name:    "kfunc the kernel lacks",
			prog:    testutil.BTF(t, progFunc),
			kfuncs:  []string{"bpf_no_such_kfunc"},
			wantErr: `kfunc "bpf_no_such_kfunc" not found in kernel BTF`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, added, err := appendKfuncBTF(tt.prog, testutil.KfuncKernel(t), tt.kfuncs)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("appendKfuncBTF error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if added != tt.wantAdded {
				t.Errorf("added = %d, want %d", added, tt.wantAdded)
			}
			if tt.wantKsyms == nil {
				if got != nil {
					t.Errorf("appendKfuncBTF changed the BTF, want no change")
				}
				return
			}
			requireKeptIDs(t, tt.prog, got)
			requireExternKsyms(t, got, tt.wantKsyms)
			if tt.wantComposites != nil {
				if got := composites(t, got); !slices.Equal(got, tt.wantComposites) {
					t.Errorf("structs and unions = %q, want %q", got, tt.wantComposites)
				}
			}
			if tt.wantParam != "" {
				spec, err := btf.LoadSpecFromReader(bytes.NewReader(got))
				if err != nil {
					t.Fatal(err)
				}
				var fn *btf.Func
				if err := spec.TypeByName("bpf_task_release", &fn); err != nil {
					t.Fatal(err)
				}
				param := fn.Type.(*btf.FuncProto).Params[0].Type.(*btf.Pointer).Target
				if got := describeComposite(param); got != tt.wantParam {
					t.Errorf("bpf_task_release's parameter points to %s, want %s", got, tt.wantParam)
				}
			}
		})
	}
}

// composites describes each struct and union of raw, a BTF section, in order.
func composites(t *testing.T, raw []byte) []string {
	t.Helper()
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for typ, err := range spec.All() {
		if err != nil {
			t.Fatal(err)
		}
		if d := describeComposite(typ); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// describeComposite describes typ if it is a struct or union, with its name and number of members, and is empty
// otherwise.
func describeComposite(typ btf.Type) string {
	switch typ := typ.(type) {
	case *btf.Struct:
		return fmt.Sprintf("struct %s (%d members)", typ.Name, len(typ.Members))
	case *btf.Union:
		return fmt.Sprintf("union %s (%d members)", typ.Name, len(typ.Members))
	}
	return ""
}

// describeShape renders typ, a type of a kfunc's signature, as C declares it, with each struct and union's number of
// members.
func describeShape(typ btf.Type) string {
	switch typ := typ.(type) {
	case *btf.Struct, *btf.Union:
		return describeComposite(typ)
	case *btf.Pointer:
		return describeShape(typ.Target) + " *"
	case *btf.Const:
		return "const " + describeShape(typ.Type)
	case *btf.TypeTag:
		return describeShape(typ.Type) + " __tag(" + typ.Value + ")"
	case *btf.Typedef:
		return typ.Name + "=" + describeShape(typ.Type)
	case *btf.FuncProto:
		params := make([]string, len(typ.Params))
		for i, p := range typ.Params {
			params[i] = describeShape(p.Type)
		}
		return describeShape(typ.Return) + " (" + strings.Join(params, ", ") + ")"
	case *btf.Void:
		return "void"
	}
	return typ.TypeName()
}

func TestKsymsDatasec(t *testing.T) {
	release := &btf.Func{Name: "bpf_task_release", Linkage: btf.ExternFunc, Type: &btf.FuncProto{Return: &btf.Void{}}}
	tests := []struct {
		name      string
		types     []btf.Type
		wantNames []string
		wantErr   string
	}{
		{
			name:      "llc's, for a //go:extern kernel symbol",
			types:     []btf.Type{progFunc, progKsyms},
			wantNames: []string{"bpf_prog_active"},
		},
		{
			name:      "listing a kfunc",
			types:     []btf.Type{release, &btf.Datasec{Name: ".ksyms", Vars: []btf.VarSecinfo{{Type: release}}}},
			wantNames: []string{"bpf_task_release"},
		},
		{
			name:  "none",
			types: []btf.Type{progFunc},
		},
		{
			name:    "two",
			types:   []btf.Type{progKsyms, &btf.Datasec{Name: ".ksyms"}},
			wantErr: "reading the object's .ksyms section",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := testutil.BTFSpec(t, tt.types...)
			id, names, err := ksymsDatasec(spec)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ksymsDatasec error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Sorted(maps.Keys(names)); !slices.Equal(got, tt.wantNames) {
				t.Errorf("names = %q, want %q", got, tt.wantNames)
			}
			if tt.wantNames == nil {
				if id != 0 || names != nil {
					t.Errorf("ksymsDatasec = %d, %v; want 0, nil", id, names)
				}
				return
			}
			if typ, err := spec.TypeByID(id); err != nil || typ.TypeName() != ".ksyms" {
				t.Errorf("type %d = %v, %v; want the .ksyms DATASEC", id, typ, err)
			}
		})
	}
}

func TestListKsyms(t *testing.T) {
	tests := []struct {
		name  string
		types []btf.Type
		want  []string
	}{
		{
			name:  "a new .ksyms DATASEC, after the types",
			types: []btf.Type{progFunc},
			want:  []string{"main_prog"},
		},
		{
			name:  "llc's .ksyms DATASEC, before other types",
			types: []btf.Type{progKsyms, progFunc},
			want:  []string{"bpf_prog_active", "main_prog"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := testutil.BTF(t, tt.types...)
			spec := testutil.BTFSpec(t, tt.types...)
			ksyms, _, err := ksymsDatasec(spec)
			if err != nil {
				t.Fatal(err)
			}
			var fn *btf.Func
			if err := spec.TypeByName("main_prog", &fn); err != nil {
				t.Fatal(err)
			}
			id, err := spec.TypeID(fn)
			if err != nil {
				t.Fatal(err)
			}
			out, err := parseRawBTF(raw)
			if err != nil {
				t.Fatal(err)
			}
			out.types, out.strings = bytes.Clone(out.types), bytes.Clone(out.strings)
			records, err := btfRecords(out.types, out.order)
			if err != nil {
				t.Fatal(err)
			}
			listKsyms(out, records, ksyms, []btf.TypeID{id})
			got, err := out.encode()
			if err != nil {
				t.Fatal(err)
			}
			requireKeptIDs(t, raw, got)
			gotSpec, err := btf.LoadSpecFromReader(bytes.NewReader(got))
			if err != nil {
				t.Fatalf("BTF does not parse: %v", err)
			}
			var ds *btf.Datasec
			if err := gotSpec.TypeByName(".ksyms", &ds); err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, v := range ds.Vars {
				names = append(names, v.Type.TypeName())
			}
			if !slices.Equal(names, tt.want) {
				t.Errorf(".ksyms = %q, want %q", names, tt.want)
			}
		})
	}
}

func TestShapeKfuncs(t *testing.T) {
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	u64 := &btf.Typedef{Name: "u64", Type: &btf.Int{Name: "unsigned long long", Size: 8}}
	mm := &btf.Struct{Name: "mm_struct", Size: 4, Members: []btf.Member{{Name: "users", Type: i32}}}
	task := &btf.Struct{Name: "task_struct", Size: 16, Members: []btf.Member{{Name: "mm", Type: &btf.Pointer{Target: mm}}}}
	node := &btf.Struct{Name: "bpf_rb_node", Size: 24, Members: []btf.Member{{Name: "w", Type: u64}}}
	kfunc := func(ret btf.Type, params ...btf.Type) *btf.Func {
		proto := &btf.FuncProto{Return: ret}
		for _, p := range params {
			proto.Params = append(proto.Params, btf.FuncParam{Name: "p", Type: p})
		}
		return &btf.Func{Name: "kf", Type: proto, Linkage: btf.ExternFunc, Tags: []string{"kfunc"}}
	}
	progTask := &btf.Var{Name: "v", Linkage: btf.GlobalVar, Type: &btf.Struct{Name: "task_struct", Size: 8}}
	tests := []struct {
		name       string
		fn         *btf.Func
		prog       []btf.Type
		want       string
		wantReused []string
	}{
		{
			name: "a struct is memberless, without the types its members reach",
			fn:   kfunc(&btf.Void{}, &btf.Pointer{Target: task}),
			want: "void (struct task_struct (0 members) *)",
		},
		{
			name: "a union is memberless",
			fn:   kfunc(i32, &btf.Pointer{Target: &btf.Union{Name: "u", Size: 8, Members: []btf.Member{{Name: "a", Type: i32}}}}),
			want: "int (union u (0 members) *)",
		},
		{
			name: "typedefs, qualifiers, and type tags stay",
			fn:   kfunc(u64, &btf.Pointer{Target: &btf.TypeTag{Value: "rcu", Type: &btf.Const{Type: task}}}),
			want: "u64=unsigned long long (const struct task_struct (0 members) __tag(rcu) *)",
		},
		{
			name: "a callback's parameters are shaped too",
			fn: kfunc(i32, &btf.Pointer{Target: &btf.FuncProto{Return: i32, Params: []btf.FuncParam{
				{Name: "a", Type: &btf.Pointer{Target: node}}, {Name: "b", Type: &btf.Pointer{Target: &btf.Const{Type: node}}}}}}),
			want: "int (int (struct bpf_rb_node (0 members) *, const struct bpf_rb_node (0 members) *) *)",
		},
		{
			name:       "a struct whose name and kind a type of the program has stands for it",
			fn:         kfunc(&btf.Pointer{Target: task}, &btf.Pointer{Target: task}),
			prog:       []btf.Type{progTask},
			want:       "struct task_struct (0 members) * (struct task_struct (0 members) *)",
			wantReused: []string{"task_struct=5"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reused := shapeKfuncs([]*btf.Func{tt.fn}, testutil.BTFSpec(t, append([]btf.Type{progFunc}, tt.prog...)...))
			if len(got) != 1 || got[0].Name != tt.fn.Name || got[0].Linkage != tt.fn.Linkage || !slices.Equal(got[0].Tags, tt.fn.Tags) {
				t.Fatalf("shapeKfuncs = %v, want a copy of %v", got, tt.fn)
			}
			if s := describeShape(got[0].Type); s != tt.want {
				t.Errorf("shape = %s, want %s", s, tt.want)
			}
			var names []string
			for _, r := range reused {
				names = append(names, fmt.Sprintf("%s=%d", r.stub.TypeName(), r.id))
			}
			if !slices.Equal(names, tt.wantReused) {
				t.Errorf("reused = %v, want %v", names, tt.wantReused)
			}
		})
	}
}

func TestProgTypeID(t *testing.T) {
	u64 := &btf.Int{Name: "uint64", Size: 8}
	v := func(name string, typ btf.Type) *btf.Var {
		return &btf.Var{Name: name, Type: typ, Linkage: btf.GlobalVar}
	}
	prog := testutil.BTFSpec(t,
		v("a", &btf.Struct{Name: "task_struct", Size: 8}),
		v("b", &btf.Union{Name: "pair", Size: 8}),
		v("c", &btf.Struct{Name: "twice", Size: 8}),
		v("d", &btf.Struct{Name: "twice", Size: 16}),
		v("e", u64),
	)
	tests := []struct {
		name   string
		typ    btf.Type
		wantID btf.TypeID
		wantOK bool
	}{
		{"a struct of the program's", &btf.Struct{Name: "task_struct"}, 6, true},
		{"a union of the program's", &btf.Union{Name: "pair"}, 7, true},
		{"a name the program lacks", &btf.Struct{Name: "mm_struct"}, 0, false},
		{"a name the program's type of another kind has", &btf.Union{Name: "task_struct"}, 0, false},
		{"a name two of the program's types have", &btf.Struct{Name: "twice"}, 0, false},
		{"an anonymous struct", &btf.Struct{}, 0, false},
		{"a kind other than a struct or union", &btf.Int{Name: "uint64", Size: 8}, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, ok := progTypeID(prog, tt.typ)
			if id != tt.wantID || ok != tt.wantOK {
				t.Errorf("progTypeID = %d, %v, want %d, %v", id, ok, tt.wantID, tt.wantOK)
			}
		})
	}
}

// requireExternKsyms fails unless raw's .ksyms DATASEC lists exactly the externs named want, each an extern VAR or
// an extern FUNC that is the only FUNC of its name.
func requireExternKsyms(t *testing.T, raw []byte, want []string) {
	t.Helper()
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("appended BTF does not parse: %v", err)
	}
	var ds *btf.Datasec
	if err := spec.TypeByName(".ksyms", &ds); err != nil {
		t.Fatalf("no .ksyms DATASEC: %v", err)
	}
	var names, kfuncs []string
	for _, v := range ds.Vars {
		switch typ := v.Type.(type) {
		case *btf.Func:
			if typ.Linkage != btf.ExternFunc {
				t.Errorf(".ksyms entry %v is not extern", typ)
			}
			kfuncs = append(kfuncs, typ.Name)
		case *btf.Var:
			if typ.Linkage != btf.ExternVar {
				t.Errorf(".ksyms entry %v is not extern", typ)
			}
		default:
			t.Errorf(".ksyms entry %v is neither a FUNC nor a VAR", typ)
		}
		names = append(names, v.Type.TypeName())
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf(".ksyms = %v, want %v", names, want)
	}
	funcs := make(map[string]int)
	for typ, err := range spec.All() {
		if fn, ok := typ.(*btf.Func); err == nil && ok {
			funcs[fn.Name]++
		}
	}
	for _, name := range kfuncs {
		if funcs[name] != 1 {
			t.Errorf("%d FUNCs named %s, want 1", funcs[name], name)
		}
	}
}

// requireKeptIDs fails unless got keeps orig's types and strings, each type at its ID and each string at its offset,
// as .BTF.ext refers to them, unchanged but for the entries a DATASEC gains.
func requireKeptIDs(t *testing.T, orig, got []byte) {
	t.Helper()
	o, err := parseRawBTF(orig)
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseRawBTF(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(g.strings, o.strings) {
		t.Error("the original strings are not a prefix of the new ones")
	}
	oRecords, err := btfRecords(o.types, o.order)
	if err != nil {
		t.Fatal(err)
	}
	gRecords, err := btfRecords(g.types, g.order)
	if err != nil {
		t.Fatal(err)
	}
	if len(gRecords) < len(oRecords) {
		t.Fatalf("%d types, want at least the original %d", len(gRecords), len(oRecords))
	}
	for i, or := range oRecords {
		gr := gRecords[i]
		ob, gb := o.types[or.off:or.off+12+or.extra], g.types[gr.off:gr.off+12+gr.extra]
		grown := gr.kind == btfKindDatasec && gr.vlen >= or.vlen
		if gr.kind != or.kind || (gr.vlen != or.vlen && !grown) ||
			!bytes.Equal(ob[:4], gb[:4]) || !bytes.Equal(ob[8:], gb[8:len(ob)]) {
			t.Errorf("type %d changed", i+1)
		}
	}
}
