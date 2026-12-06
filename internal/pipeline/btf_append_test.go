package pipeline

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// rawFrom returns the BTF section that encodes types.
func rawFrom(t *testing.T, types ...btf.Type) []byte {
	t.Helper()
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, &btf.MarshalOptions{Order: binary.LittleEndian})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// sameID is the typeID of relocateBTFTypes that leaves each reference as it is.
func sameID(id btf.TypeID) btf.TypeID { return id }

// kfuncKernel is a kernel's BTF with two task kfuncs, whose task_struct refers to an mm_struct.
func kfuncKernel(t *testing.T) *btf.Spec {
	t.Helper()
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	mm := &btf.Struct{Name: "mm_struct", Size: 4, Members: []btf.Member{{Name: "users", Type: i32}}}
	task := &btf.Struct{Name: "task_struct", Size: 16, Members: []btf.Member{
		{Name: "pid", Type: i32}, {Name: "mm", Type: &btf.Pointer{Target: mm}, Offset: 64}}}
	return specFrom(t,
		&btf.Func{Name: "bpf_task_from_pid", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
			Return: &btf.Pointer{Target: task}, Params: []btf.FuncParam{{Name: "pid", Type: i32}},
		}},
		&btf.Func{Name: "bpf_task_release", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
			Return: &btf.Void{}, Params: []btf.FuncParam{{Name: "p", Type: &btf.Pointer{Target: task}}},
		}},
	)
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
			prog:           rawFrom(t, progFunc),
			kfuncs:         []string{"bpf_task_from_pid", "bpf_task_release"},
			wantAdded:      2,
			wantKsyms:      []string{"bpf_task_from_pid", "bpf_task_release"},
			wantComposites: []string{"struct task_struct (0 members)"},
			wantParam:      "struct task_struct (0 members)",
		},
		{
			name:           "a kfunc's task_struct is the program's own",
			prog:           rawFrom(t, progFunc, progVar(progTask)),
			kfuncs:         []string{"bpf_task_from_pid", "bpf_task_release"},
			wantAdded:      2,
			wantKsyms:      []string{"bpf_task_from_pid", "bpf_task_release"},
			wantComposites: []string{"struct task_struct (1 members)"},
			wantParam:      "struct task_struct (1 members)",
		},
		{
			name:           "a kfunc's task_struct is not the program's union of that name",
			prog:           rawFrom(t, progFunc, progVar(&btf.Union{Name: "task_struct", Size: 8, Members: []btf.Member{{Name: "Tgid", Type: u64}}})),
			kfuncs:         []string{"bpf_task_release"},
			wantAdded:      1,
			wantKsyms:      []string{"bpf_task_release"},
			wantComposites: []string{"union task_struct (1 members)", "struct task_struct (0 members)"},
			wantParam:      "struct task_struct (0 members)",
		},
		{
			name:      "lists a declared FUNC in .ksyms without adding another",
			prog:      rawFrom(t, progFunc, release),
			kfuncs:    []string{"bpf_task_release"},
			wantKsyms: []string{"bpf_task_release"},
		},
		{
			name:   "no change when .ksyms lists every kfunc",
			prog:   rawFrom(t, release, &btf.Datasec{Name: ".ksyms", Vars: []btf.VarSecinfo{{Type: release}}}),
			kfuncs: []string{"bpf_task_release"},
		},
		{
			name:    ".ksyms without a kfunc",
			prog:    rawFrom(t, release, &btf.Datasec{Name: ".ksyms", Vars: []btf.VarSecinfo{{Type: release}}}),
			kfuncs:  []string{"bpf_task_release", "bpf_task_from_pid"},
			wantErr: "has a .ksyms section that does not list all its kfuncs",
		},
		{
			name:    "kfunc the kernel lacks",
			prog:    rawFrom(t, progFunc),
			kfuncs:  []string{"bpf_no_such_kfunc"},
			wantErr: `kfunc "bpf_no_such_kfunc" not found in kernel BTF`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, added, err := appendKfuncBTF(tt.prog, kfuncKernel(t), tt.kfuncs)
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
			requireAppendedTo(t, tt.prog, got)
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
			got, reused := shapeKfuncs([]*btf.Func{tt.fn}, specFrom(t, append([]btf.Type{progFunc}, tt.prog...)...))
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
	prog := specFrom(t,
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

// requireExternKsyms fails unless raw's .ksyms DATASEC lists exactly the extern FUNCs named want, each the only FUNC
// of its name.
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
	var names []string
	for _, v := range ds.Vars {
		if fn, ok := v.Type.(*btf.Func); !ok || fn.Linkage != btf.ExternFunc {
			t.Errorf(".ksyms entry %v is not an extern FUNC", v.Type)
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
	for _, name := range want {
		if funcs[name] != 1 {
			t.Errorf("%d FUNCs named %s, want 1", funcs[name], name)
		}
	}
}

// requireAppendedTo fails unless got's type and string sections start with those of orig, so that every type keeps
// its ID and every string its offset.
func requireAppendedTo(t *testing.T, orig, got []byte) {
	t.Helper()
	o, err := parseRawBTF(orig)
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseRawBTF(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(g.types, o.types) {
		t.Error("the original types are not a prefix of the new ones")
	}
	if !bytes.HasPrefix(g.strings, o.strings) {
		t.Error("the original strings are not a prefix of the new ones")
	}
}

func TestRelocateBTFTypes(t *testing.T) {
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	point := &btf.Struct{Name: "point", Size: 8, Members: []btf.Member{{Name: "x", Type: i32}, {Name: "y", Type: i32, Offset: 32}}}
	tests := []struct {
		name string
		typ  btf.Type
	}{
		{"int", i32},
		{"pointer", &btf.Pointer{Target: i32}},
		{"array", &btf.Array{Index: i32, Type: i32, Nelems: 4}},
		{"struct", point},
		{"union", &btf.Union{Name: "u", Size: 4, Members: []btf.Member{{Name: "a", Type: i32}}}},
		{"enum", &btf.Enum{Name: "e", Size: 4, Values: []btf.EnumValue{{Name: "A", Value: 1}, {Name: "B", Value: 2}}}},
		{"enum64", &btf.Enum{Name: "e64", Size: 8, Values: []btf.EnumValue{{Name: "BIG", Value: 1 << 40}}}},
		{"forward declaration", &btf.Fwd{Name: "opaque"}},
		{"typedef", &btf.Typedef{Name: "pid_t", Type: i32}},
		{"volatile", &btf.Volatile{Type: i32}},
		{"const", &btf.Const{Type: i32}},
		{"restrict", &btf.Restrict{Type: &btf.Pointer{Target: i32}}},
		{"function", &btf.Func{Name: "f", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
			Return: i32, Params: []btf.FuncParam{{Name: "p", Type: &btf.Pointer{Target: point}}}}}},
		{"variable", &btf.Var{Name: "v", Type: i32, Linkage: btf.GlobalVar}},
		{"data section", &btf.Datasec{Name: ".data", Size: 4, Vars: []btf.VarSecinfo{{Type: &btf.Var{Name: "w", Type: i32}, Size: 4}}}},
		{"float", &btf.Float{Name: "double", Size: 8}},
		{"declaration tag", &btf.Typedef{Name: "tagged", Type: i32, Tags: []string{"tag"}}},
		{"type tag", &btf.Pointer{Target: &btf.TypeTag{Value: "user", Type: i32}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Splice the type's records after another BTF's, as appendKfuncBTF does, and read it back.
			base, err := parseRawBTF(rawFrom(t, &btf.Typedef{Name: "base_a", Type: &btf.Int{Name: "base_int", Size: 2}}))
			if err != nil {
				t.Fatal(err)
			}
			records, err := relocateBTFTypes(bytes.Clone(base.types), base.order, sameID, 0)
			if err != nil {
				t.Fatal(err)
			}
			count := len(records)
			add, err := parseRawBTF(rawFrom(t, tt.typ))
			if err != nil {
				t.Fatal(err)
			}
			types := bytes.Clone(add.types)
			after := func(id btf.TypeID) btf.TypeID { return id + btf.TypeID(count) }
			if _, err := relocateBTFTypes(types, add.order, after, uint32(len(base.strings))); err != nil {
				t.Fatal(err)
			}
			spliced := &rawBTF{order: base.order, header: base.header,
				types: append(bytes.Clone(base.types), types...), strings: append(bytes.Clone(base.strings), add.strings...)}
			encoded, err := spliced.encode()
			if err != nil {
				t.Fatal(err)
			}
			spec, err := btf.LoadSpecFromReader(bytes.NewReader(encoded))
			if err != nil {
				t.Fatalf("spliced BTF does not parse: %v", err)
			}
			want, err := btf.LoadSpecFromReader(bytes.NewReader(rawFrom(t, tt.typ)))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := describeTypes(t, spec, count), describeTypes(t, want, 0); got != want {
				t.Errorf("spliced types:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// describeTypes formats the types of spec after the first skip, with the types they refer to, to compare two.
func describeTypes(t *testing.T, spec *btf.Spec, skip int) string {
	t.Helper()
	var b strings.Builder
	i := 0
	for typ, err := range spec.All() {
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := typ.(*btf.Void); ok {
			continue
		}
		if i++; i > skip {
			fmt.Fprintf(&b, "%v\n", typ)
		}
	}
	return b.String()
}

func TestRelocateBTFTypesErrors(t *testing.T) {
	record := func(kind uint32) []byte {
		b := make([]byte, 12)
		binary.LittleEndian.PutUint32(b[4:], kind<<24)
		return b
	}
	tests := []struct {
		name    string
		types   []byte
		wantErr string
	}{
		{"unknown kind", record(31), "unknown kind 31"},
		{"truncated header", make([]byte, 8), "truncated"},
		{"truncated data", record(btfKindInt), "truncated"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := relocateBTFTypes(tt.types, binary.LittleEndian, sameID, 0)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("relocateBTFTypes error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestParseRawBTF(t *testing.T) {
	good := rawFrom(t, progFunc)
	bad := func(edit func([]byte)) []byte {
		b := bytes.Clone(good)
		edit(b)
		return b
	}
	tests := []struct {
		name    string
		raw     []byte
		wantErr string
	}{
		{"valid", good, ""},
		{"shorter than the header", good[:10], "shorter than its header"},
		{"no magic", bad(func(b []byte) { b[0] = 0 }), "no magic number"},
		{"string section past the end", bad(func(b []byte) { binary.LittleEndian.PutUint32(b[20:], 1<<20) }), "sections outside it"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := parseRawBTF(tt.raw)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if encoded, err := r.encode(); err != nil || !bytes.Equal(encoded, tt.raw) {
					t.Errorf("encode does not give back the section it parsed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("parseRawBTF error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

// lineInfoIR is a program with debug information whose source, SOURCE, llc puts in its line information, and which
// calls a kfunc.
const lineInfoIR = `declare void @bpf_task_release(ptr)

define i32 @main_prog(ptr %ctx) section "xdp" !dbg !5 {
  call void @bpf_task_release(ptr null), !dbg !9
  ret i32 2, !dbg !10
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!3, !4}
!0 = distinct !DICompileUnit(language: DW_LANG_C99, file: !1, producer: "test", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "prog.go", directory: "SOURCE")
!3 = !{i32 7, !"Dwarf Version", i32 5}
!4 = !{i32 2, !"Debug Info Version", i32 3}
!5 = distinct !DISubprogram(name: "main_prog", scope: !1, file: !1, line: 1, type: !6, spFlags: DISPFlagDefinition, unit: !0)
!6 = !DISubroutineType(types: !7)
!7 = !{!8, !11}
!8 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!9 = !DILocation(line: 2, column: 1, scope: !5)
!10 = !DILocation(line: 3, column: 1, scope: !5)
!11 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
`

// TestAppendKfuncBTFKeepsLineInfo adds a kfunc's BTF to an object llc built with line information, which refers to
// the source lines in the .BTF section's strings, and checks that cilium/ebpf loads it with the same lines.
func TestAppendKfuncBTFKeepsLineInfo(t *testing.T) {
	llc := lookPathOrSkip(t, "llc")
	objcopy := lookPathOrSkip(t, "llvm-objcopy")
	dir := t.TempDir()
	source := "func main_prog(ctx unsafe.Pointer) int32 {\n\tbpf.TaskRelease(nil)\n\treturn 2\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "prog.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	ll := filepath.Join(dir, "prog.ll")
	if err := os.WriteFile(ll, []byte(strings.ReplaceAll(lineInfoIR, "SOURCE", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "prog.o")
	if out, err := exec.Command(llc, "-march=bpf", "-mcpu=v3", "-filetype=obj", "-o", obj, ll).CombinedOutput(); err != nil {
		t.Fatalf("llc: %v\n%s", err, out)
	}
	raw, err := readELFBTF(obj)
	if err != nil || raw == nil {
		t.Fatalf("llc emitted no .BTF: %v", err)
	}
	newBTF, added, err := appendKfuncBTF(raw, kfuncKernel(t), []string{"bpf_task_release"})
	if err != nil || added != 1 {
		t.Fatalf("appendKfuncBTF: added=%d err=%v", added, err)
	}
	if err := replaceELFSection(context.Background(), Config{Timeout: 10 * time.Second}, objcopy, obj, ".BTF", newBTF); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		t.Fatalf("cilium/ebpf cannot load the object: %v", err)
	}
	var lines []string
	for _, ins := range spec.Programs["main_prog"].Instructions {
		if l, ok := ins.Source().(*btf.Line); ok {
			lines = append(lines, strings.TrimSpace(l.Line()))
		}
	}
	if got := strings.Join(lines, "|"); !strings.Contains(got, "bpf.TaskRelease(nil)") || !strings.Contains(got, "return 2") {
		t.Errorf("line information = %q, want the source lines", got)
	}
	requireKsyms(t, obj, "bpf_task_release")
}
