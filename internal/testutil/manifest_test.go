package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// recorder is a testing.TB that records what Golden reports, without failing the test.
type recorder struct {
	testing.TB
	reports []string
}

func (r *recorder) Helper() {}

func (r *recorder) Fatal(args ...any) { r.reports = append(r.reports, fmt.Sprint(args...)) }

func (r *recorder) Fatalf(format string, args ...any) {
	r.reports = append(r.reports, fmt.Sprintf(format, args...))
}

func (r *recorder) Errorf(format string, args ...any) {
	r.reports = append(r.reports, fmt.Sprintf(format, args...))
}

func TestGolden(t *testing.T) {
	tests := []struct {
		name      string
		golden    string // the golden file's content; none if ""
		got       string
		update    string // UPDATE's value
		wantFile  string // the golden file's content after
		wantError string // a substring of what Golden reports; nothing if ""
	}{
		{name: "the same", golden: "a\nb\n", got: "a\nb\n", wantFile: "a\nb\n"},
		{name: "different", golden: "a\nb\n", got: "a\nc\n", wantFile: "a\nb\n",
			wantError: "is out of date, which the test rewrites with UPDATE=1:\n-b\n+c\n"},
		{name: "missing", got: "a\n", wantError: "the test writes it with UPDATE=1"},
		{name: "rewritten with UPDATE", golden: "a\nb\n", got: "a\nc\n", update: "1", wantFile: "a\nc\n"},
		{name: "written with UPDATE", got: "a\n", update: "1", wantFile: "a\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			golden := filepath.Join(t.TempDir(), "x.manifest")
			if tt.golden != "" {
				WriteFile(t, filepath.Dir(golden), filepath.Base(golden), tt.golden)
			}
			t.Setenv("UPDATE", tt.update)
			r := &recorder{TB: t}
			Golden(r, golden, tt.got)
			if got := strings.Join(r.reports, "\n"); tt.wantError == "" && got != "" ||
				!strings.Contains(got, tt.wantError) {
				t.Errorf("Golden reported %q, want %q", got, tt.wantError)
			}
			if data, _ := os.ReadFile(golden); string(data) != tt.wantFile {
				t.Errorf("golden file = %q, want %q", data, tt.wantFile)
			}
		})
	}
}

func TestManifest(t *testing.T) {
	hash := &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: 1}
	u32 := &btf.Int{Name: "uint32", Size: 4}
	tests := []struct {
		name string
		spec *ebpf.CollectionSpec
		want string
	}{
		{
			name: "a program that looks up a map and calls a kfunc",
			spec: &ebpf.CollectionSpec{
				Maps: map[string]*ebpf.MapSpec{"m": hash},
				Programs: map[string]*ebpf.ProgramSpec{"p": {License: "GPL", SectionName: "xdp", Type: ebpf.XDP, Instructions: asm.Instructions{
					asm.LoadMapPtr(asm.R1, 0).WithReference("m"),
					asm.FnMapLookupElem.Call(),
					asm.Call.Label("bpf_kfunc"),
					asm.Return(),
				}}},
			},
			want: "license GPL\nprogram p\n\tsection xdp\n\ttype XDP\n\thelpers FnMapLookupElem\n\tkfuncs bpf_kfunc\n\tmaps m\n" +
				"map m\n\ttype Hash\n\tkey 4\n\tvalue 8\n\tmax entries 1\n",
		},
		{
			name: "a program that reads a kconfig variable and a kernel symbol's address",
			spec: &ebpf.CollectionSpec{
				Programs: map[string]*ebpf.ProgramSpec{"p": {License: "GPL", SectionName: "kprobe/f", Type: ebpf.Kprobe, Instructions: asm.Instructions{
					asm.LoadMapValue(asm.R1, 0, 0),
					asm.LoadImm(asm.R2, 0, asm.DWord).WithReference("bpf_prog_active"),
					asm.Return(),
				}}},
				Types: BTFSpec(t,
					&btf.Datasec{Name: ".kconfig", Vars: []btf.VarSecinfo{{Size: 4, Type: &btf.Var{
						Name: "LINUX_KERNEL_VERSION", Type: &btf.Int{Name: "uint32", Size: 4}, Linkage: btf.ExternVar}}}},
					&btf.Datasec{Name: ".ksyms", Vars: []btf.VarSecinfo{
						{Type: &btf.Var{Name: "bpf_prog_active", Type: &btf.Void{}, Linkage: btf.ExternVar}},
						{Type: &btf.Func{Name: "bpf_kfunc", Type: &btf.FuncProto{Return: &btf.Void{}}, Linkage: btf.ExternFunc}},
					}}),
			},
			want: "license GPL\nprogram p\n\tsection kprobe/f\n\ttype Kprobe\n\tmaps .kconfig\n\tksyms bpf_prog_active\n" +
				"extern LINUX_KERNEL_VERSION\n\tsection .kconfig\n\ttype Int:\"uint32\"[unsigned size=4]\n" +
				"extern bpf_kfunc\n\tsection .ksyms\n\ttype void (void)\n" +
				"extern bpf_prog_active\n\tsection .ksyms\n\ttype Void\n",
		},
		{
			name: "a global function, beside a program and a function that is not",
			spec: &ebpf.CollectionSpec{
				Programs: map[string]*ebpf.ProgramSpec{"p": {License: "GPL", SectionName: "xdp", Type: ebpf.XDP}},
				Types: BTFSpec(t,
					&btf.Func{Name: "p", Type: &btf.FuncProto{Return: u32}, Linkage: btf.GlobalFunc},
					&btf.Func{Name: "main.f", Type: &btf.FuncProto{Return: u32}, Linkage: btf.StaticFunc},
					&btf.Func{Name: "g", Linkage: btf.GlobalFunc, ParamTags: [][]string{nil, {"arg:ctx"}}, Type: &btf.FuncProto{
						Return: u32, Params: []btf.FuncParam{{Name: "n", Type: u32}, {Name: "ctx", Type: &btf.Pointer{Target: &btf.Void{}}}}}}),
			},
			want: "license GPL\nprogram p\n\tsection xdp\n\ttype XDP\nfunction g\n\ttype uint32 (uint32, void *)\n\tparameter 2 arg:ctx\n",
		},
		{
			name: "a map of maps, pinned",
			spec: &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"outer": {Type: ebpf.HashOfMaps, KeySize: 4,
				ValueSize: 4, MaxEntries: 2, Pinning: ebpf.PinByName, InnerMap: hash}}},
			want: "map outer\n\ttype HashOfMaps\n\tkey 4\n\tvalue 4\n\tmax entries 2\n\tpinning 1\n\tinner map\n" +
				"\t\ttype Hash\n\t\tkey 4\n\t\tvalue 8\n\t\tmax entries 1\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Manifest(tt.spec); got != tt.want {
				t.Errorf("Manifest =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

func TestCType(t *testing.T) {
	i32 := &btf.Int{Name: "int32", Size: 4, Encoding: btf.Signed}
	task := &btf.Struct{Name: "task_struct"}
	tests := []struct {
		name string
		typ  btf.Type
		want string
	}{
		{"void", &btf.Void{}, "void"},
		{"an integer", i32, "int32"},
		{"a struct pointer, past its typedef", &btf.Pointer{Target: &btf.Typedef{Name: "bpfCoreTaskStruct", Type: task}},
			"struct task_struct *"},
		{"a pointer to a pointer", &btf.Pointer{Target: &btf.Pointer{Target: &btf.Void{}}}, "void **"},
		{"a const union", &btf.Const{Type: &btf.Union{Name: "u"}}, "union u"},
		{"an anonymous struct, as TinyGo describes a Go struct", &btf.Typedef{Name: "ctOpts", Type: &btf.Struct{}},
			"struct {...}"},
		{"a prototype", &btf.FuncProto{Return: &btf.Pointer{Target: task}, Params: []btf.FuncParam{{Type: i32}}},
			"struct task_struct *(int32)"},
		{"a prototype of no parameters", &btf.FuncProto{Return: &btf.Void{}}, "void (void)"},
		{"an array, as cilium/ebpf formats it", &btf.Array{Type: i32, Nelems: 2}, "Array[index=<nil> type=Int:\"int32\" n=2]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cType(tt.typ); got != tt.want {
				t.Errorf("cType = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInstructionUse(t *testing.T) {
	tests := []struct {
		name               string
		ins                asm.Instruction
		wantKind, wantWhat string
	}{
		{"a helper", asm.FnMapLookupElem.Call(), "helpers", "FnMapLookupElem"},
		{"a kfunc", asm.Call.Label("bpf_kfunc"), "kfuncs", "bpf_kfunc"},
		{"a function the program defines", asm.Call.Label("double"), "calls", "double"},
		{"a map", asm.LoadMapValue(asm.R1, 0, 0).WithReference(".bss"), "maps", ".bss"},
		{"a kconfig variable", asm.LoadMapValue(asm.R1, 0, 0), "maps", ".kconfig"},
		{"a kernel symbol's address", asm.LoadImm(asm.R1, 0, asm.DWord).WithReference("bpf_prog_active"), "ksyms",
			"bpf_prog_active"},
		{"a function's address", asm.Instruction{OpCode: asm.LoadImmOp(asm.DWord), Src: asm.PseudoFunc}.WithReference("cb"),
			"", ""},
		{"a constant", asm.LoadImm(asm.R1, 1, asm.DWord), "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind, what := instructionUse(tt.ins, map[string]bool{"double": true})
			if kind != tt.wantKind || what != tt.wantWhat {
				t.Errorf("instructionUse(%v) = %q, %q; want %q, %q", tt.ins, kind, what, tt.wantKind, tt.wantWhat)
			}
		})
	}
}

func TestLineDiff(t *testing.T) {
	tests := []struct {
		name, want, got, diff string
	}{
		{"the same", "a\nb", "a\nb", ""},
		{"a changed line", "a\nb", "a\nc", "-b\n+c\n"},
		{"a new line", "a", "a\nb", "+b\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LineDiff(tt.want, tt.got); got != tt.diff {
				t.Errorf("LineDiff(%q, %q) = %q, want %q", tt.want, tt.got, got, tt.diff)
			}
		})
	}
}
