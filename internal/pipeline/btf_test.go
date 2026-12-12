package pipeline

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"

	"github.com/kyleseneker/tinybpf/internal/object"
)

// lookPathOrSkip returns the path of an LLVM tool or skips the test when it is not installed.
func lookPathOrSkip(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not found on PATH", name)
	}
	return p
}

// addBTFSection marshals types and adds them to obj as a .BTF section via llvm-objcopy.
func addBTFSection(t *testing.T, objcopy, obj string, types ...btf.Type) {
	t.Helper()
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	blob := obj + ".btf"
	if err := os.WriteFile(blob, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(objcopy, "--add-section", ".BTF="+blob, obj).CombinedOutput(); err != nil {
		t.Fatalf("add .BTF: %v\n%s", err, out)
	}
}

// requireKsyms asserts that raw, a .BTF section, has a .ksyms DATASEC listing exactly the named funcs.
func requireKsyms(t *testing.T, raw []byte, want ...string) {
	t.Helper()
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var ds *btf.Datasec
	if err := spec.TypeByName(".ksyms", &ds); err != nil {
		t.Fatalf("no .ksyms: %v", err)
	}
	var got []string
	for _, v := range ds.Vars {
		got = append(got, v.Type.TypeName())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf(".ksyms = %v, want %v", got, want)
	}
}

var progFunc = &btf.Func{Name: "main_prog", Linkage: btf.GlobalFunc,
	Type: &btf.FuncProto{Return: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}}}

func TestKfuncBTF(t *testing.T) {
	llc := lookPathOrSkip(t, "llc")
	objcopy := lookPathOrSkip(t, "llvm-objcopy")
	const kfunc = "bpf_rcu_read_lock"
	dir := t.TempDir()
	ll := filepath.Join(dir, "prog.ll")
	ir := "declare void @" + kfunc + "()\n" +
		"define i32 @main_prog(ptr %ctx) section \"xdp\" {\n  call void @" + kfunc + "()\n  ret i32 2\n}\n"
	if err := os.WriteFile(ll, []byte(ir), 0o600); err != nil {
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "prog.o")
	if out, err := exec.Command(llc, "-march=bpf", "-filetype=obj", "-o", obj, ll).CombinedOutput(); err != nil {
		t.Fatalf("llc: %v\n%s", err, out)
	}
	addBTFSection(t, objcopy, obj, progFunc)
	f, err := object.Read(obj)
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := &runContext{
		ctx: context.Background(),
		cfg: Config{Stdout: &stdout, Stderr: &stderr, Timeout: 10 * time.Second},
	}
	raw, err := rc.kfuncBTF(f)
	if err != nil && strings.Contains(err.Error(), "not found in kernel BTF") {
		t.Skipf("host kernel lacks %s: %v", kfunc, err)
	}
	if err != nil {
		t.Fatalf("kfuncBTF: %v", err)
	}
	if _, kerr := btf.LoadKernelSpec(); kerr != nil {
		if want := "warning: the object calls kfuncs (" + kfunc + ") but has no BTF for them"; !strings.Contains(stderr.String(), want) {
			t.Errorf("no kernel BTF: stderr = %q, want a warning containing %q", stderr.String(), want)
		}
		if raw != nil {
			t.Errorf("no kernel BTF: kfuncBTF = %d bytes, want none", len(raw))
		}
		return
	}
	if stdout.Len() > 0 {
		t.Errorf("without verbose, stdout = %q, want nothing", stdout.String())
	}
	requireKsyms(t, raw, kfunc)
}
