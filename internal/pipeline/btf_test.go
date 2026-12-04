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

	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestFakeELFsHaveNoExterns(t *testing.T) {
	dir := t.TempDir()
	minimal := filepath.Join(dir, "minimal.o")
	if err := os.WriteFile(minimal, testutil.MinimalBPFELF(), 0o600); err != nil {
		t.Fatal(err)
	}
	llc := testutil.MakeFakeTool(t, dir, "llc", testutil.LLCELFScript)
	scripted := filepath.Join(dir, "scripted.o")
	if out, err := exec.Command(llc, "-o", scripted).CombinedOutput(); err != nil {
		t.Fatalf("fake llc: %v\n%s", err, out)
	}
	for _, p := range []string{minimal, scripted} {
		syms, err := findUndefinedFuncSymbols(p)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(p), err)
		}
		if len(syms) != 0 {
			t.Errorf("%s: fixture has undefined function symbols %v", filepath.Base(p), syms)
		}
	}
}

func specFrom(t *testing.T, types ...btf.Type) *btf.Spec {
	t.Helper()
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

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

// requireKsyms asserts that obj's .BTF has a .ksyms DATASEC listing exactly the named funcs.
func requireKsyms(t *testing.T, obj string, want ...string) {
	t.Helper()
	raw, err := readELFBTF(obj)
	if err != nil || raw == nil {
		t.Fatalf("read .BTF: raw=%v err=%v", raw, err)
	}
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

func TestKfuncBTFELFRoundTrip(t *testing.T) {
	objcopy := lookPathOrSkip(t, "llvm-objcopy")
	obj := filepath.Join(t.TempDir(), "prog.o")
	if err := os.WriteFile(obj, testutil.MinimalBPFELF(), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := readELFBTF(obj); err != nil || raw != nil {
		t.Fatalf("object without .BTF: raw=%v err=%v, want nil, nil", raw, err)
	}
	addBTFSection(t, objcopy, obj, progFunc)

	raw, err := readELFBTF(obj)
	if err != nil || raw == nil {
		t.Fatalf("read .BTF: raw=%v err=%v", raw, err)
	}
	kernel := specFrom(t, &btf.Func{Name: "bpf_rcu_read_lock", Linkage: btf.GlobalFunc,
		Type: &btf.FuncProto{Return: &btf.Void{}}})
	newBTF, added, err := appendKfuncBTF(raw, kernel, []string{"bpf_rcu_read_lock"})
	if err != nil || added != 1 {
		t.Fatalf("appendKfuncBTF: added=%d err=%v", added, err)
	}
	cfg := Config{Timeout: 10 * time.Second}
	if err := replaceELFSection(context.Background(), cfg, objcopy, obj, ".BTF", newBTF); err != nil {
		t.Fatalf("replace .BTF: %v", err)
	}

	requireKsyms(t, obj, "bpf_rcu_read_lock")
	final, err := readELFBTF(obj)
	if err != nil {
		t.Fatal(err)
	}
	requireAppendedTo(t, raw, final)
}

func TestInjectKfuncBTF(t *testing.T) {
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
	if syms, err := findUndefinedFuncSymbols(obj); err != nil || len(syms) != 1 || syms[0] != kfunc {
		t.Fatalf("undefined symbols = %v, %v; want [%s]", syms, err, kfunc)
	}
	addBTFSection(t, objcopy, obj, progFunc)

	var stdout, stderr bytes.Buffer
	rc := &runContext{
		ctx:   context.Background(),
		cfg:   Config{Output: obj, Stdout: &stdout, Stderr: &stderr, Timeout: 10 * time.Second},
		tools: llvm.Tools{Objcopy: objcopy},
	}
	err := rc.injectKfuncBTF()
	if err != nil && strings.Contains(err.Error(), "not found in kernel BTF") {
		t.Skipf("host kernel lacks %s: %v", kfunc, err)
	}
	if err != nil {
		t.Fatalf("injectKfuncBTF: %v", err)
	}
	if _, kerr := btf.LoadKernelSpec(); kerr != nil {
		if want := "warning: the object calls kfuncs (" + kfunc + ") but has no BTF for them"; !strings.Contains(stderr.String(), want) {
			t.Errorf("no kernel BTF: stderr = %q, want a warning containing %q", stderr.String(), want)
		}
		return
	}
	if stdout.Len() > 0 {
		t.Errorf("without verbose, stdout = %q, want nothing", stdout.String())
	}
	requireKsyms(t, obj, kfunc)
}

func TestInjectBTFKeepsLLCBTF(t *testing.T) {
	objcopy := lookPathOrSkip(t, "llvm-objcopy")
	dir := t.TempDir()
	obj := filepath.Join(dir, "prog.o")
	if err := os.WriteFile(obj, testutil.MinimalBPFELF(), 0o600); err != nil {
		t.Fatal(err)
	}
	addBTFSection(t, objcopy, obj, progFunc)
	before, err := os.ReadFile(obj)
	if err != nil {
		t.Fatal(err)
	}

	pahole := testutil.MakeFakeTool(t, dir, "pahole", "echo 'pahole must not run' >&2\nexit 1\n")
	var stdout bytes.Buffer
	cfg := Config{Output: obj, Timeout: 10 * time.Second, Verbose: true, Stdout: &stdout}
	if err := injectBTF(context.Background(), cfg, llvm.Tools{Pahole: pahole}); err != nil {
		t.Fatalf("injectBTF ran pahole on an object that already has .BTF: %v", err)
	}
	after, err := os.ReadFile(obj)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("object changed although .BTF was already present")
	}
	if !strings.Contains(stdout.String(), "skipping pahole") {
		t.Errorf("expected skip notice, got %q", stdout.String())
	}
}
