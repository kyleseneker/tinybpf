// Package llvmtest runs the LLVM tools a build finds, for tests, which fail without them: LLVM is a requirement of
// tinybpf's tests, as of its builds.
package llvmtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/llvm"
)

// Tools returns the LLVM tools a build finds, as llvm.DiscoverTools does, and fails the test without them.
func Tools(tb testing.TB) llvm.Tools {
	tb.Helper()
	tools, err := llvm.DiscoverTools(llvm.ToolOverrides{})
	if err != nil {
		tb.Fatalf("the test runs LLVM's tools: %v", err)
	}
	return tools
}

// Tool returns the path of the LLVM tool name, such as llvm-objcopy, which a build doesn't run, from the LLVM whose
// llc Tools finds, and fails the test without it.
func Tool(tb testing.TB, name string) string {
	tb.Helper()
	path := filepath.Join(filepath.Dir(Tools(tb).LLC), name)
	if _, err := exec.LookPath(path); err != nil {
		tb.Fatalf("the test runs %s, which LLVM installs beside llc: %v", name, err)
	}
	return path
}

// Object compiles ir to a BPF object with llc, passing it llcArgs, or -march=bpf -mcpu=v3 without them, and returns
// the object's path.
func Object(tb testing.TB, ir string, llcArgs ...string) string {
	tb.Helper()
	dir := tb.TempDir()
	ll, obj := filepath.Join(dir, "prog.ll"), filepath.Join(dir, "prog.o")
	if err := os.WriteFile(ll, []byte(ir), 0o600); err != nil {
		tb.Fatal(err)
	}
	if len(llcArgs) == 0 {
		llcArgs = []string{"-march=bpf", "-mcpu=v3"}
	}
	run(tb, Tools(tb).LLC, slices.Concat(llcArgs, []string{"-filetype=obj", "-o", obj, ll})...)
	return obj
}

// Opt runs opt with args on ir and returns the IR it writes.
func Opt(tb testing.TB, ir string, args ...string) string {
	tb.Helper()
	dir := tb.TempDir()
	in, out := filepath.Join(dir, "in.ll"), filepath.Join(dir, "out.ll")
	if err := os.WriteFile(in, []byte(ir), 0o600); err != nil {
		tb.Fatal(err)
	}
	run(tb, Tools(tb).Opt, slices.Concat(args, []string{"-S", "-o", out, in})...)
	data, err := os.ReadFile(out)
	if err != nil {
		tb.Fatal(err)
	}
	return string(data)
}

// run runs tool with args, and fails the test with its output if it fails.
func run(tb testing.TB, tool string, args ...string) {
	tb.Helper()
	if out, err := exec.Command(tool, args...).CombinedOutput(); err != nil {
		tb.Fatalf("%s: %v\n%s", filepath.Base(tool), err, out)
	}
}
