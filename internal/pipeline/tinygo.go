package pipeline

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/transform"
)

// compile compiles the package, if the build is of one, with TinyGo, for Linux on the architecture to build for, as the
// object's kernels run, to the IR the pipeline links, which the LLVM tools must be new enough to read. The target sets
// the layout of bpf.PtRegs and the values of the syscall package's constants.
func (rc *runContext) compile() error {
	if rc.cfg.Package == "" {
		return nil
	}
	if rc.cfg.Tools.TinyGo == "" {
		return fail.Wrap(diag.StageCompile, fmt.Errorf("package %s needs TinyGo, which is not installed", rc.cfg.Package),
			"install TinyGo from https://tinygo.org/getting-started/install/, or name it with Config.Toolchain.TinyGo")
	}
	if err := rc.cfg.Tools.CheckTinyGoLLVM(rc.ctx, rc.cfg.Timeout); err != nil {
		return err
	}
	args := slices.Concat([]string{"build"}, transform.TinyGoFlags, []string{"-o", rc.artifacts.CompiledLL, rc.cfg.Package})
	_, err := rc.runTool(diag.StageCompile, llvm.TinyGoEnv(rc.cfg.Arch), rc.cfg.Tools.TinyGo, args, func(stderr string) string {
		return tinygoCompileHint(stderr, rc.cfg.Package, rc.cfg.Arch)
	})
	return err
}

// tinygoCompileHint picks a user-facing hint for a failed TinyGo compile of pkg for arch.
func tinygoCompileHint(stderr, pkg, arch string) string {
	build := strings.Join(llvm.TinyGoEnv(arch), " ") + " tinygo build " + strings.Join(transform.TinyGoFlags, " ") + " " + pkg
	switch {
	case llvm.TinyGoRefusesGo(stderr):
		return "TinyGo refuses the Go on PATH; " + llvm.TinyGoGoAdvice
	case strings.Contains(stderr, "goroutine without a scheduler"):
		return "a BPF program has no scheduler, so it cannot start a goroutine"
	case reGoError.MatchString(stderr):
		return "fix the Go errors above; tinybpf compiles the package with: " + build
	}
	return "ensure TinyGo is installed and the package compiles with: " + build
}

// reGoError matches an error that TinyGo reports at a Go source position, such as "bpf/main.go:3:2: undefined: x".
var reGoError = regexp.MustCompile(`(?m)^\S+\.go:\d+(:\d+)?: `)
