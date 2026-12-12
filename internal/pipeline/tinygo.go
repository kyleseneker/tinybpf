package pipeline

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/transform"
)

// compile compiles the package, if the build is of one, with TinyGo, for Linux on the architecture to build for, as the
// object's kernels run, to the IR the pipeline links. The target sets the layout of bpf.PtRegs and the values of the
// syscall package's constants.
func (rc *runContext) compile() error {
	if rc.cfg.Package == "" {
		return nil
	}
	tinygo, err := resolveTinyGo(rc.cfg.Tools.TinyGo)
	if err != nil {
		return err
	}
	args := slices.Concat([]string{"build"}, transform.TinyGoFlags, []string{"-o", rc.artifacts.CompiledLL, rc.cfg.Package})
	_, err = rc.runTool(diag.StageCompile, targetEnv(rc.cfg.Arch), tinygo, args, func(stderr string) string {
		return tinygoCompileHint(stderr, rc.cfg.Package, rc.cfg.Arch)
	})
	return err
}

// targetEnv returns the environment that has TinyGo compile for Linux on arch.
func targetEnv(arch string) []string {
	return []string{"GOOS=linux", "GOARCH=" + arch}
}

// tinygoCompileHint picks a user-facing hint for a failed TinyGo compile of pkg for arch.
func tinygoCompileHint(stderr, pkg, arch string) string {
	build := strings.Join(targetEnv(arch), " ") + " tinygo build " + strings.Join(transform.TinyGoFlags, " ") + " " + pkg
	switch {
	case strings.Contains(stderr, "requires go version"):
		return "this TinyGo release does not support the Go toolchain on PATH; " +
			"upgrade TinyGo or put a supported Go first on PATH (see docs/support-matrix.md)"
	case strings.Contains(stderr, "goroutine without a scheduler"):
		return "a BPF program has no scheduler, so it cannot start a goroutine"
	case reGoError.MatchString(stderr):
		return "fix the Go errors above; tinybpf compiles the package with: " + build
	}
	return "ensure TinyGo is installed and the package compiles with: " + build
}

// reGoError matches an error that TinyGo reports at a Go source position, such as "bpf/main.go:3:2: undefined: x".
var reGoError = regexp.MustCompile(`(?m)^\S+\.go:\d+(:\d+)?: `)

// resolveTinyGo resolves the TinyGo binary and returns the path.
func resolveTinyGo(override string) (string, error) {
	if override != "" {
		if _, err := os.Stat(override); err != nil {
			return "", fmt.Errorf("tinygo not found at %q: %w", override, err)
		}
		return override, nil
	}
	path, err := exec.LookPath("tinygo")
	if err != nil {
		return "", fmt.Errorf("tinygo not found on PATH (install from tinygo.org or set Toolchain.TinyGo)")
	}
	return path, nil
}
