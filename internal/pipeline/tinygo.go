package pipeline

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/gosrc"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/transform"
)

// compile compiles the package, if the build is of one, with TinyGo, for Linux on the architecture to build for, as the
// object's kernels run, to the IR the pipeline links, once it knows that tinybpf and the LLVM tools are new enough to
// read what they are given. The target sets the layout of bpf.PtRegs and the values of the syscall package's constants.
// It then reads the package's Go: it fails on a directive TinyGo ignored, and gives the IR the types TinyGo leaves out
// of it, as transform.Describe does.
func (rc *runContext) compile() error {
	if rc.cfg.Package == "" {
		return nil
	}
	if rc.cfg.Tools.TinyGo == "" {
		return fail.Wrap(diag.StageCompile, fmt.Errorf("package %s needs TinyGo, which is not installed", rc.cfg.Package),
			"install TinyGo from https://tinygo.org/getting-started/install/, or name it with Config.Toolchain.TinyGo")
	}
	if err := rc.cfg.Tools.CheckTinyGo(rc.ctx, rc.cfg.Timeout); err != nil {
		return err
	}
	args := slices.Concat([]string{"build"}, transform.TinyGoFlags, []string{"-o", rc.artifacts.CompiledLL, rc.cfg.Package})
	_, err := rc.runTool(diag.StageCompile, llvm.TinyGoEnv(rc.cfg.Arch), rc.cfg.Tools.TinyGo, args, func(stderr string) string {
		return tinygoCompileHint(stderr, rc.cfg.Package, rc.cfg.Arch)
	})
	if err != nil {
		return err
	}
	prog, err := rc.loadPackage()
	if err != nil {
		return fail.Wrap(diag.StageCompile, fmt.Errorf("reading the program's declarations: %w", err), "")
	}
	if err := fail.WrapErrors(diag.StageCompile, prog.IgnoredDirectives(),
		"declare the variable with a var of its own, the directive in the comment above it"); err != nil {
		return err
	}
	return transform.Describe(rc.artifacts.CompiledLL, rc.cfg.Arch, prog)
}

// loadPackage type-checks the package as TinyGo compiled it: from TinyGo's GOROOT, which holds its versions of the
// standard library, with the build tags TinyGo builds with.
func (rc *runContext) loadPackage() (*gosrc.Program, error) {
	env := llvm.TinyGoEnv(rc.cfg.Arch)
	args := slices.Concat([]string{"info", "-json"}, transform.TinyGoFlags)
	res, err := rc.runTool(diag.StageCompile, env, rc.cfg.Tools.TinyGo, args, nil)
	if err != nil {
		return nil, err
	}
	var info struct {
		GOROOT    string   `json:"goroot"`
		BuildTags []string `json:"build_tags"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &info); err != nil {
		return nil, fmt.Errorf("reading %s: %w", res.Command, err)
	}
	return gosrc.Load(rc.ctx, "", rc.cfg.Package, append(env, "GOROOT="+info.GOROOT), info.BuildTags)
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
