package llvm

import (
	"context"
	"fmt"
	"go/version"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
)

// TinyGoEnv returns the environment in which TinyGo builds for Linux on arch, the architecture of the kernels a
// package build's object is for.
func TinyGoEnv(arch string) []string {
	return []string{"GOOS=linux", "GOARCH=" + arch}
}

// TinyGoRefusesGo reports whether TinyGo, by what it wrote to stderr, refuses the Go on PATH, which it checks before it
// builds anything.
func TinyGoRefusesGo(stderr string) bool {
	return strings.Contains(stderr, "requires go version")
}

// TinyGoGoAdvice is the advice for a TinyGo that refuses the Go on PATH.
const TinyGoGoAdvice = "put a Go it accepts first on PATH, or upgrade TinyGo (see docs/support-matrix.md)"

// reTinyGoGo matches the version of the Go on PATH in TinyGo's version output.
var reTinyGoGo = regexp.MustCompile(`using go version (go[^\s)]+)`)

// CheckTinyGo returns an error if what TinyGo builds with or writes is too new to read: the Go on PATH, for the type
// checker built into tinybpf, which is that of the Go that built it, or TinyGo's IR, for llvm-link, opt, or llc of an
// older LLVM. A version it can't read, TinyGo's or a tool's, it takes to be fine.
func (t Tools) CheckTinyGo(ctx context.Context, timeout time.Duration) error {
	if t.TinyGo == "" {
		return nil
	}
	tinygo, err := Run(ctx, timeout, nil, t.TinyGo, "version")
	if err != nil {
		return nil //nolint:nilerr // the build reports a TinyGo that fails
	}
	if m := reTinyGoGo.FindStringSubmatch(tinygo.Stdout); m != nil {
		built, _, _ := strings.Cut(runtime.Version(), " ") // without the experiments it was built with
		if version.IsValid(built) && version.Compare(version.Lang(m[1]), version.Lang(built)) > 0 {
			return fail.Wrap(diag.StageDiscover,
				fmt.Errorf("this tinybpf was built with %s, so it can't read the source of %s, the Go on PATH", built, m[1]),
				fmt.Sprintf("install a tinybpf built with %s or newer, as go install does with the Go on PATH, or put an "+
					"older Go first on PATH", version.Lang(m[1])))
		}
	}
	tinygoMajor, ok := Major(tinygo.Stdout)
	if !ok {
		return nil
	}
	for _, bin := range []string{t.LLVMLink, t.Opt, t.LLC} {
		res, err := Run(ctx, timeout, nil, bin, "--version")
		if err != nil {
			continue
		}
		if major, ok := Major(res.Stdout); ok && major < tinygoMajor {
			return fail.Wrap(diag.StageDiscover,
				fmt.Errorf("%s is LLVM %d's, older than TinyGo's LLVM %d, whose IR it can't read", bin, major, tinygoMajor),
				fmt.Sprintf("install LLVM %d or newer, or name its directory with Config.Toolchain.LLVMDir", tinygoMajor))
		}
	}
	return nil
}
