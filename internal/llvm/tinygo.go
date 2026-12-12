package llvm

import (
	"context"
	"fmt"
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

// CheckTinyGoLLVM returns an error if llvm-link, opt, or llc, which read the IR TinyGo writes or IR made from it, is
// of an LLVM older than TinyGo's, which can't read it. A version it can't read, TinyGo's or a tool's, it takes to be
// new enough.
func (t Tools) CheckTinyGoLLVM(ctx context.Context, timeout time.Duration) error {
	// llvmMajor returns the LLVM major version bin's version output, with flag, names.
	llvmMajor := func(bin, flag string) (int, bool) {
		res, err := Run(ctx, timeout, nil, bin, flag)
		if err != nil {
			return 0, false
		}
		return Major(res.Stdout)
	}
	if t.TinyGo == "" {
		return nil
	}
	tinygoMajor, ok := llvmMajor(t.TinyGo, "version")
	if !ok {
		return nil
	}
	for _, bin := range []string{t.LLVMLink, t.Opt, t.LLC} {
		if major, ok := llvmMajor(bin, "--version"); ok && major < tinygoMajor {
			return fail.Wrap(diag.StageDiscover,
				fmt.Errorf("%s is LLVM %d's, older than TinyGo's LLVM %d, whose IR it can't read", bin, major, tinygoMajor),
				fmt.Sprintf("install LLVM %d or newer, or name its directory with Config.Toolchain.LLVMDir", tinygoMajor))
		}
	}
	return nil
}
