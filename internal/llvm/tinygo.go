package llvm

import "strings"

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
