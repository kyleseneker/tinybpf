package tinybpf

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/codegen"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/pipeline"
)

// Build compiles Go source or links pre-compiled LLVM IR into a BPF ELF
// object.
func Build(ctx context.Context, req Request) (*Result, error) {
	if err := validateRequest(&req); err != nil {
		return nil, err
	}
	applyRequestDefaults(&req)

	inputs := req.Inputs
	var cleanTempDir func()

	if req.Package != "" {
		tinygo, err := resolveTinyGo(req.Toolchain.TinyGo)
		if err != nil {
			return nil, err
		}

		buildDir := req.TempDir
		if buildDir == "" {
			var err error
			buildDir, cleanTempDir, err = makeTempBuildDir()
			if err != nil {
				return nil, fmt.Errorf("creating build directory: %w", err)
			}
			defer func() {
				if !req.KeepTemp && cleanTempDir != nil {
					cleanTempDir()
				}
			}()
		}

		irFile, err := compileTinyGo(ctx, req, tinygo, req.Package, buildDir)
		if err != nil {
			return nil, err
		}
		inputs = []string{irFile}
	}

	cfg := requestToPipelineConfig(req, inputs)
	artifacts, err := pipeline.Run(ctx, cfg)
	if err != nil {
		return nil, err
	}

	result := &Result{
		Output:  req.Output,
		TempDir: artifacts.TempDir,
	}

	if obj, err := codegen.ReadObject(req.Output, nil); err == nil {
		result.Programs = obj.Programs
		result.Maps = obj.Maps
	}

	return result, nil
}

// validateRequest validates the request and returns an error if the request is invalid. For a package, it resolves
// the architecture to build for.
func validateRequest(req *Request) error {
	hasPackage := req.Package != ""
	hasInputs := len(req.Inputs) > 0
	if hasPackage == hasInputs {
		return fmt.Errorf("exactly one of Package or Inputs must be set")
	}
	if hasPackage {
		arch, err := targetArch(req.Arch)
		if err != nil {
			return err
		}
		req.Arch = arch
	}
	return llvm.ValidateProfile(req.OptProfile)
}

// supportedArches are the architectures tinybpf builds objects for, the ones bpf.PtRegs has a layout for.
var supportedArches = []string{"amd64", "arm64"}

// targetArch returns the architecture to build for: arch, or $GOARCH, which go generate sets to the target of its
// build, or the host's.
func targetArch(arch string) (string, error) {
	if arch == "" {
		arch = os.Getenv("GOARCH")
	}
	if arch == "" {
		arch = runtime.GOARCH
	}
	if !slices.Contains(supportedArches, arch) {
		return "", fail.Wrap(diag.StageCompile, fmt.Errorf("tinybpf builds objects for amd64 and arm64 kernels, not %s", arch),
			"name the architecture of the kernels the object is for with --arch, build.arch in tinybpf.json, or GOARCH")
	}
	return arch, nil
}

// applyRequestDefaults applies the default values to the request.
func applyRequestDefaults(req *Request) {
	if req.Output == "" {
		req.Output = "bpf.o"
	}
	if req.Timeout <= 0 {
		req.Timeout = 30 * time.Second
	}
	if req.Stdout == nil {
		req.Stdout = io.Discard
	}
	if req.Stderr == nil {
		req.Stderr = io.Discard
	}
}

// requestToPipelineConfig converts the request to a pipeline configuration.
func requestToPipelineConfig(req Request, inputs []string) pipeline.Config {
	return pipeline.Config{
		Inputs:       inputs,
		Output:       req.Output,
		CPU:          req.CPU,
		KeepTemp:     req.KeepTemp,
		Verbose:      req.Verbose,
		PassPipeline: req.PassPipeline,
		OptProfile:   req.OptProfile,
		Timeout:      req.Timeout,
		TempDir:      req.TempDir,
		EnableBTF:    req.EnableBTF,
		Programs:     req.Programs,
		Sections:     req.Sections,
		Tools:        req.Toolchain.ToolOverrides,
		Stdout:       req.Stdout,
		Stderr:       req.Stderr,
		Jobs:         req.Jobs,
		CustomPasses: req.CustomPasses,
		DumpIR:       req.DumpIR,
		ProgramType:  req.ProgramType,
		Cache:        req.Cache,
	}
}

// tinygoFlags are the TinyGo build flags; -opt=0 keeps the typed field accesses the CO-RE pass relocates.
var tinygoFlags = []string{"-gc=none", "-scheduler=none", "-panic=trap", "-opt=0"}

// compileTinyGo compiles the TinyGo package for Linux on req.Arch, as the object's kernels run, and returns the IR
// file. The target sets the layout of bpf.PtRegs and the values of the syscall package's constants.
func compileTinyGo(ctx context.Context, req Request, tinygo, pkg, workDir string) (string, error) {
	irFile := filepath.Join(workDir, "program.ll")
	args := append([]string{"build"}, tinygoFlags...)
	args = append(args, "-o", irFile, pkg)
	target := targetEnv(req.Arch)
	cmdStr := strings.Join(target, " ") + " " + tinygo + " " + strings.Join(args, " ")

	if req.Verbose {
		fmt.Fprintf(req.Stdout, "[tinygo-compile] %s\n", cmdStr)
	}

	cmdCtx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, tinygo, args...)
	cmd.Env = append(os.Environ(), target...)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Run(); err != nil {
		return "", fail.WrapCmd(diag.StageCompile, err, cmdStr, stderrBuf.String(),
			tinygoCompileHint(stderrBuf.String(), pkg, req.Arch))
	}
	return irFile, nil
}

// targetEnv returns the environment that has TinyGo compile for Linux on arch.
func targetEnv(arch string) []string {
	return []string{"GOOS=linux", "GOARCH=" + arch}
}

// tinygoCompileHint picks a user-facing hint for a failed TinyGo compile of pkg for arch.
func tinygoCompileHint(stderr, pkg, arch string) string {
	build := strings.Join(targetEnv(arch), " ") + " tinygo build " + strings.Join(tinygoFlags, " ") + " " + pkg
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

// makeTempBuildDir makes a temporary build directory and returns the path and a cleanup function.
func makeTempBuildDir() (dir string, cleanup func(), err error) {
	dir, err = os.MkdirTemp("", "tinybpf-build-")
	if err != nil {
		return "", nil, err
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}
