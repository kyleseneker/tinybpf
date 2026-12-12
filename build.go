package tinybpf

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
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

	artifacts, err := pipeline.Run(ctx, requestToPipelineConfig(req))
	if err != nil {
		return nil, err
	}

	return &Result{
		Output:   req.Output,
		TempDir:  artifacts.TempDir,
		Programs: artifacts.Contents.Programs,
		Maps:     artifacts.Contents.Maps,
	}, nil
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
func requestToPipelineConfig(req Request) pipeline.Config {
	return pipeline.Config{
		Package:      req.Package,
		Arch:         req.Arch,
		TinyGo:       req.Toolchain.TinyGo,
		Inputs:       req.Inputs,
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
