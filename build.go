package tinybpf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/pipeline"
)

// Build compiles Go source or links pre-compiled LLVM IR into a BPF ELF object, as c, over [Defaults], describes. It
// reports each of c's settings that is wrong at once, before it runs any tool, and then finds the tools. When ctx is
// done, it stops the tool that runs, and returns ctx's error.
func Build(ctx context.Context, c Config) (*Result, error) {
	cfg := Defaults()
	cfg.Override(c)
	if err := cfg.check(); err != nil {
		return nil, err
	}
	tools, err := llvm.DiscoverTools(llvm.ToolOverrides(cfg.Toolchain))
	if err != nil {
		return nil, err
	}
	artifacts, err := pipeline.Run(ctx, cfg.pipelineConfig(tools))
	if err != nil {
		return nil, err
	}
	return &Result{
		Output:   cfg.Output,
		TempDir:  artifacts.TempDir,
		Programs: artifacts.Contents.Programs,
		Maps:     artifacts.Contents.Maps,
	}, nil
}

// Defaults returns the Config that sets each setting that has a default to it, which [Build] overrides with the
// Config it is given.
func Defaults() Config {
	arch := os.Getenv("GOARCH")
	if arch == "" {
		arch = runtime.GOARCH
	}
	return Config{
		Output:     "bpf.o",
		CPU:        "v3",
		Arch:       arch,
		OptProfile: "default",
		Cache:      new(true),
		Timeout:    30 * time.Second,
		Jobs:       1,
		Stdout:     io.Discard,
		Stderr:     io.Discard,
	}
}

// supportedArches are the architectures tinybpf builds objects for, the ones bpf.PtRegs has a layout for.
var supportedArches = []string{"amd64", "arm64"}

// cpus are the BPF CPU versions llc generates code for. llc builds for "generic" in place of one it doesn't know, with
// only a warning.
var cpus = []string{"generic", "probe", "v1", "v2", "v3", "v4"}

// check returns an error for each of c's settings that is wrong, c being a Config with each default set.
func (c Config) check() error {
	var errs []error
	if (c.Package == "") == (len(c.Inputs) == 0) {
		errs = append(errs, errors.New("exactly one of Config.Package and Config.Inputs must be set"))
	}
	if c.Package != "" && !slices.Contains(supportedArches, c.Arch) {
		errs = append(errs, fmt.Errorf("tinybpf builds objects for amd64 and arm64 kernels, not %s; Config.Arch, or "+
			"GOARCH, names the architecture of the kernels the object is for", c.Arch))
	}
	if !slices.Contains(cpus, c.CPU) {
		errs = append(errs, fmt.Errorf("Config.CPU %q is not a BPF CPU version; the versions are %s", c.CPU,
			strings.Join(cpus, ", ")))
	}
	errs = append(errs, checkPrograms(c.Programs, c.ProgramType)...)
	if err := llvm.ValidateProfile(c.OptProfile); err != nil {
		errs = append(errs, fmt.Errorf("Config.OptProfile %w", err))
	}
	if c.Timeout < 0 {
		errs = append(errs, fmt.Errorf("Config.Timeout is %s, which is negative", c.Timeout))
	}
	if c.Jobs < 0 {
		errs = append(errs, fmt.Errorf("Config.Jobs is %d, which is negative", c.Jobs))
	}
	return fail.WrapErrors(diag.StageConfig, errs, "")
}

// pipelineConfig returns c, which check passes, as the pipeline's config, with the tools' paths.
func (c Config) pipelineConfig(tools llvm.Tools) pipeline.Config {
	return pipeline.Config{
		Package:      c.Package,
		Arch:         c.Arch,
		Inputs:       c.Inputs,
		Output:       c.Output,
		CPU:          c.CPU,
		Programs:     c.Programs,
		ProgramType:  c.ProgramType,
		OptProfile:   c.OptProfile,
		PassPipeline: c.PassPipeline,
		CustomPasses: c.CustomPasses,
		Cache:        *c.Cache,
		Timeout:      c.Timeout,
		Tools:        tools,
		KeepTemp:     c.KeepTemp,
		TempDir:      c.TempDir,
		DumpIR:       c.DumpIR,
		Verbose:      c.Verbose,
		Jobs:         c.Jobs,
		Stdout:       c.Stdout,
		Stderr:       c.Stderr,
	}
}
