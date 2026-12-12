package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/pprof"

	"github.com/kyleseneker/tinybpf"
)

// linkCommand registers link's flags, and returns its action, which links LLVM IR into a BPF ELF object.
func linkCommand(fs *flag.FlagSet) action {
	var configPath, profilePath string
	var flags tinybpf.Config
	fs.Var((*multiStringFlag)(&flags.Inputs), "input", "Input LLVM file (.ll, .bc, .o, .a). Repeat for multiple modules.")
	fs.Var((*multiStringFlag)(&flags.Inputs), "i", "Input LLVM file (shorthand).")
	registerConfigFlag(fs, &configPath)
	registerBuildFlags(fs, &flags)
	fs.IntVar(&flags.Jobs, "jobs", 0, "Number of parallel input normalization workers (default 1).")
	fs.IntVar(&flags.Jobs, "j", 0, "Number of parallel input normalization workers (shorthand).")
	fs.StringVar(&profilePath, "profile", "", "Base path for CPU + heap profiles.")
	return func(ctx context.Context, c *call) int {
		if len(flags.Inputs) == 0 {
			return c.usageErrorf("at least one --input is required")
		}
		file, err := loadProjectConfig(configPath)
		if err != nil {
			return c.errorf("%v", err)
		}
		if profilePath != "" {
			cleanup, err := startProfiling(profilePath, c.stderr, pprof.WriteHeapProfile)
			if err != nil {
				fmt.Fprintf(c.stderr, "warning: profiling failed to start: %v\n", err)
			} else {
				defer cleanup()
			}
		}
		return buildAndReport(ctx, c, file, flags)
	}
}

// heapProfileWriter writes a heap profile to w, as pprof.WriteHeapProfile does.
type heapProfileWriter func(w io.Writer) error

// startProfiling starts CPU profiling and returns a cleanup function that
// stops the CPU profile and writes a heap memory profile on completion.
func startProfiling(basePath string, w io.Writer, writeHeap heapProfileWriter) (func(), error) {
	cpuPath := basePath + ".cpu.prof"
	f, err := os.Create(cpuPath)
	if err != nil {
		return nil, fmt.Errorf("creating CPU profile: %w", err)
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("starting CPU profile: %w", err)
	}

	cleanup := func() {
		pprof.StopCPUProfile()
		_ = f.Close()
		fmt.Fprintf(w, "cpu profile: %s\n", cpuPath)

		memPath := basePath + ".mem.prof"
		mf, err := os.Create(memPath)
		if err != nil {
			fmt.Fprintf(w, "warning: memory profile: %v\n", err)
			return
		}
		defer func() { _ = mf.Close() }()
		runtime.GC()
		if err := writeHeap(mf); err != nil {
			fmt.Fprintf(w, "warning: memory profile: %v\n", err)
			return
		}
		fmt.Fprintf(w, "memory profile: %s\n", memPath)
	}
	return cleanup, nil
}
