// Package doctor implements the `tinybpf doctor` subcommand, which finds and version-checks the toolchain's binaries,
// LLVM's and TinyGo, as a build would.
package doctor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/llvm"
)

// minLLVMMajor is the LLVM floor used when the installed TinyGo's LLVM version is unknown.
const minLLVMMajor = 22

// Config holds settings for the doctor check.
type Config struct {
	Tools   llvm.ToolOverrides // the tools to check
	Arch    string             // the architecture a package build has TinyGo build for
	Stdout  io.Writer
	Timeout time.Duration
}

// Run reports the path and version of each tool a build would use and warns of each problem it finds. It returns
// an error, after reporting every check, if a tool a build needs can't be used, and ctx's error once ctx is done.
func Run(ctx context.Context, cfg Config) error {
	normalizeConfig(&cfg)

	fmt.Fprintln(cfg.Stdout, "tinybpf doctor")

	tools, found := llvm.FindTools(cfg.Tools)
	llvmMajor, tinygo, tinygoLine, errs := reportTools(ctx, cfg, found)

	var warnings []string
	if i := slices.IndexFunc(found, func(t llvm.FoundTool) bool { return t.Name == "tinygo" }); found[i].Path == "" &&
		found[i].Err == nil {
		warnings = append(warnings, "TinyGo is not installed; install it from https://tinygo.org/getting-started/install/")
	}

	if w := tinygoGoWarning(ctx, cfg, tinygo); w != "" {
		warnings = append(warnings, w)
	}

	if w := tinygoVersionWarning(tinygoLine); w != "" {
		warnings = append(warnings, w)
	}

	if w := versionWarning(ctx, cfg, tools, llvmMajor, tinygoLine); w != "" {
		warnings = append(warnings, w)
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}
	printSummary(cfg.Stdout, warnings, len(errs))
	return errors.Join(errs...)
}

// normalizeConfig normalizes the config.
func normalizeConfig(cfg *Config) {
	if cfg.Stdout == nil {
		cfg.Stdout = io.Discard
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
}

// reportTools reports each tool's path and version, or why it can't be used. It returns the LLVM tools' major version,
// TinyGo's path and version line, and the errors of the tools that can't be used.
func reportTools(ctx context.Context, cfg Config, found []llvm.FoundTool) (llvmMajor int, tinygo, tinygoLine string,
	errs []error) {
	for _, t := range found {
		label := t.Name + ":"
		switch {
		case t.Err != nil:
			fmt.Fprintf(cfg.Stdout, "  %-14s (unusable; see the error below)\n", label)
			errs = append(errs, t.Err)
			continue
		case t.Path == "":
			fmt.Fprintf(cfg.Stdout, "  %-14s (not found, %s)\n", label, t.Note)
			continue
		}
		fmt.Fprintf(cfg.Stdout, "  %-14s %s\n", label, t.Path)
		flag := "--version"
		if t.Name == "tinygo" {
			flag = "version"
		}
		out, err := toolVersion(ctx, cfg, t.Path, flag)
		if err != nil {
			err = fail.Wrap(diag.StageDiscover, fmt.Errorf("%s %s: %w", t.Path, flag, err),
				"the file is not a working "+t.Name+"; reinstall it, or name another")
		} else if t.Name == "llc" && lacksBPF(out) {
			err = fail.Wrap(diag.StageDiscover, fmt.Errorf("%s was built without the BPF target", t.Path),
				"install LLVM from https://apt.llvm.org or Homebrew, whose llc has it, or name another llc")
		}
		if err != nil {
			fmt.Fprintf(cfg.Stdout, "  [FAIL] %s: (unusable; see the error below)\n", t.Name)
			errs = append(errs, err)
			continue
		}
		line := versionLine(out)
		fmt.Fprintf(cfg.Stdout, "  [OK]   %s: %s\n", t.Name, line)
		if t.Name == "tinygo" {
			tinygo, tinygoLine = t.Path, line
		} else if major, ok := llvm.Major(line); ok && llvmMajor == 0 {
			llvmMajor = major
		}
	}
	return llvmMajor, tinygo, tinygoLine, errs
}

// tinygoGoWarning returns a warning when the TinyGo at path can't build in the environment a build gives it, as when
// it refuses the Go on PATH: `tinygo version` names that Go without checking it, and `tinygo info` checks it.
func tinygoGoWarning(ctx context.Context, cfg Config, path string) string {
	if path == "" {
		return ""
	}
	res, err := llvm.Run(ctx, cfg.Timeout, llvm.TinyGoEnv(cfg.Arch), path, "info")
	if err == nil {
		return ""
	}
	msg := cmp.Or(firstNonEmptyLine(res.Stderr), firstNonEmptyLine(res.Stdout), err.Error())
	if llvm.TinyGoRefusesGo(msg) {
		return fmt.Sprintf("TinyGo refuses the Go on PATH (%s); %s", msg, llvm.TinyGoGoAdvice)
	}
	return fmt.Sprintf("TinyGo can't build: tinygo info failed: %s", msg)
}

// toolVersion returns what the tool at path prints when run with flag, or an error if it fails.
func toolVersion(ctx context.Context, cfg Config, path, flag string) (string, error) {
	res, err := llvm.Run(ctx, cfg.Timeout, nil, path, flag)
	if err != nil {
		if line := firstNonEmptyLine(res.Stderr); line != "" {
			err = fmt.Errorf("%w: %s", err, line)
		}
		return "", err
	}
	if firstNonEmptyLine(res.Stdout) == "" {
		return res.Stderr, nil
	}
	return res.Stdout, nil
}

// versionLine returns the line of out, a tool's version output, that names its version: the one with LLVM's, which
// LLVM's own releases print second, or else the first.
func versionLine(out string) string {
	for line := range strings.Lines(out) {
		if _, ok := llvm.Major(line); ok {
			return strings.TrimSpace(line)
		}
	}
	return cmp.Or(firstNonEmptyLine(out), "(no version output)")
}

// lacksBPF reports whether out, llc's version output, lists the targets llc was built with, and BPF is not one.
func lacksBPF(out string) bool {
	_, targets, ok := strings.Cut(out, "Registered Targets:")
	return ok && !slices.ContainsFunc(strings.Split(targets, "\n"), func(line string) bool {
		name, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		return name == "bpf"
	})
}

// printSummary prints the warnings and the counts of failed checks and warnings.
func printSummary(w io.Writer, warnings []string, failed int) {
	if len(warnings) > 0 {
		fmt.Fprintln(w, "")
		fmt.Fprintln(w, "warnings:")
		for _, msg := range warnings {
			fmt.Fprintf(w, "  - %s\n", msg)
		}
	}
	fmt.Fprintln(w, "")
	switch {
	case failed > 0:
		fmt.Fprintf(w, "%d tool(s) unusable, %d warning(s)\n", failed, len(warnings))
	case len(warnings) > 0:
		fmt.Fprintf(w, "%d warning(s); see above\n", len(warnings))
	default:
		fmt.Fprintln(w, "all checks passed")
	}
}

// supportedTinyGo is the TinyGo release tinybpf supports: toolchain.env's TINYGO_VERSION without its patch, which a
// test checks.
const supportedTinyGo = "0.45"

// tinygoVersionWarning returns a warning when a `tinygo version` line is of a release other than supportedTinyGo.
func tinygoVersionWarning(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "tinygo" || fields[1] != "version" {
		return ""
	}
	if v := fields[2]; v != supportedTinyGo && !strings.HasPrefix(v, supportedTinyGo+".") {
		return fmt.Sprintf("TinyGo %s is not the TinyGo tinybpf supports, %s.x, whose IR it rewrites; "+
			"install TinyGo %s from https://tinygo.org/getting-started/install/", v, supportedTinyGo, supportedTinyGo)
	}
	return ""
}

// versionWarning returns a warning when the Go on PATH is newer than tinybpf's, or tools' LLVM older than TinyGo's,
// whose version line is tinygoLine, as a package build checks, or, TinyGo's unknown, when llvmMajor, the LLVM tools',
// is older than minLLVMMajor.
func versionWarning(ctx context.Context, cfg Config, tools llvm.Tools, llvmMajor int, tinygoLine string) string {
	var e *diag.Error
	if errors.As(tools.CheckTinyGo(ctx, cfg.Timeout), &e) {
		return fmt.Sprintf("%v; %s", e.Err, e.Hint)
	}
	if _, ok := llvm.Major(tinygoLine); ok || llvmMajor <= 0 || llvmMajor >= minLLVMMajor {
		return ""
	}
	return fmt.Sprintf("LLVM %d detected; tinybpf requires LLVM %d+. Install from https://apt.llvm.org.", llvmMajor,
		minLLVMMajor)
}

// firstNonEmptyLine returns the first non-empty line from a string.
func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}
