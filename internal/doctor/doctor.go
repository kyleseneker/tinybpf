// Package doctor implements the `tinybpf doctor` subcommand,
// which discovers and version-checks all LLVM toolchain binaries.
package doctor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kyleseneker/tinybpf/internal/llvm"
)

// minLLVMMajor is the LLVM floor used when the installed TinyGo's LLVM version is unknown.
const minLLVMMajor = 22

// Config holds settings for the doctor check.
type Config struct {
	Tools   llvm.ToolOverrides
	TinyGo  string // the tinygo to check; "" for PATH's
	Stdout  io.Writer
	Stderr  io.Writer
	Timeout time.Duration
}

// Run reports the path and version of each tool a build would use and warns of each problem it finds. It returns
// an error, after reporting every check, if a tool a build needs can't be used.
func Run(ctx context.Context, cfg Config) error {
	normalizeConfig(&cfg)

	fmt.Fprintln(cfg.Stdout, "tinybpf doctor")

	found := llvm.FindTools(cfg.Tools)
	llvmMajor, errs := reportLLVMTools(ctx, cfg, found)

	var warnings []string

	tinygo, tinygoLine, w := checkTinyGo(ctx, cfg)
	if w != "" {
		warnings = append(warnings, w)
	}

	if w := tinygoGoWarning(ctx, cfg, tinygo); w != "" {
		warnings = append(warnings, w)
	}

	if w := tinygoVersionWarning(tinygoLine); w != "" {
		warnings = append(warnings, w)
	}

	if w := llvmVersionWarning(llvmMajor, tinygoLine); w != "" {
		warnings = append(warnings, w)
	}

	if i := slices.IndexFunc(found, func(f llvm.FoundTool) bool { return f.Name == "pahole" }); found[i].Path == "" {
		warnings = append(warnings, "pahole is not installed; needed for --btf. Install the pahole package (dwarves on older releases and Fedora).")
	}

	printSummary(cfg.Stdout, warnings, len(errs))
	return errors.Join(errs...)
}

// normalizeConfig normalizes the config.
func normalizeConfig(cfg *Config) {
	if cfg.Stdout == nil {
		cfg.Stdout = io.Discard
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
}

// reportLLVMTools reports each tool's path and version, or why it can't be used, and returns the LLVM major version
// and the errors of the tools that can't be used.
func reportLLVMTools(ctx context.Context, cfg Config, found []llvm.FoundTool) (int, []error) {
	var llvmMajor int
	var errs []error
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

		line := getToolVersion(ctx, cfg, t.Path, t.Name, "--version")
		fmt.Fprintf(cfg.Stdout, "  [OK]   %s: %s\n", t.Name, line)

		if major, ok := parseLLVMMajor(line); ok && llvmMajor == 0 {
			llvmMajor = major
		}
	}
	return llvmMajor, errs
}

// checkTinyGo reports the path and version of the TinyGo a build would use, cfg.TinyGo or PATH's, and returns its
// path and version line, or a not-found warning.
func checkTinyGo(ctx context.Context, cfg Config) (path, versionLine, warning string) {
	path, err := exec.LookPath(cmp.Or(cfg.TinyGo, "tinygo"))
	if err != nil {
		fmt.Fprintf(cfg.Stdout, "  %-14s (not found)\n", "tinygo:")
		if cfg.TinyGo != "" {
			return "", "", fmt.Sprintf("tinygo not found at %q", cfg.TinyGo)
		}
		return "", "", "TinyGo is not installed; install from https://tinygo.org/getting-started/install/"
	}
	fmt.Fprintf(cfg.Stdout, "  %-14s %s\n", "tinygo:", path)
	line := getToolVersion(ctx, cfg, path, "tinygo", "version")
	fmt.Fprintf(cfg.Stdout, "  [OK]   tinygo: %s\n", line)
	return path, line, ""
}

// tinygoGoWarning returns a warning when the TinyGo at path can't build in the environment a build gives it, as when
// it refuses the Go on PATH: `tinygo version` names that Go without checking it, and `tinygo info` checks it.
func tinygoGoWarning(ctx context.Context, cfg Config, path string) string {
	if path == "" {
		return ""
	}
	cmdCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, path, "info")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return ""
	}
	msg := cmp.Or(firstNonEmptyLine(string(out)), err.Error())
	if strings.Contains(msg, "requires go version") {
		return fmt.Sprintf("TinyGo refuses the Go on PATH (%s); put a Go it accepts first on PATH (see docs/support-matrix.md)", msg)
	}
	return fmt.Sprintf("TinyGo can't build: tinygo info failed: %s", msg)
}

// getToolVersion gets the version of a tool.
func getToolVersion(ctx context.Context, cfg Config, path, name, flag string) string {
	res, runErr := llvm.Run(ctx, cfg.Timeout, path, flag)
	if runErr != nil {
		fmt.Fprintf(cfg.Stderr, "  [FAIL] %s --version: %v\n", name, runErr)
		return "(version check failed)"
	}
	line := firstNonEmptyLine(res.Stdout)
	if line == "" {
		line = firstNonEmptyLine(res.Stderr)
	}
	if line == "" {
		line = "(no version output)"
	}
	return line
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

// supportedTinyGo is the TinyGo release tinybpf supports, as docs/support-matrix.md gives it, and the Makefile's
// FIXTURE_IMAGE has.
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

// llvmVersionWarning returns a warning when system LLVM is older than TinyGo's bundled LLVM or minLLVMMajor.
func llvmVersionWarning(llvmMajor int, tinygoVersionLine string) string {
	if llvmMajor <= 0 {
		return ""
	}
	if tinygoMajor, ok := parseLLVMMajor(tinygoVersionLine); ok {
		if llvmMajor < tinygoMajor {
			return fmt.Sprintf("system LLVM %d is older than TinyGo's bundled LLVM %d (%s); "+
				"llvm-link cannot read newer IR. Install LLVM %d+ from https://apt.llvm.org "+
				"or set toolchain.llvm_dir in tinybpf.json.",
				llvmMajor, tinygoMajor, strings.TrimSpace(tinygoVersionLine), tinygoMajor)
		}
		return ""
	}
	if llvmMajor < minLLVMMajor {
		return fmt.Sprintf("LLVM %d detected; tinybpf requires LLVM %d+. "+
			"Install from https://apt.llvm.org.", llvmMajor, minLLVMMajor)
	}
	return ""
}

// parseLLVMMajor extracts the LLVM major version from a version string
// like "Ubuntu LLVM version 20.1.1" or "LLVM version 18.1.8".
func parseLLVMMajor(s string) (int, bool) {
	const prefix = "LLVM version "
	idx := strings.Index(s, prefix)
	if idx < 0 {
		return 0, false
	}
	rest := s[idx+len(prefix):]
	end := strings.IndexAny(rest, ". \t\n")
	if end < 0 {
		end = len(rest)
	}
	if end == 0 {
		return 0, false
	}
	major, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0, false
	}
	return major, true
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
