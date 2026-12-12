// Package llvm provides typed wrappers for discovering and executing
// LLVM toolchain binaries (llvm-link, opt, llc, and optional helpers).
package llvm

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
)

// allowedToolBases is the canonical set of tool basenames this linker
// is permitted to execute.
var allowedToolBases = map[string]bool{
	"llvm-link": true,
	"opt":       true,
	"llc":       true,
	"llvm-ar":   true,
	"tinygo":    true,
}

// ValidateBinary checks that a resolved binary path refers to an allowed
// tool and does not contain characters indicative of shell injection.
func ValidateBinary(binPath string) error {
	if strings.ContainsAny(binPath, ";|&$`\n") {
		return fmt.Errorf("binary path %q contains prohibited characters", binPath)
	}
	if !isAllowedTool(binPath) {
		return fmt.Errorf("binary %q (basename %q) is not in the allowed tool set",
			binPath, filepath.Base(binPath))
	}
	return nil
}

// isAllowedTool reports whether binPath's basename matches an allowed tool,
// including version-suffixed names like "opt-18" or "llvm-link-17.0.6".
func isAllowedTool(binPath string) bool {
	base := filepath.Base(binPath)
	if allowedToolBases[base] {
		return true
	}
	for name := range allowedToolBases {
		if strings.HasPrefix(base, name+"-") {
			suffix := base[len(name)+1:]
			if isVersionSuffix(suffix) {
				return true
			}
		}
	}
	return false
}

// isVersionSuffix reports whether s looks like a version (e.g. "18", "17.0.6").
func isVersionSuffix(s string) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// toolEnv returns the environment a tool runs in: tinybpf's own, as TinyGo needs to build Go; with LC_ALL=C, so the
// tools' messages that hints match are in English; and with env, whose variables override any of the same name.
func toolEnv(env []string) []string {
	return slices.Concat(os.Environ(), []string{"LC_ALL=C"}, env)
}

// Tools holds resolved paths to all required and optional LLVM binaries.
type Tools struct {
	LLVMLink string
	Opt      string
	LLC      string
	LLVMAr   string // optional; needed for .a input expansion
}

// ToolOverrides names the tools a build runs, as tinybpf.Toolchain does, field for field, which documents them.
type ToolOverrides struct {
	LLVMDir  string
	LLVMLink string
	Opt      string
	LLC      string
	LLVMAr   string
	TinyGo   string
}

// FoundTool is a tool FindTools looked for.
type FoundTool struct {
	Name string
	Path string // "" if it wasn't found or can't be used
	Note string // what an optional tool is needed for, or "" for a required tool
	Err  error  // why it can't be used, with a hint; nil if it was found, or is optional and not installed
}

// toolSpec describes a single tool to discover.
type toolSpec struct {
	override string // the tool's path, or "" for none
	name     string
	setting  string // the tinybpf.Toolchain field that names it
	required bool
	note     string
}

// FindTools resolves each tool from its override, o.LLVMDir, PATH, or an LLVM installation off PATH, as DiscoverTools
// does, in Tools' order, without stopping at one that can't be used. An optional tool is LLVMDir's only if it has it,
// so that an LLVMDir without it fails only a build that needs it.
func FindTools(o ToolOverrides) []FoundTool {
	specs := []toolSpec{
		{o.LLVMLink, "llvm-link", "LLVMLink", true, ""},
		{o.Opt, "opt", "Opt", true, ""},
		{o.LLC, "llc", "LLC", true, ""},
		{o.LLVMAr, "llvm-ar", "LLVMAr", false, "needed for .a inputs"},
	}
	found := make([]FoundTool, len(specs))
	for i, s := range specs {
		f := FoundTool{Name: s.name, Note: s.note}
		override := s.override
		if inDir := filepath.Join(o.LLVMDir, s.name); override == "" && o.LLVMDir != "" && (s.required || exists(inDir)) {
			override = inDir
		}
		var err error
		if s.required {
			f.Path, err = resolveRequired(firstNonEmpty(override, s.name))
		} else {
			f.Path, err = resolveOptional(override, s.name)
		}
		if err != nil {
			hint := fmt.Sprintf("install LLVM, or name the tool with Config.Toolchain.%s, or its directory with "+
				"Config.Toolchain.LLVMDir", s.setting)
			if !s.required {
				hint = fmt.Sprintf("install %s, or name it with Config.Toolchain.%s", s.name, s.setting)
			}
			f.Path, f.Err = "", fail.Wrap(diag.StageDiscover, fmt.Errorf("finding %s: %w", s.name, err), hint)
		}
		found[i] = f
	}
	return found
}

// exists reports whether there is a file at path.
func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// DiscoverTools resolves LLVM binary paths from overrides, PATH, or an LLVM installation off PATH.
func DiscoverTools(o ToolOverrides) (Tools, error) {
	found := FindTools(o)
	for _, f := range found {
		if f.Err != nil {
			return Tools{}, f.Err
		}
	}
	tools := Tools{
		LLVMLink: found[0].Path,
		Opt:      found[1].Path,
		LLC:      found[2].Path,
		LLVMAr:   found[3].Path,
	}
	return tools, nil
}

// InstallGlobs are the bin directories, as filepath.Glob patterns, where package managers install LLVM off PATH:
// Homebrew's keg-only llvm and llvm@N; Debian's and Ubuntu's llvm-N, whose tools PATH has, if at all, only with a
// version suffix; and Fedora's llvmN.
var InstallGlobs = []string{
	"/opt/homebrew/opt/llvm/bin", "/usr/local/opt/llvm/bin",
	"/opt/homebrew/opt/llvm@*/bin", "/usr/local/opt/llvm@*/bin",
	"/usr/lib/llvm-*/bin", "/usr/lib64/llvm*/bin",
}

// installedLLVMDirs returns the directories of InstallGlobs that exist, the newest LLVM first: Homebrew's unversioned
// llvm, which is its newest, then the others by the major version their names end in.
func installedLLVMDirs() []string {
	var dirs []string
	for _, pattern := range InstallGlobs {
		matches, _ := filepath.Glob(pattern)
		dirs = append(dirs, matches...)
	}
	slices.SortStableFunc(dirs, func(a, b string) int { return cmp.Compare(llvmDirMajor(b), llvmDirMajor(a)) })
	return dirs
}

// llvmDirMajor returns the LLVM major version an installation's bin directory is named for, as llvm-22, llvm@22,
// and llvm22 are, or one above every other for an unversioned llvm.
func llvmDirMajor(binDir string) int {
	digits := strings.TrimLeft(filepath.Base(filepath.Dir(binDir)), "lvm-@")
	if digits == "" {
		return math.MaxInt
	}
	major, err := strconv.Atoi(digits)
	if err != nil {
		return 0
	}
	return major
}

// lookPath finds a tool on PATH or, failing that, in the newest LLVM installation off PATH that has it.
func lookPath(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err == nil {
		return path, nil
	}
	for _, dir := range installedLLVMDirs() {
		if p, dirErr := exec.LookPath(filepath.Join(dir, name)); dirErr == nil {
			return p, nil
		}
	}
	return "", err
}

// VersionHash returns a fingerprint of the --version output of the tools whose output the cache holds, so its keys
// change when LLVM is upgraded in place.
func (t Tools) VersionHash(ctx context.Context, timeout time.Duration) string {
	h := sha256.New()
	for _, bin := range []string{t.LLVMLink, t.Opt, t.LLC} {
		if bin == "" {
			continue
		}
		res, err := Run(ctx, timeout, nil, bin, "--version")
		if err != nil {
			h.Write([]byte(bin))
		} else {
			h.Write([]byte(res.Stdout))
			h.Write([]byte(res.Stderr))
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// resolveRequired resolves and validates a required tool path.
func resolveRequired(name string) (string, error) {
	path, err := findRequired(name)
	if err != nil {
		return "", err
	}
	if err := ValidateBinary(path); err != nil {
		return "", err
	}
	return path, nil
}

// resolveOptional resolves and validates an optional tool path.
func resolveOptional(override, defaultName string) (string, error) {
	path, err := findOptional(override, defaultName)
	if err != nil {
		return "", err
	}
	if path != "" {
		if err := ValidateBinary(path); err != nil {
			return "", err
		}
	}
	return path, nil
}

// Result captures the command string and stdout/stderr of an LLVM tool run.
type Result struct {
	Command string
	Stdout  string
	Stderr  string
}

// commandRunner is a function that executes a command and returns the stdout and stderr.
type commandRunner func(ctx context.Context, bin string, args, env []string) (stdout, stderr []byte, err error)

// Run runs the tool bin with args, with the variables env sets, which its command shows before it, as GOOS=linux, and
// stops it after timeout.
func Run(ctx context.Context, timeout time.Duration, env []string, bin string, args ...string) (Result, error) {
	return runWith(ctx, timeout, env, bin, args, execCommand)
}

// runWith runs bin with args and env, as Run does, with run.
func runWith(ctx context.Context, timeout time.Duration, env []string, bin string, args []string,
	run commandRunner) (Result, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdout, stderr, runErr := run(cmdCtx, bin, args, toolEnv(env))
	result := Result{
		Command: formatCommand(env, bin, args),
		Stdout:  string(stdout),
		Stderr:  string(stderr),
	}
	if runErr == nil {
		return result, nil
	}
	if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) {
		return result, fmt.Errorf("command timed out after %s: %w", timeout, runErr)
	}
	return result, runErr
}

// stopGrace is how long a command has to exit after SIGTERM, which lets an LLVM tool remove the output it was
// writing, before it is killed.
var stopGrace = 5 * time.Second

// execCommand executes a command and returns the stdout and stderr. When ctx is done, the command gets SIGTERM, and
// is killed if it is still running stopGrace later.
func execCommand(ctx context.Context, bin string, args, env []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = stopGrace
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	return stdoutBuf.Bytes(), stderrBuf.Bytes(), err
}

// findRequired resolves a tool name that must exist: a path, or a name on PATH or in an LLVM installation off PATH.
func findRequired(name string) (string, error) {
	if strings.ContainsRune(name, '/') {
		info, err := os.Stat(name)
		if err != nil {
			return "", err
		}
		if info.Mode()&0o111 == 0 {
			return "", fmt.Errorf("%s is not executable", name)
		}
		return name, nil
	}
	return lookPath(name)
}

// findOptional resolves a tool that is not required, returning "" if absent.
func findOptional(override, defaultName string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return findRequired(override)
	}
	path, err := lookPath(defaultName)
	if err != nil {
		return "", nil
	}
	return path, nil
}

// firstNonEmpty returns the first non-empty string from a list.
func firstNonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

// formatCommand returns the command line that runs bin with args and the variables env sets, as a shell reads it.
func formatCommand(env []string, bin string, args []string) string {
	parts := make([]string, 0, len(env)+len(args)+1)
	for _, v := range env {
		name, value, _ := strings.Cut(v, "=")
		parts = append(parts, name+"="+shellQuote(value))
	}
	parts = append(parts, shellQuote(bin))
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

// shellQuote quotes a string if it contains special characters.
func shellQuote(v string) string {
	if v == "" {
		return "''"
	}
	if !strings.ContainsAny(v, " \t\n\"'\\") {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", "'\"'\"'") + "'"
}
