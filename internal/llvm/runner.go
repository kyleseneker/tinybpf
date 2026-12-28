// Package llvm finds and runs the toolchain's binaries: LLVM's llvm-link, opt, llc, and llvm-ar, and TinyGo.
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
	"unicode"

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

// Tools holds the paths of the tools a build runs. An optional one is "" if it isn't installed.
type Tools struct {
	LLVMLink string
	Opt      string
	LLC      string
	LLVMAr   string // optional; needed for .a inputs
	TinyGo   string // optional; needed for package builds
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

// toolSpec describes a tool to find.
type toolSpec struct {
	name     string
	override string               // the tool's path or name, or "" for none
	setting  string               // the tinybpf.Toolchain field that names it
	llvm     bool                 // whether it is LLVM's, which LLVMDir and LLVM's installations have
	note     string               // what an optional tool is needed for, or "" for a required tool
	field    func(*Tools) *string // the field of Tools that holds its path
}

// toolSpecs returns the tools a build runs, in Tools' order, with the overrides o gives them.
func toolSpecs(o ToolOverrides) []toolSpec {
	return []toolSpec{
		{"llvm-link", o.LLVMLink, "LLVMLink", true, "", func(t *Tools) *string { return &t.LLVMLink }},
		{"opt", o.Opt, "Opt", true, "", func(t *Tools) *string { return &t.Opt }},
		{"llc", o.LLC, "LLC", true, "", func(t *Tools) *string { return &t.LLC }},
		{"llvm-ar", o.LLVMAr, "LLVMAr", true, "needed for .a inputs", func(t *Tools) *string { return &t.LLVMAr }},
		{"tinygo", o.TinyGo, "TinyGo", false, "needed for package builds", func(t *Tools) *string { return &t.TinyGo }},
	}
}

// DiscoverTools returns the tools' paths, as FindTools finds them, or the error of the first that can't be used.
func DiscoverTools(o ToolOverrides) (Tools, error) {
	tools, found := FindTools(o)
	for _, f := range found {
		if f.Err != nil {
			return Tools{}, f.Err
		}
	}
	return tools, nil
}

// FindTools finds each tool, as toolSpec.find does, without stopping at one that can't be used. It returns the tools'
// paths and what it found of each, in Tools' order.
func FindTools(o ToolOverrides) (Tools, []FoundTool) {
	var tools Tools
	var found []FoundTool
	for _, s := range toolSpecs(o) {
		f := FoundTool{Name: s.name, Note: s.note}
		path, err := s.find(o.LLVMDir)
		if err != nil {
			f.Err = fail.Wrap(diag.StageDiscover, fmt.Errorf("finding %s: %w", s.name, err), s.hint())
		}
		f.Path, *s.field(&tools) = path, path
		found = append(found, f)
	}
	return tools, found
}

// find returns the tool's path: its override's, a path or a name; for an LLVM tool, llvmDir's, which an optional
// tool's is only if llvmDir has it, so that an llvmDir without it fails only a build that needs it; or its name's. A
// name is looked up on PATH and, for an LLVM tool, in the newest LLVM installation off PATH that has it. An optional
// tool that is neither given nor found is "".
func (s toolSpec) find(llvmDir string) (string, error) {
	name := strings.TrimSpace(s.override)
	isPath := strings.ContainsRune(name, '/')
	if name == "" && s.llvm && llvmDir != "" {
		if inDir := filepath.Join(llvmDir, s.name); s.note == "" || exists(inDir) {
			name, isPath = inDir, true
		}
	}
	given := name != ""
	if !given {
		name = s.name
	}
	var path string
	var err error
	if isPath {
		path, err = executable(name)
	} else {
		path, err = lookPath(name, s.llvm)
	}
	switch {
	case err != nil && !given && s.note != "":
		return "", nil
	case err != nil:
		return "", err
	}
	if err := ValidateBinary(path); err != nil {
		return "", err
	}
	return path, nil
}

// hint returns the hint of an error finding the tool.
func (s toolSpec) hint() string {
	if s.llvm && s.note == "" {
		return fmt.Sprintf("install LLVM, or name the tool with Config.Toolchain.%s, or its directory with "+
			"Config.Toolchain.LLVMDir", s.setting)
	}
	return fmt.Sprintf("install %s, or name it with Config.Toolchain.%s", s.name, s.setting)
}

// executable returns path if it is the path of an executable file.
func executable(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%s is not executable", path)
	}
	return path, nil
}

// exists reports whether there is a file at path.
func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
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

// lookPath finds a tool on PATH or, failing that, if it is LLVM's, in the newest LLVM installation off PATH that has it.
func lookPath(name string, llvm bool) (string, error) {
	path, err := exec.LookPath(name)
	if err == nil || !llvm {
		return path, err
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

// Major returns the LLVM major version a tool's version output names, as `llvm-link --version`'s "LLVM version 22.1.4",
// Ubuntu's "Ubuntu LLVM version 20.1.1", and `tinygo version`'s "(using ... and LLVM version 22.1.4)" do.
func Major(version string) (int, bool) {
	const prefix = "LLVM version "
	_, rest, ok := strings.Cut(version, prefix)
	if !ok {
		return 0, false
	}
	if end := strings.IndexAny(rest, ". \t\n"); end >= 0 {
		rest = rest[:end]
	}
	major, err := strconv.Atoi(rest)
	return major, err == nil
}

// Result captures the command string and stdout/stderr of an LLVM tool run.
type Result struct {
	Command string
	Stdout  string
	Stderr  string
}

// commandRunner is a function that executes a command and returns the stdout and stderr.
type commandRunner func(ctx context.Context, bin string, args, env []string) (stdout, stderr []byte, err error)

// ErrTimeout is what the error of a tool that Run stopped after its timeout wraps.
var ErrTimeout = errors.New("timed out")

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
	if cmdCtx.Err() != nil && ctx.Err() == nil {
		return result, fmt.Errorf("%w after %s", ErrTimeout, timeout)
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

// shellQuote quotes v if it is empty or has a character that a shell may not take as it is.
func shellQuote(v string) string {
	special := func(c rune) bool {
		return !unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune("%+,-./:=@_", c)
	}
	if v != "" && !strings.ContainsFunc(v, special) {
		return v
	}
	return "'" + strings.ReplaceAll(v, "'", "'\"'\"'") + "'"
}
