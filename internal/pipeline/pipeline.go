// Package pipeline orchestrates the LLVM tool stages that transform
// input IR/bitcode into a valid eBPF ELF object.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/elfcheck"
	"github.com/kyleseneker/tinybpf/internal/cache"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/transform"
)

// Config holds all user-provided settings for a linker pipeline run.
type Config struct {
	Inputs       []string
	Output       string
	CPU          string
	KeepTemp     bool
	Verbose      bool
	PassPipeline string
	OptProfile   string
	Timeout      time.Duration
	TempDir      string
	EnableBTF    bool
	Programs     []string
	Sections     map[string]string
	Tools        llvm.ToolOverrides
	Stdout       io.Writer
	Stderr       io.Writer
	Jobs         int
	CustomPasses []string
	DumpIR       bool
	ProgramType  string
	Cache        bool
}

// Artifacts records the paths of intermediate and final build products.
type Artifacts struct {
	TempDir       string
	LinkedLL      string
	TransformedLL string
	OptimizedLL   string
	CodegenObj    string
	FinalObj      string
	DumpIRDir     string
}

// runContext holds the resolved state for a single pipeline execution.
type runContext struct {
	ctx       context.Context
	cfg       Config
	tools     llvm.Tools
	workDir   string
	artifacts *Artifacts
	store     *cache.Store
}

// Run executes the full linking pipeline: normalize -> llvm-link ->
// IR transform -> opt -> llc -> finalize -> optional BTF -> ELF validation.
func Run(ctx context.Context, cfg Config) (*Artifacts, error) {
	rc, cleanup, err := prepareRunContext(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if cleanup != nil {
		defer cleanup()
	}

	if err := rc.linkInputs(); err != nil {
		return nil, err
	}
	if err := rc.transformAndOptimize(); err != nil {
		return nil, err
	}
	if err := rc.finalizeAndValidate(); err != nil {
		return nil, err
	}
	return rc.artifacts, nil
}

// prepareRunContext validates the config, discovers tools, creates the work
// directory, and initializes artifact paths.
func prepareRunContext(ctx context.Context, cfg Config) (*runContext, func(), error) {
	if err := validateRequiredFields(&cfg); err != nil {
		return nil, nil, err
	}
	applyConfigDefaults(&cfg)

	tools, err := llvm.DiscoverTools(cfg.Tools)
	if err != nil {
		return nil, nil, err
	}

	// The IR snapshots are written into the work directory, so --dump-ir keeps it.
	workDir, cleanup, err := makeWorkDir(cfg.TempDir, cfg.KeepTemp || cfg.DumpIR)
	if err != nil {
		return nil, nil, diag.Wrap(diag.StageInput, fmt.Errorf("creating the work directory: %w", err), "")
	}

	var store *cache.Store
	if cfg.Cache {
		s, cacheErr := cache.Open()
		if cacheErr != nil && cfg.Verbose {
			fmt.Fprintf(cfg.Stdout, "[cache] warning: %v (continuing without cache)\n", cacheErr)
		}
		if s != nil {
			if n, _ := s.Evict(cache.DefaultMaxAge); n > 0 && cfg.Verbose {
				fmt.Fprintf(cfg.Stdout, "[cache] evicted %d stale entries\n", n)
			}
		}
		store = s
	}

	rc := &runContext{
		ctx:     ctx,
		cfg:     cfg,
		tools:   tools,
		workDir: workDir,
		store:   store,
		artifacts: &Artifacts{
			TempDir:       workDir,
			LinkedLL:      filepath.Join(workDir, "01-linked.ll"),
			TransformedLL: filepath.Join(workDir, "02-transformed.ll"),
			OptimizedLL:   filepath.Join(workDir, "03-optimized.ll"),
			CodegenObj:    filepath.Join(workDir, "04-codegen.o"),
			FinalObj:      filepath.Join(workDir, "05-final.o"),
		},
	}
	return rc, cleanup, nil
}

// linkInputs normalizes input files and links them into a single IR module.
func (rc *runContext) linkInputs() error {
	inputs, err := normalizeInputs(rc.ctx, rc.cfg, rc.tools, rc.workDir)
	if err != nil {
		return err
	}

	linkArgs := append(append([]string{}, inputs...), "-S", "-o", rc.artifacts.LinkedLL)
	key := rc.toolKey("link", rc.tools.LLVMLink, linkArgs, inputs)
	return rc.cachedStage("link", diag.StageLink, key, rc.artifacts.LinkedLL, func() error {
		return runStage(rc.ctx, rc.cfg, diag.StageLink, rc.tools.LLVMLink, linkArgs,
			"validate your IR files and ensure they are LLVM .ll/.bc modules")
	})
}

// transformAndOptimize runs the IR transform pass, strips host paths, and
// invokes the opt stage.
func (rc *runContext) transformAndOptimize() error {
	if err := rc.runTransformStage(); err != nil {
		return err
	}
	return rc.runOptStage()
}

// runTransformStage applies the IR transform pass with optional caching.
func (rc *runContext) runTransformStage() error {
	dumpDir, err := setupDumpIR(rc.cfg, rc.workDir)
	if err != nil {
		return err
	}
	rc.artifacts.DumpIRDir = dumpDir

	// A cached transform runs no passes, so it would write no snapshots.
	var key string
	if dumpDir == "" {
		key = rc.stageKey("transform", []string{rc.artifacts.LinkedLL},
			strings.Join(slices.Sorted(slices.Values(rc.cfg.Programs)), ","), cache.SortedSections(rc.cfg.Sections))
	}
	return rc.cachedStage("transform", diag.StageTransform, key, rc.artifacts.TransformedLL, func() error {
		return rc.transform(dumpDir)
	})
}

// transform applies the IR transform passes to the linked module, writing their snapshots to dumpDir when it is set,
// and removes the work directory's path from the result.
func (rc *runContext) transform(dumpDir string) error {
	transformOpts := transform.Options{
		Programs: rc.cfg.Programs,
		Sections: rc.cfg.Sections,
		Verbose:  rc.cfg.Verbose,
		Stdout:   rc.cfg.Stdout,
		DumpDir:  dumpDir,
	}
	if err := transform.Run(rc.ctx, rc.artifacts.LinkedLL, rc.artifacts.TransformedLL, transformOpts); err != nil {
		if diag.IsStage(err, diag.StageTransform) || rc.ctx.Err() != nil {
			return err
		}
		return diag.Wrap(diag.StageTransform, err,
			"check that the input IR was produced by TinyGo with -gc=none -scheduler=none -panic=trap -opt=0")
	}

	if err := stripHostPaths(rc.artifacts.TransformedLL, rc.workDir); err != nil {
		return diag.Wrap(diag.StageOpt, fmt.Errorf("removing the work directory's path from the IR: %w", err), "")
	}
	return nil
}

// finalizeAndValidate runs code generation, then assembles, validates, and installs the output.
func (rc *runContext) finalizeAndValidate() error {
	if err := rc.runCodegen(); err != nil {
		return err
	}
	return rc.finalizeOutput()
}

// runOptStage runs the opt pass with optional custom passes, then the transform's post-opt stages on its output. The
// cache holds opt's output from before them, so a cached entry stays valid when they change.
func (rc *runContext) runOptStage() error {
	if err := rc.runOpt(); err != nil {
		return err
	}
	opts := transform.Options{Verbose: rc.cfg.Verbose, Stdout: rc.cfg.Stdout, DumpDir: rc.artifacts.DumpIRDir}
	if err := transform.RunPostOpt(rc.ctx, rc.artifacts.OptimizedLL, rc.artifacts.OptimizedLL, opts); err != nil {
		if diag.IsStage(err, diag.StageOpt) || rc.ctx.Err() != nil {
			return err
		}
		return diag.Wrap(diag.StageOpt, err, bugHint)
	}
	return nil
}

// verboseLog returns the writer for progress messages: stdout in verbose mode, and otherwise none.
func (rc *runContext) verboseLog() io.Writer {
	if rc.cfg.Verbose {
		return rc.cfg.Stdout
	}
	return io.Discard
}

// runOpt runs the opt pass with optional custom passes, or copies its cached output.
func (rc *runContext) runOpt() error {
	optArgs := llvm.BuildOptArgs(rc.artifacts.TransformedLL, rc.artifacts.OptimizedLL, rc.cfg.PassPipeline, rc.cfg.OptProfile)
	if len(rc.cfg.CustomPasses) > 0 {
		validated, vErr := llvm.AppendCustomPasses(optArgs, rc.cfg.CustomPasses)
		if vErr != nil {
			return diag.Wrap(diag.StageOpt, vErr, "check custom_passes in tinybpf.json")
		}
		optArgs = validated
	}

	key := rc.toolKey("opt", rc.tools.Opt, optArgs, []string{rc.artifacts.TransformedLL})
	return rc.cachedStage("opt", diag.StageOpt, key, rc.artifacts.OptimizedLL, func() error {
		return runStage(rc.ctx, rc.cfg, diag.StageOpt, rc.tools.Opt, optArgs,
			"try a less aggressive --pass-pipeline or inspect linked IR")
	})
}

// stageKey returns the cache key of the output of the stage the cache calls name, made from the files inputs as parts
// describe: it holds the inputs' contents, parts, the LLVM tools' versions, and tinybpf's identity. It is "" when
// there is no cache or an input can't be read.
func (rc *runContext) stageKey(name string, inputs []string, parts ...string) string {
	if rc.store == nil {
		return ""
	}
	inputHash, err := cache.HashFiles(inputs)
	if err != nil {
		return ""
	}
	return cache.Key(append([]string{name, inputHash, rc.tools.VersionHash, cache.BuildIdentity()}, parts...)...)
}

// toolKey returns the cache key of the output of the stage the cache calls name, which runs the tool bin with args on
// the files inputs. It holds the tool and each argument, with the inputs' paths, whose contents it holds instead, and
// the work directory's, which differ from build to build, replaced by placeholders.
func (rc *runContext) toolKey(name, bin string, args, inputs []string) string {
	argv := []string{bin}
	for _, arg := range args {
		if slices.Contains(inputs, arg) {
			arg = "<input>"
		} else if rc.workDir != "" {
			arg = strings.ReplaceAll(arg, rc.workDir, "<work>")
		}
		argv = append(argv, arg)
	}
	return rc.stageKey(name, inputs, argv...)
}

// runCodegen runs llc code generation, or copies its cached output.
func (rc *runContext) runCodegen() error {
	llcArgs := buildLLCArgs(rc.cfg.CPU, rc.artifacts.OptimizedLL, rc.artifacts.CodegenObj)
	key := rc.toolKey("codegen", rc.tools.LLC, llcArgs, []string{rc.artifacts.OptimizedLL})
	return rc.cachedStage("codegen", diag.StageCodegen, key, rc.artifacts.CodegenObj, func() error {
		err := runStage(rc.ctx, rc.cfg, diag.StageCodegen, rc.tools.LLC, llcArgs, "")
		var derr *diag.Error
		if errors.As(err, &derr) {
			derr.Hint = llcHint(derr.Stderr)
		}
		return err
	})
}

// llcHint returns the hint for an llc failure with stderr: what the program used that BPF lacks, which llc reports at
// its Go line, or a general hint.
func llcHint(stderr string) string {
	switch {
	case strings.Contains(stderr, "unsupported signed division"):
		return "BPF CPU v3 has no signed division or remainder: divide unsigned values, or build with --cpu v4, " +
			"which needs Linux 6.6 or later"
	case reSoftFloat.MatchString(stderr):
		return "BPF has no floating point: use integer arithmetic, such as values scaled by a power of ten"
	case reMemCall.MatchString(stderr):
		return "BPF cannot call memmove or memcpy, and llc expands a copy into loads and stores only when its length " +
			"is a constant and small: copy a constant number of bytes, or copy in a bounded loop"
	case strings.Contains(stderr, "BPF stack limit is exceeded"):
		return "a BPF program's stack is 512 bytes: move large variables into a per-CPU array map, and use them " +
			"through the pointer bpf.MapLookupElem returns"
	}
	return "ensure llc supports the BPF target and the IR is valid"
}

// reSoftFloat matches llc's error for a call to a compiler-rt floating point routine, such as __muldf3 or
// __floatundidf, which a float operation becomes on a target without floating point.
var reSoftFloat = regexp.MustCompile(`built-in function '__(?:float\w*|fix\w*|\w*[dst]f\d?)'`)

// reMemCall matches llc's error for a call to memmove, memcpy, or memset, which a copy or zeroing of a length that is
// not a small constant becomes.
var reMemCall = regexp.MustCompile(`built-in function 'mem(?:move|cpy|set)'`)

// finalizeOutput assembles the object in the work directory, from the codegen object with BTF from pahole when --btf
// asks for it and kfunc BTF, validates it while its DWARF still names each variable's Go line, drops the DWARF, and
// only then installs it at the output path, so a failed build leaves the output path as it was.
func (rc *runContext) finalizeOutput() error {
	final := rc.artifacts.FinalObj
	if err := copyFile(rc.artifacts.CodegenObj, final); err != nil {
		return diag.Wrap(diag.StageFinalize, fmt.Errorf("writing %s: %w", final, err), "")
	}
	if rc.cfg.EnableBTF {
		if err := injectBTF(rc.ctx, rc.cfg, rc.tools, final); err != nil {
			return err
		}
	}
	// kfunc BTF is needed with or without --btf; this is a no-op for objects without kfuncs.
	if err := rc.injectKfuncBTF(final); err != nil {
		return err
	}
	if err := elfcheck.Validate(final); err != nil {
		return err
	}
	// pahole and validation have read the DWARF, which loaders ignore: the BTF holds what they use of it.
	if err := rewriteELFFile(final, isDWARF, nil); err != nil {
		return diag.Wrap(diag.StageFinalize, fmt.Errorf("stripping DWARF from %s: %w", final, err), "")
	}
	if err := installOutput(final, rc.cfg.Output); err != nil {
		return diag.Wrap(diag.StageFinalize, fmt.Errorf("writing %s: %w", rc.cfg.Output, err), "")
	}
	return nil
}

// installOutput puts a copy of src at dst by renaming a file written beside dst over it, so dst is never partly
// written, and gives the copy the mode of the file it replaces.
func installOutput(src, dst string) (retErr error) {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".*")
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	in, err := os.Open(src)
	if err != nil {
		_ = tmp.Close()
		return err
	}
	defer func() { _ = in.Close() }()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if info, err := os.Stat(dst); err == nil {
		if err := os.Chmod(tmp.Name(), info.Mode().Perm()); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), dst)
}

// setupDumpIR creates the dump-ir directory when --dump-ir is enabled
// and returns the path (empty string when disabled).
func setupDumpIR(cfg Config, workDir string) (string, error) {
	if !cfg.DumpIR {
		return "", nil
	}
	dir := filepath.Join(workDir, "dump-ir")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", diag.Wrap(diag.StageTransform, fmt.Errorf("creating the dump-ir directory: %w", err), "")
	}
	if cfg.Verbose {
		fmt.Fprintf(cfg.Stdout, "[dump-ir] writing stage snapshots to %s\n", dir)
	}
	return dir, nil
}

// validateRequiredFields rejects configs missing mandatory inputs/output or
// containing unsupported file types and inconsistent program-type flags.
func validateRequiredFields(cfg *Config) error {
	if len(cfg.Inputs) == 0 {
		return diag.Wrap(diag.StageInput, fmt.Errorf("no inputs provided"),
			"provide at least one --input file")
	}
	if strings.TrimSpace(cfg.Output) == "" {
		return diag.Wrap(diag.StageInput, fmt.Errorf("no output path provided"),
			"provide --output path")
	}

	for _, input := range cfg.Inputs {
		if err := ensureInputSupported(input); err != nil {
			return err
		}
	}

	for fn, section := range cfg.Sections {
		if section == fn {
			return diag.Wrap(diag.StageInput,
				fmt.Errorf("program %q is placed in a section of the same name, which llc cannot emit", fn),
				"use the section of the program's BPF type, such as kprobe/<function> or tracepoint/<category>/<event>")
		}
	}

	if err := ValidateProgramType(cfg.ProgramType, cfg.Sections); err != nil {
		return diag.Wrap(diag.StageInput, err, "check --program-type and --section flags are consistent")
	}
	return nil
}

// applyConfigDefaults fills in zero-valued optional fields with sensible
// production defaults.
func applyConfigDefaults(cfg *Config) {
	if cfg.CPU == "" {
		cfg.CPU = "v3"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Stdout == nil {
		cfg.Stdout = io.Discard
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
}

// ensureInputSupported validates the file extension is one we can process.
func ensureInputSupported(path string) error {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ll", ".bc", ".o", ".a":
		return nil
	default:
		return diag.Wrap(diag.StageInput, fmt.Errorf("unsupported input format %q", path),
			"supported inputs are .ll, .bc, .o, and .a")
	}
}

// runStage executes a single LLVM tool invocation with logging and error wrapping.
func runStage(ctx context.Context, cfg Config, stage diag.Stage, bin string, args []string, hint string) error {
	res, err := llvm.Run(ctx, cfg.Timeout, bin, args...)
	if cfg.Verbose {
		fmt.Fprintf(cfg.Stdout, "[%s] %s\n", stage, res.Command)
		if s := strings.TrimSpace(res.Stdout); s != "" {
			fmt.Fprintf(cfg.Stdout, "%s\n", s)
		}
		if s := strings.TrimSpace(res.Stderr); s != "" {
			fmt.Fprintf(cfg.Stderr, "%s\n", s)
		}
	}
	if err != nil {
		return diag.WrapCmd(stage, err, res.Command, res.Stderr, hint)
	}
	return nil
}

// makeWorkDir creates or reuses a directory for intermediate artifacts, and returns its absolute path.
func makeWorkDir(baseDir string, keepTemp bool) (string, func(), error) {
	if strings.TrimSpace(baseDir) != "" {
		dir, err := filepath.Abs(baseDir)
		if err != nil {
			return "", nil, err
		}
		// A directory it creates is private; one the user has is left as it is, as it may be the project's own.
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", nil, err
		}
		return dir, nil, nil
	}
	dir, err := os.MkdirTemp("", "tinybpf-")
	if err != nil {
		return "", nil, err
	}
	if keepTemp {
		return dir, nil, nil
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

// stripHostPaths rewrites references to tempDir, an absolute path, in an LLVM IR text file to relative paths. A
// reference is tempDir followed by a / or the end of a string, so a longer path that starts with it is left alone.
func stripHostPaths(llPath, tempDir string) error {
	llPath = filepath.Clean(llPath)
	data, err := os.ReadFile(llPath)
	if err != nil {
		return err
	}
	cleaned := regexp.MustCompile(regexp.QuoteMeta(tempDir)+`([/"])`).ReplaceAll(data, []byte(".${1}"))
	return os.WriteFile(llPath, cleaned, 0o600) //nolint:gosec // llPath is the just-read internal IR artifact
}

// buildLLCArgs constructs the argument list for llc BPF code generation.
func buildLLCArgs(cpu, inputPath, outputPath string) []string {
	return []string{
		"-march=bpf",
		"-mcpu=" + cpu,
		"-filetype=obj",
		inputPath,
		"-o",
		outputPath,
	}
}

// logCache logs a cache hit or miss when verbose mode is enabled.
func (rc *runContext) logCache(stage, key string, hit bool) {
	if !rc.cfg.Verbose {
		return
	}
	status := "miss"
	if hit {
		status = "hit"
	}
	fmt.Fprintf(rc.cfg.Stdout, "[cache] %s stage=%s key=%s\n", status, stage, key[:12])
}

// cachedStage makes path, the output of the stage the cache calls name, from the cache's entry for key when it has
// one. Otherwise it removes path, which a reused work directory may hold from another build, runs produce, and caches
// path only when produce succeeds. An empty key leaves the stage uncached.
func (rc *runContext) cachedStage(name string, stage diag.Stage, key, path string, produce func() error) error {
	cached := rc.store != nil && key != ""
	if cached {
		if entry, hit := rc.store.Lookup(key); hit {
			rc.logCache(name, key, true)
			if err := copyFile(entry, path); err != nil {
				return diag.Wrap(stage, fmt.Errorf("copying the cached %s output: %w", name, err), "")
			}
			return nil
		}
		rc.logCache(name, key, false)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return diag.Wrap(stage, fmt.Errorf("removing %s: %w", path, err), "")
	}
	if err := produce(); err != nil {
		return err
	}
	if cached {
		_ = rc.store.Put(key, path)
	}
	return nil
}

// copyFile streams src to dst, creating or overwriting dst.
func copyFile(src, dst string) (retErr error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cErr := out.Close(); retErr == nil {
			retErr = cErr
		}
	}()

	_, retErr = io.Copy(out, in)
	return retErr
}
