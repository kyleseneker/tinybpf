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
	"sync"
	"time"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/cache"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/object"
	"github.com/kyleseneker/tinybpf/internal/transform"
)

// Config holds all user-provided settings for a linker pipeline run.
type Config struct {
	Package      string // the TinyGo package to compile, instead of Inputs
	Arch         string // the GOARCH to compile Package for
	TinyGo       string // the tinygo to compile Package with; "" for PATH's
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

// Artifacts records the paths of intermediate and final build products, and what the output object holds. TempDir is
// the work directory when the build keeps it, and otherwise "".
type Artifacts struct {
	TempDir       string
	CompiledLL    string
	LinkedLL      string
	TransformedLL string
	OptimizedLL   string
	CodegenObj    string
	FinalObj      string
	DumpIRDir     string
	Contents      *object.Contents
}

// runContext holds the resolved state for a single pipeline execution.
type runContext struct {
	ctx       context.Context
	cfg       Config
	tools     llvm.Tools
	workDir   string
	artifacts *Artifacts
	store     *cache.Store
	versions  string     // the LLVM tools' VersionHash, which the cache's keys hold, once a key has read it
	modules   []string   // the LLVM modules normalize resolved the inputs to
	logMu     sync.Mutex // serializes the -v log of the tools normalization runs at once
}

// Run builds the object in its steps, in order: compile the package with TinyGo, or normalize the inputs; link them;
// transform the IR; optimize it with opt and run the transform's post-opt stages; generate code with llc; and finalize
// the object, with its BTF, validate it, and install it.
func Run(ctx context.Context, cfg Config) (*Artifacts, error) {
	rc, cleanup, err := prepareRunContext(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if cleanup != nil {
		defer cleanup()
	}
	for _, step := range []func() error{
		rc.compile, rc.normalize, rc.link, rc.transform, rc.optimize, rc.postOptimize, rc.codegen, rc.finalize,
	} {
		if err := step(); err != nil {
			return nil, err
		}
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
		return nil, nil, fail.Wrap(diag.StageInput, fmt.Errorf("creating the work directory: %w", err), "")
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
			CompiledLL:    filepath.Join(workDir, "00-compiled.ll"),
			LinkedLL:      filepath.Join(workDir, "01-linked.ll"),
			TransformedLL: filepath.Join(workDir, "02-transformed.ll"),
			OptimizedLL:   filepath.Join(workDir, "03-optimized.ll"),
			CodegenObj:    filepath.Join(workDir, "04-codegen.o"),
			FinalObj:      filepath.Join(workDir, "05-final.o"),
		},
	}
	if cleanup == nil {
		rc.artifacts.TempDir = workDir
	}
	return rc, cleanup, nil
}

// normalize resolves the inputs, or the IR TinyGo compiled the package to, to the LLVM modules link links.
func (rc *runContext) normalize() error {
	inputs := rc.cfg.Inputs
	if rc.cfg.Package != "" {
		inputs = []string{rc.artifacts.CompiledLL}
	}
	modules, err := rc.normalizeInputs(inputs)
	rc.modules = modules
	return err
}

// link links the modules into one.
func (rc *runContext) link() error {
	out := rc.artifacts.LinkedLL
	return rc.runToolStage(toolStage{
		stage: diag.StageLink, bin: rc.tools.LLVMLink, args: slices.Concat(rc.modules, []string{"-S", "-o", out}),
		inputs: rc.modules, output: out,
		hint: fixedHint("validate your IR files and ensure they are LLVM .ll/.bc modules"),
	})
}

// transform applies the transform's stages to the linked module. With --dump-ir it writes a snapshot after each,
// which a cached transform, which runs none, would not, so it runs uncached.
func (rc *runContext) transform() error {
	dumpDir, err := setupDumpIR(rc.cfg, rc.workDir)
	if err != nil {
		return err
	}
	rc.artifacts.DumpIRDir = dumpDir
	in, out := rc.artifacts.LinkedLL, rc.artifacts.TransformedLL
	var key string
	if dumpDir == "" {
		key = rc.stageKey(diag.StageTransform, []string{in}, slices.Sorted(slices.Values(rc.cfg.Programs)),
			rc.cfg.Sections)
	}
	return rc.cachedStage(diag.StageTransform, key, out, func() error {
		return transform.Run(rc.ctx, in, out, transform.Options{
			Programs: rc.cfg.Programs,
			Sections: rc.cfg.Sections,
			Verbose:  rc.cfg.Verbose,
			Stdout:   rc.cfg.Stdout,
			DumpDir:  dumpDir,
			Opt:      rc.transformOpt,
		})
	})
}

// transformOpt runs opt with args on the module text ir, for the transform's stages that run LLVM's passes, and returns
// the text of the module it writes. An error is tinybpf's: those stages run fixed passes on the IR the transform made.
func (rc *runContext) transformOpt(ir string, args ...string) (string, error) {
	in, out := filepath.Join(rc.workDir, "transform-opt-in.ll"), filepath.Join(rc.workDir, "transform-opt-out.ll")
	if err := os.WriteFile(in, []byte(ir), 0o600); err != nil {
		return "", err
	}
	if _, err := rc.runTool(diag.StageTransform, nil, rc.tools.Opt, slices.Concat(args, []string{"-S", in, "-o", out}),
		fixedHint(fail.BugHint)); err != nil {
		return "", err
	}
	data, err := os.ReadFile(out)
	return string(data), err
}

// optimize runs opt's pass pipeline, with the custom passes, on the transformed module.
func (rc *runContext) optimize() error {
	in, out := rc.artifacts.TransformedLL, rc.artifacts.OptimizedLL
	args := llvm.BuildOptArgs(in, out, rc.cfg.PassPipeline, rc.cfg.OptProfile)
	if len(rc.cfg.CustomPasses) > 0 {
		var err error
		if args, err = llvm.AppendCustomPasses(args, rc.cfg.CustomPasses); err != nil {
			return fail.Wrap(diag.StageOpt, err, "check custom_passes in tinybpf.json")
		}
	}
	return rc.runToolStage(toolStage{
		stage: diag.StageOpt, bin: rc.tools.Opt, args: args, inputs: []string{in}, output: out,
		hint: fixedHint("try a less aggressive --pass-pipeline or inspect linked IR"),
	})
}

// postOptimize runs the transform's post-opt stages on opt's output, in place. The cache holds opt's output from
// before them, so a cached entry stays valid when they change.
func (rc *runContext) postOptimize() error {
	opts := transform.Options{Verbose: rc.cfg.Verbose, Stdout: rc.cfg.Stdout, DumpDir: rc.artifacts.DumpIRDir}
	return transform.RunPostOpt(rc.ctx, rc.artifacts.OptimizedLL, rc.artifacts.OptimizedLL, opts)
}

// verboseLog returns the writer for progress messages: stdout in verbose mode, and otherwise none.
func (rc *runContext) verboseLog() io.Writer {
	if rc.cfg.Verbose {
		return rc.cfg.Stdout
	}
	return io.Discard
}

// codegen generates the BPF object from the optimized module with llc.
func (rc *runContext) codegen() error {
	in, out := rc.artifacts.OptimizedLL, rc.artifacts.CodegenObj
	return rc.runToolStage(toolStage{
		stage: diag.StageCodegen, bin: rc.tools.LLC,
		args:   []string{"-march=bpf", "-mcpu=" + rc.cfg.CPU, "-filetype=obj", in, "-o", out},
		inputs: []string{in}, output: out, hint: llcHint,
	})
}

// toolStage is a stage that runs a tool, bin with args, which makes output from the files inputs, and whose failure
// hint explains.
type toolStage struct {
	stage  diag.Stage
	bin    string
	args   []string
	inputs []string
	output string
	hint   func(stderr string) string
}

// runToolStage runs s, or copies the cache's output for it.
func (rc *runContext) runToolStage(s toolStage) error {
	return rc.cachedStage(s.stage, rc.toolKey(s), s.output, func() error {
		_, err := rc.runTool(s.stage, nil, s.bin, s.args, s.hint)
		return err
	})
}

// toolKey returns the cache key of s's output. It holds the tool and each argument, with the inputs' paths, whose
// contents it holds instead, and the work directory's, which differ from build to build, replaced by placeholders.
func (rc *runContext) toolKey(s toolStage) string {
	argv := []string{s.bin}
	for _, arg := range s.args {
		if slices.Contains(s.inputs, arg) {
			arg = "<input>"
		} else if rc.workDir != "" {
			arg = strings.ReplaceAll(arg, rc.workDir, "<work>")
		}
		argv = append(argv, arg)
	}
	return rc.stageKey(s.stage, s.inputs, argv)
}

// stageKey returns the cache key of stage's output, made from the files inputs and what parts describe: it holds the
// inputs' contents, parts, the LLVM tools' versions, and tinybpf's identity. It is "" when there is no cache or an
// input can't be read.
func (rc *runContext) stageKey(stage diag.Stage, inputs []string, parts ...any) string {
	if rc.store == nil {
		return ""
	}
	inputHash, err := cache.HashFiles(inputs)
	if err != nil {
		return ""
	}
	if rc.versions == "" {
		rc.versions = rc.tools.VersionHash(rc.ctx, rc.cfg.Timeout)
	}
	key, err := cache.Key(stage, inputHash, rc.versions, cache.BuildIdentity(), parts)
	if err != nil {
		return ""
	}
	return key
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

// finalize assembles the object from the codegen object, with BTF from pahole when --btf asks for it and llc
// emitted none, with kfunc BTF, and without its DWARF, which loaders ignore: the BTF holds what they use of it. It
// writes the object to the work directory, validates it, naming each variable at its Go line from the DWARF it
// dropped, and only then installs it at the output path, so a failed build leaves the output path as it was.
func (rc *runContext) finalize() error {
	f, err := object.Read(rc.artifacts.CodegenObj)
	if err != nil {
		return fail.Wrap(diag.StageFinalize, err, "")
	}
	if rc.cfg.EnableBTF {
		if f, err = rc.injectBTF(f); err != nil {
			return err
		}
	}
	kfuncBTF, err := rc.kfuncBTF(f)
	if err != nil {
		return err
	}
	var replace map[string][]byte
	if kfuncBTF != nil {
		replace = map[string][]byte{".BTF": kfuncBTF}
	}
	final, err := f.Rewrite(object.IsDWARF, replace)
	if err != nil {
		return fail.Wrap(diag.StageFinalize, fmt.Errorf("assembling the object: %w", err), "")
	}
	path := rc.artifacts.FinalObj
	if err := os.WriteFile(path, final.Bytes(), 0o600); err != nil {
		return fail.Wrap(diag.StageFinalize, fmt.Errorf("writing %s: %w", path, err), "")
	}
	contents, err := object.Validate(final, f)
	if err != nil {
		return err
	}
	if err := installOutput(path, rc.cfg.Output); err != nil {
		return fail.Wrap(diag.StageFinalize, fmt.Errorf("writing %s: %w", rc.cfg.Output, err), "")
	}
	rc.artifacts.Contents = contents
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
		return "", fail.Wrap(diag.StageTransform, fmt.Errorf("creating the dump-ir directory: %w", err), "")
	}
	if cfg.Verbose {
		fmt.Fprintf(cfg.Stdout, "[dump-ir] writing stage snapshots to %s\n", dir)
	}
	return dir, nil
}

// validateRequiredFields rejects configs missing mandatory inputs/output or
// containing unsupported file types and inconsistent program-type flags.
func validateRequiredFields(cfg *Config) error {
	if cfg.Package == "" && len(cfg.Inputs) == 0 {
		return fail.Wrap(diag.StageInput, fmt.Errorf("no inputs provided"),
			"provide at least one --input file")
	}
	if strings.TrimSpace(cfg.Output) == "" {
		return fail.Wrap(diag.StageInput, fmt.Errorf("no output path provided"),
			"provide --output path")
	}

	for _, in := range cfg.Inputs {
		if _, err := kindOf(input{path: in, name: in}); err != nil {
			return err
		}
	}

	for fn, section := range cfg.Sections {
		if section == fn {
			return fail.Wrap(diag.StageInput,
				fmt.Errorf("program %q is placed in a section of the same name, which llc cannot emit", fn),
				"use the section of the program's BPF type, such as kprobe/<function> or tracepoint/<category>/<event>")
		}
	}

	if err := ValidateProgramType(cfg.ProgramType, cfg.Sections); err != nil {
		return fail.Wrap(diag.StageInput, err, "check --program-type and --section flags are consistent")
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

// runTool runs the tool bin with args and the variables env sets, as stage. With -v it logs the command and what the
// tool wrote to stderr. A failure is an error of stage, with the hint that hint, if not nil, gives for that stderr.
func (rc *runContext) runTool(stage diag.Stage, env []string, bin string, args []string,
	hint func(stderr string) string) (llvm.Result, error) {
	res, err := llvm.Run(rc.ctx, rc.cfg.Timeout, env, bin, args...)
	if rc.cfg.Verbose {
		rc.logMu.Lock()
		fmt.Fprintf(rc.cfg.Stdout, "[%s] %s\n", stage, res.Command)
		if s := strings.TrimSpace(res.Stderr); s != "" {
			fmt.Fprintf(rc.cfg.Stderr, "%s\n", s)
		}
		rc.logMu.Unlock()
	}
	if err != nil {
		var h string
		if hint != nil {
			h = hint(res.Stderr)
		}
		return res, fail.WrapCmd(stage, err, res.Command, res.Stderr, h)
	}
	return res, nil
}

// fixedHint returns a hint for runTool that is hint whatever the tool wrote.
func fixedHint(hint string) func(string) string {
	return func(string) string { return hint }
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

// logCache logs a cache hit or miss when verbose mode is enabled.
func (rc *runContext) logCache(stage diag.Stage, key string, hit bool) {
	if !rc.cfg.Verbose {
		return
	}
	status := "miss"
	if hit {
		status = "hit"
	}
	fmt.Fprintf(rc.cfg.Stdout, "[cache] %s stage=%s key=%s\n", status, stage, key[:12])
}

// cachedStage makes path, the output of stage, from the cache's entry for key when it has one. Otherwise it removes
// path, which a reused work directory may hold from another build, runs produce, and caches path only when produce
// succeeds. An empty key leaves the stage uncached.
func (rc *runContext) cachedStage(stage diag.Stage, key, path string, produce func() error) error {
	cached := rc.store != nil && key != ""
	if cached {
		if entry, hit := rc.store.Lookup(key); hit {
			rc.logCache(stage, key, true)
			if err := copyFile(entry, path); err != nil {
				return fail.Wrap(stage, fmt.Errorf("copying the cached %s output: %w", stage, err), "")
			}
			return nil
		}
		rc.logCache(stage, key, false)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail.Wrap(stage, fmt.Errorf("removing %s: %w", path, err), "")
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
