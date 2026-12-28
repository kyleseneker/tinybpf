// Package pipeline orchestrates the LLVM tool stages that transform
// input IR/bitcode into a valid eBPF ELF object.
package pipeline

import (
	"cmp"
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
	"github.com/kyleseneker/tinybpf/internal/files"
	"github.com/kyleseneker/tinybpf/internal/llvm"
	"github.com/kyleseneker/tinybpf/internal/object"
	"github.com/kyleseneker/tinybpf/internal/transform"
)

// Config is a build's settings, as tinybpf.Config documents them, which tinybpf.Build checked and gave each its
// default. Programs maps each program to its section, or to "" for none.
type Config struct {
	Package      string // the Go package to compile with TinyGo, instead of Inputs
	Arch         string // the GOARCH to compile Package for
	Inputs       []string
	Output       string
	CPU          string
	Programs     map[string]string
	ProgramType  string
	OptProfile   string
	PassPipeline string
	CustomPasses []string
	Cache        bool
	Timeout      time.Duration
	Tools        llvm.Tools
	KeepTemp     bool
	TempDir      string
	DumpIR       bool
	Verbose      bool
	Jobs         int
	Stdout       io.Writer
	Stderr       io.Writer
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
	workDir   string
	artifacts *Artifacts
	store     *cache.Store
	versions  string     // the LLVM tools' VersionHash, which the cache's keys hold, once a key has read it
	modules   []string   // the LLVM modules normalize resolved the inputs to
	logMu     sync.Mutex // serializes the -v log of the tools normalization runs at once
}

// Run builds the object in its steps, in order: check the inputs, and the passes opt is to run; compile the package with
// TinyGo, or normalize the inputs; link them; transform the IR; optimize it with opt and run the transform's post-opt
// stages; generate code with llc; and finalize the object, with its BTF, validate it, and install it. The error of a
// build that ctx stops is ctx's.
func Run(ctx context.Context, cfg Config) (*Artifacts, error) {
	rc, cleanup, err := prepareRunContext(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if cleanup != nil {
		defer cleanup()
	}
	for _, step := range []func() error{
		rc.checkInputs, rc.checkPasses, rc.compile, rc.normalize, rc.link, rc.transform, rc.optimize, rc.postOptimize,
		rc.codegen, rc.finalize,
	} {
		if err := step(); err != nil {
			return nil, cmp.Or(ctx.Err(), err)
		}
	}
	return rc.artifacts, nil
}

// prepareRunContext creates the work directory, and sets the artifacts' paths.
func prepareRunContext(ctx context.Context, cfg Config) (*runContext, func(), error) {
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

// checkInputs returns an error for each of Config.Inputs that the build would write its output or one of its other files
// over, as it would an earlier build's linked module in the same work directory.
func (rc *runContext) checkInputs() error {
	a := rc.artifacts
	made := []string{a.LinkedLL, a.TransformedLL, a.OptimizedLL, a.CodegenObj, a.FinalObj,
		filepath.Join(rc.workDir, transformOptIn), filepath.Join(rc.workDir, transformOptOut)}
	for i := range rc.optRuns() {
		made = append(made, rc.optRunFile(i))
	}
	var errs []error
	for _, input := range rc.cfg.Inputs {
		if isSameFile(input, rc.cfg.Output) {
			errs = append(errs, fmt.Errorf("Config.Output names the input %s, which the object would replace", input))
		} else if slices.ContainsFunc(made, func(path string) bool { return isSameFile(input, path) }) || rc.isNormalized(input) {
			errs = append(errs, fmt.Errorf("Config.TempDir holds the input %s, which an intermediate file of the build "+
				"would replace", input))
		}
	}
	return fail.WrapErrors(diag.StageConfig, errs, "")
}

// isNormalized reports whether path names a file in the work directory that normalizing one of Config.Inputs could write,
// or one in a directory that it could.
func (rc *runContext) isNormalized(path string) bool {
	for ; path != filepath.Dir(path); path = filepath.Dir(path) {
		if !isSameFile(filepath.Dir(path), rc.workDir) {
			continue
		}
		for i := range rc.cfg.Inputs {
			in, name := newInput(i, rc.cfg.Inputs[i]), filepath.Base(path)
			kind, _ := kindOf(in)
			if kind == objectInput && name == in.work+".bc" || kind == archiveInput && strings.HasPrefix(name, in.work+"_") {
				return true
			}
		}
	}
	return false
}

// isSameFile reports whether the paths a and b name one file.
func isSameFile(a, b string) bool {
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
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
		stage: diag.StageLink, bin: rc.cfg.Tools.LLVMLink, args: slices.Concat(rc.modules, []string{"-S", "-o", out}),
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
		key = rc.stageKey(diag.StageTransform, []string{in}, rc.cfg.Programs, rc.cfg.ProgramType)
	}
	return rc.cachedStage(diag.StageTransform, key, out, func() error {
		return transform.Run(rc.ctx, in, out, transform.Options{
			Programs:    rc.cfg.Programs,
			ProgramType: rc.cfg.ProgramType,
			Verbose:     rc.cfg.Verbose,
			Stdout:      rc.cfg.Stdout,
			DumpDir:     dumpDir,
			Opt:         rc.transformOpt,
		})
	})
}

// transformOptIn and transformOptOut are the names in the work directory of the module that transformOpt gives opt, and of
// the one opt writes.
const (
	transformOptIn  = "transform-opt-in.ll"
	transformOptOut = "transform-opt-out.ll"
)

// transformOpt runs opt with args on the module text ir, for the transform's stages that run LLVM's passes, and returns
// the text of the module it writes. An error is tinybpf's: those stages run fixed passes on the IR the transform made.
func (rc *runContext) transformOpt(ir string, args ...string) (string, error) {
	in, out := filepath.Join(rc.workDir, transformOptIn), filepath.Join(rc.workDir, transformOptOut)
	if err := files.Write(in, []byte(ir)); err != nil {
		return "", err
	}
	if _, err := rc.runTool(diag.StageTransform, nil, rc.cfg.Tools.Opt, slices.Concat(args, []string{"-S", in, "-o", out}),
		fixedHint(fail.BugHint)); err != nil {
		return "", err
	}
	data, err := os.ReadFile(out)
	return string(data), err
}

// checkPasses returns an error for each of Config.PassPipeline and Config.CustomPasses that opt does not run, which
// only opt knows. It gives opt each on an empty module, before any stage runs, so that one opt rejects fails the build
// before the stages before opt spend their time.
func (rc *runContext) checkPasses() error {
	var errs []error
	check := func(setting string, value any, passes string) {
		res, err := rc.runTool(diag.StageConfig, nil, rc.cfg.Tools.Opt,
			[]string{"-passes=" + passes, "-disable-output", os.DevNull}, nil)
		if err != nil {
			if reason := strings.TrimPrefix(strings.TrimSpace(res.Stderr), rc.cfg.Tools.Opt+": "); reason != "" {
				err = fmt.Errorf("%s %q: opt: %s", setting, value, reason)
			}
			errs = append(errs, err)
		}
	}
	if rc.cfg.PassPipeline != "" {
		check("Config.PassPipeline", rc.cfg.PassPipeline, rc.cfg.PassPipeline)
	}
	if len(rc.cfg.CustomPasses) > 0 {
		check("Config.CustomPasses", rc.cfg.CustomPasses, llvm.FunctionPasses(rc.cfg.CustomPasses))
	}
	return fail.WrapErrors(diag.StageConfig, errs, "")
}

// optRuns returns the arguments of each run of opt that optimizes the module, as llvm.OptRuns does.
func (rc *runContext) optRuns() [][]string {
	return llvm.OptRuns(rc.cfg.PassPipeline, rc.cfg.OptProfile, rc.cfg.CustomPasses)
}

// optRunFile returns the path of the module that the ith of optRuns writes: the last writes the optimized module.
func (rc *runContext) optRunFile(i int) string {
	if i == len(rc.optRuns())-1 {
		return rc.artifacts.OptimizedLL
	}
	return filepath.Join(rc.workDir, fmt.Sprintf("opt-run-%d.ll", i+1))
}

// optimize runs opt's pass pipeline, with the custom passes, on the transformed module.
func (rc *runContext) optimize() error {
	in := rc.artifacts.TransformedLL
	for i, passes := range rc.optRuns() {
		out := rc.optRunFile(i)
		if err := rc.runToolStage(toolStage{
			stage: diag.StageOpt, bin: rc.cfg.Tools.Opt, args: slices.Concat(passes, []string{"-S", in, "-o", out}),
			inputs: []string{in}, output: out,
			hint: fixedHint("try another Config.OptProfile or Config.PassPipeline, or inspect the transformed IR"),
		}); err != nil {
			return err
		}
		in = out
	}
	return nil
}

// postOptimize runs the transform's post-opt stages on opt's output, in place. The cache holds opt's output from
// before them, so a cached entry stays valid when they change.
func (rc *runContext) postOptimize() error {
	opts := transform.Options{Verbose: rc.cfg.Verbose, Stdout: rc.cfg.Stdout, DumpDir: rc.artifacts.DumpIRDir,
		Opt: rc.transformOpt, OptRuns: rc.optRuns()}
	return transform.RunPostOpt(rc.ctx, rc.artifacts.OptimizedLL, rc.artifacts.OptimizedLL, opts)
}

// codegen generates the BPF object from the optimized module with llc.
func (rc *runContext) codegen() error {
	in, out := rc.artifacts.OptimizedLL, rc.artifacts.CodegenObj
	return rc.runToolStage(toolStage{
		stage: diag.StageCodegen, bin: rc.cfg.Tools.LLC,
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
		rc.versions = rc.cfg.Tools.VersionHash(rc.ctx, rc.cfg.Timeout)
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
		return "BPF CPU v3 has no signed division or remainder: divide unsigned values, or set Config.CPU to v4, " +
			"which needs Linux 6.6 or later"
	case reSoftFloat.MatchString(stderr):
		return "BPF has no floating point: use integer arithmetic, such as values scaled by a power of ten"
	case strings.Contains(stderr, "BPF stack limit is exceeded"):
		return "a BPF program's stack is 512 bytes: move large variables into a per-CPU array map, and use them " +
			"through the pointer bpf.MapLookupElem returns"
	}
	return "ensure llc supports the BPF target and the IR is valid"
}

// reSoftFloat matches llc's error for a call to a compiler-rt floating point routine, such as __muldf3 or
// __floatundidf, which a float operation becomes on a target without floating point.
var reSoftFloat = regexp.MustCompile(`built-in function '__(?:float\w*|fix\w*|\w*[dst]f\d?)'`)

// finalize assembles the object from the codegen object, without its DWARF, which loaders ignore: the BTF holds what
// they use of it. It writes the object to the work directory, validates it, naming each variable at
// its Go line from the DWARF it dropped, and only then installs it at the output path, so a failed build leaves the
// output path as it was.
func (rc *runContext) finalize() error {
	f, err := object.Read(rc.artifacts.CodegenObj)
	if err != nil {
		return fail.Wrap(diag.StageFinalize, err, "")
	}
	final, err := f.Rewrite(object.IsDWARF)
	if err != nil {
		return fail.Wrap(diag.StageFinalize, fmt.Errorf("assembling the object: %w", err), "")
	}
	path := rc.artifacts.FinalObj
	if err := files.Write(path, final.Bytes()); err != nil {
		return fail.Wrap(diag.StageFinalize, fmt.Errorf("writing %s: %w", path, err), "")
	}
	contents, err := object.Validate(final, f)
	if err != nil {
		return err
	}
	if err := files.Write(rc.cfg.Output, final.Bytes()); err != nil {
		return fail.Wrap(diag.StageFinalize, fmt.Errorf("writing %s: %w", rc.cfg.Output, err), "")
	}
	rc.artifacts.Contents = contents
	return nil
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

// runTool runs the tool bin with args and the variables env sets, as stage. With -v it logs the command and what the
// tool wrote to stderr. A failure is an error of stage, with the hint that hint, if not nil, gives for that stderr, unless
// the tool ran out of time.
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
		switch {
		case errors.Is(err, llvm.ErrTimeout):
			h = "set a longer Config.Timeout, which each run of a tool has"
		case hint != nil:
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
		if data, hit := rc.store.Lookup(key); hit {
			rc.logCache(stage, key, true)
			if err := files.Write(path, data); err != nil {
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
