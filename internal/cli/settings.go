package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/diag"
)

// multiStringFlag is a flag that can be set multiple times.
type multiStringFlag []string

// String returns the multiStringFlag as a comma-separated string.
func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

// Set appends the value to the multiStringFlag.
func (m *multiStringFlag) Set(value string) error {
	*m = append(*m, strings.TrimSpace(value))
	return nil
}

// registerBuildFlags registers the flags of build and link that set the settings of cfg, the flags' Config, and its
// LLVM tools.
func registerBuildFlags(fs *flag.FlagSet, cfg *tinybpf.Config) {
	fs.StringVar(&cfg.Output, "output", "", "Output eBPF ELF object path (default bpf.o).")
	fs.StringVar(&cfg.Output, "o", "", "Output eBPF ELF object path (shorthand).")
	fs.StringVar(&cfg.CPU, "cpu", "", "BPF CPU version passed to llc as -mcpu (default v3).")
	fs.BoolVar(&cfg.KeepTemp, "keep-temp", false, "Keep temporary intermediate files after run.")
	fs.BoolVar(&cfg.Verbose, "verbose", false, "Enable verbose stage logging.")
	fs.BoolVar(&cfg.Verbose, "v", false, "Enable verbose stage logging (shorthand).")
	fs.StringVar(&cfg.PassPipeline, "pass-pipeline", "", "Explicit LLVM opt pass pipeline string.")
	fs.StringVar(&cfg.OptProfile, "opt-profile", "",
		"Optimization profile: conservative, default (the default), aggressive, verifier-safe.")
	fs.Var((*multiStringFlag)(&cfg.CustomPasses), "custom-pass",
		"LLVM function pass opt runs after the pipeline. Repeat for multiple.")
	fs.DurationVar(&cfg.Timeout, "timeout", 0, "Per-stage command timeout (default 30s).")
	fs.StringVar(&cfg.TempDir, "tmpdir", "", "Directory for intermediate artifacts (kept after run).")
	fs.BoolVar(&cfg.DumpIR, "dump-ir", false, "Write intermediate IR after each transform stage for debugging.")
	fs.Var(optionalBoolFlag{&cfg.Cache}, "cache",
		"Enable content-addressed build cache for intermediate artifacts (default true).")
	fs.StringVar(&cfg.ProgramType, "program-type", "",
		"BPF program type (e.g. kprobe, xdp, tracepoint) every program must be of.")
	fs.Var((*programFlag)(&cfg.Programs), "program",
		"Program function name to keep. Repeat for multiple programs. Auto-detected if omitted.")
	fs.Var((*sectionFlag)(&cfg.Programs), "section",
		"Program-to-section mapping (e.g., handle_connect=tracepoint/syscalls/sys_enter_connect). Repeat for multiple.")
	registerToolFlags(fs, &cfg.Toolchain)
}

// optionalBoolFlag is a bool flag that sets a *bool, which stays nil, for the setting's default, until it is given.
type optionalBoolFlag struct{ p **bool }

// IsBoolFlag lets the flag be given without a value, for true.
func (f optionalBoolFlag) IsBoolFlag() bool { return true }

// String returns the flag's value, or "" if it is not set.
func (f optionalBoolFlag) String() string {
	if f.p == nil || *f.p == nil {
		return ""
	}
	return strconv.FormatBool(**f.p)
}

// Set sets the flag to the bool s gives.
func (f optionalBoolFlag) Set(s string) error {
	b, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	*f.p = &b
	return nil
}

// programFlag adds each program --program names to a Config's Programs, without a section unless --section gives it
// one.
type programFlag map[string]string

// String returns "", as the flag's value is the Config's.
func (p *programFlag) String() string { return "" }

// Set adds the program name.
func (p *programFlag) Set(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("want a program's name, such as handle_connect")
	}
	if *p == nil {
		*p = make(programFlag)
	}
	if _, ok := (*p)[name]; !ok {
		(*p)[name] = ""
	}
	return nil
}

// sectionFlag adds each program --section names to a Config's Programs, with its section.
type sectionFlag map[string]string

// String returns "", as the flag's value is the Config's.
func (s *sectionFlag) String() string { return "" }

// Set adds the program of v, <program>=<section>, with its section.
func (s *sectionFlag) Set(v string) error {
	name, section, _ := strings.Cut(v, "=")
	name, section = strings.TrimSpace(name), strings.TrimSpace(section)
	if name == "" || section == "" {
		return errors.New("want <program>=<section>, such as handle_connect=tracepoint/syscalls/sys_enter_connect")
	}
	if *s == nil {
		*s = make(sectionFlag)
	}
	(*s)[name] = section
	return nil
}

// loadProjectConfig returns the Config of the tinybpf.json at configPath, or of the one FindConfig finds from the
// working directory, or the zero Config if there is none.
func loadProjectConfig(configPath string) (tinybpf.Config, error) {
	path, err := resolveConfigPath(configPath)
	if err != nil || path == "" {
		return tinybpf.Config{}, err
	}
	return tinybpf.LoadConfig(path)
}

// resolveConfigPath returns an explicit path or auto-discovers tinybpf.json.
func resolveConfigPath(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", nil
	}
	found, err := tinybpf.FindConfig(wd)
	if err != nil || found == "" {
		return "", nil
	}
	// Relative to the working directory, as the paths it gives, and the messages that name them, then are.
	if rel, err := filepath.Rel(wd, found); err == nil {
		return rel, nil
	}
	return found, nil
}

// setting is a setting that tinybpf's messages name, as Config.CPU, with the flags that set it and its key in
// tinybpf.json, if it has one.
type setting struct {
	name string
	flag string
	key  string
}

// settings are the settings the CLI sets, by flags or from tinybpf.json.
var settings = []setting{
	{"Output", "--output", "build.output"},
	{"CPU", "--cpu", "build.cpu"},
	{"Arch", "--arch", "build.arch"},
	{"Programs", "--program and --section", "build.programs"},
	{"ProgramType", "--program-type", "build.program_type"},
	{"OptProfile", "--opt-profile", "build.opt_profile"},
	{"PassPipeline", "--pass-pipeline", "build.pass_pipeline"},
	{"CustomPasses", "--custom-pass", "build.custom_passes"},
	{"Cache", "--cache", "build.cache"},
	{"Timeout", "--timeout", "build.timeout"},
	{"Jobs", "--jobs", ""},
	{"TempDir", "--tmpdir", ""},
	{"Toolchain.LLVMDir", "--llvm-dir", "toolchain.llvm_dir"},
	{"Toolchain.LLVMLink", "--llvm-link", "toolchain.llvm_link"},
	{"Toolchain.Opt", "--opt", "toolchain.opt"},
	{"Toolchain.LLC", "--llc", "toolchain.llc"},
	{"Toolchain.LLVMAr", "--llvm-ar", "toolchain.llvm_ar"},
	{"Toolchain.TinyGo", "--tinygo", "toolchain.tinygo"},
}

// reSetting matches a setting as tinybpf's messages name it, such as Config.CPU or Config.Toolchain.LLC.
var reSetting = regexp.MustCompile(`\bConfig\.(?:Toolchain\.)?[A-Z][A-Za-z]*`)

// nameSettings returns msg, a message of tinybpf's, with each setting it names as Config.X named as the CLI sets it:
// by its flag, if flags, the Config the command line's flags give, sets it, or else by its key in tinybpf.json, if
// file, the project's Config, sets it, or else by both.
func nameSettings(msg string, flags, file tinybpf.Config) string {
	return reSetting.ReplaceAllStringFunc(msg, func(token string) string {
		name := strings.TrimPrefix(token, "Config.")
		i := slices.IndexFunc(settings, func(s setting) bool { return s.name == name })
		if i < 0 {
			return token
		}
		s := settings[i]
		switch {
		case s.key == "" || isSet(flags, name):
			return s.flag
		case isSet(file, name):
			return s.key
		}
		return s.flag + " or " + s.key
	})
}

// nameErrorSettings returns err, an error of tinybpf's, with each setting its messages name named as nameSettings names
// it. The command of a tool that failed and the tool's output stay as they are: a Config they name is the program's.
func nameErrorSettings(err error, flags, file tinybpf.Config) error {
	switch e := err.(type) { //nolint:errorlint // what e wraps is named in its turn
	case nil:
		return nil
	case *diag.Error:
		named := *e
		named.Err, named.Hint = nameErrorSettings(e.Err, flags, file), nameSettings(e.Hint, flags, file)
		return &named
	case *diag.Errors:
		return &diag.Errors{Stage: e.Stage, Errs: nameEach(e.Errs, flags, file), Hint: nameSettings(e.Hint, flags, file)}
	case interface{ Unwrap() []error }:
		return errors.Join(nameEach(e.Unwrap(), flags, file)...)
	}
	return errors.New(nameSettings(err.Error(), flags, file))
}

// nameEach returns errs, each as nameErrorSettings returns it.
func nameEach(errs []error, flags, file tinybpf.Config) []error {
	named := make([]error, len(errs))
	for i, err := range errs {
		named[i] = nameErrorSettings(err, flags, file)
	}
	return named
}

// fail reports that c's command failed with err, with each setting it names named as the CLI sets it, or that the user
// interrupted it, and returns exit code 1.
func (c *call) fail(err error, flags, file tinybpf.Config) int {
	if errors.Is(err, context.Canceled) {
		return c.errorf("interrupted")
	}
	return c.errorf("%v", nameErrorSettings(err, flags, file))
}

// settingsWriter writes each write to w with the settings it names named as nameSettings names them.
type settingsWriter struct {
	w           io.Writer
	flags, file tinybpf.Config
}

// Write writes p, with the settings it names named as the CLI sets them, to w.
func (s settingsWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(s.w, nameSettings(string(p), s.flags, s.file)); err != nil {
		return 0, err
	}
	return len(p), nil
}

// isSet reports whether cfg sets the field the dotted path name names.
func isSet(cfg tinybpf.Config, name string) bool {
	v := reflect.ValueOf(cfg)
	for f := range strings.SplitSeq(name, ".") {
		v = v.FieldByName(f)
	}
	return !v.IsZero()
}

// buildAndReport builds the Config of flags, the command line's, over file's, tinybpf.json's, and reports the result,
// or the error, to c's writers.
func buildAndReport(ctx context.Context, c *call, file, flags tinybpf.Config) int {
	cfg := file
	cfg.Override(flags)
	cfg.Stdout, cfg.Stderr = c.stdout, c.stderr
	result, err := tinybpf.Build(ctx, cfg)
	if err != nil {
		return c.fail(err, flags, file)
	}
	// Intermediates are deleted after the build unless kept, dumped, or written to a directory of the user's.
	if result.TempDir != "" {
		fmt.Fprintf(c.stdout, "intermediates: %s\n", result.TempDir)
	}
	fmt.Fprintf(c.stdout, "wrote %s\n", result.Output)
	return 0
}

// registerConfigFlag registers --config, which sets path, the path of the project's tinybpf.json.
func registerConfigFlag(fs *flag.FlagSet, path *string) {
	fs.StringVar(path, "config", "", "Path to tinybpf.json project config (default: auto-discovered).")
}

// registerTinyGoFlag registers --tinygo, which sets tc's TinyGo, for the commands that run it.
func registerTinyGoFlag(fs *flag.FlagSet, tc *tinybpf.Toolchain) {
	fs.StringVar(&tc.TinyGo, "tinygo", "", "Path to tinygo binary (default: discovered from PATH).")
}

// registerToolFlags registers the flags that set tc's tools.
func registerToolFlags(fs *flag.FlagSet, tc *tinybpf.Toolchain) {
	fs.StringVar(&tc.LLVMDir, "llvm-dir", "", "Directory of the LLVM tools (e.g. /usr/lib/llvm-22/bin).")
	fs.StringVar(&tc.LLVMLink, "llvm-link", "", "Path to llvm-link binary.")
	fs.StringVar(&tc.Opt, "opt", "", "Path to opt binary.")
	fs.StringVar(&tc.LLC, "llc", "", "Path to llc binary.")
	fs.StringVar(&tc.LLVMAr, "llvm-ar", "", "Path to llvm-ar binary.")
}
