// Package cli implements the tinybpf command-line interface.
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
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/internal/cache"
)

// Version is the CLI's version when set at build time via ldflags; otherwise it comes from the build information:
//
//	go build -ldflags "-X github.com/kyleseneker/tinybpf/internal/cli.Version=v0.1.0"
var Version = ""

// modulePath is the module whose version the CLI reports.
const modulePath = "github.com/kyleseneker/tinybpf"

// version returns Version, or the tinybpf module's version from the build information.
func version() string {
	if Version != "" {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "(dev)"
	}
	return moduleVersion(info)
}

// moduleVersion returns the tinybpf module's version: the main module's for go install, a dependency's for go tool,
// and "(dev)" for a replaced module or a build without a version.
func moduleVersion(info *debug.BuildInfo) string {
	m := &info.Main
	if m.Path != modulePath {
		m = nil
		for _, dep := range info.Deps {
			if dep.Path == modulePath {
				m = dep
				break
			}
		}
	}
	if m == nil || m.Replace != nil || m.Version == "" || m.Version == "(devel)" {
		return "(dev)"
	}
	return m.Version
}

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

// Run is the top-level entrypoint.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "build":
		return runBuild(ctx, args[1:], stdout, stderr)
	case "link":
		return runLink(ctx, args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(ctx, args[1:], stdout, stderr)
	case "init":
		return runInit(ctx, args[1:], stdout, stderr)
	case "verify":
		return runVerify(ctx, args[1:], stdout, stderr)
	case "generate":
		return runGenerate(ctx, args[1:], stdout, stderr)
	case "clean-cache":
		return runCleanCache(stdout, stderr)
	case "version", "--version", "-version":
		return runVersion(stdout)
	default:
		fmt.Fprintf(stderr, "error: unknown command: %s\n", args[0])
		printUsage(stderr)
		return 2
	}
}

// printUsage prints the usage information for the CLI.
func printUsage(w io.Writer) {
	fmt.Fprintf(w, `tinybpf %s — Write eBPF programs in Go

Usage:
  tinybpf build [flags] <package>   Compile Go source to BPF ELF (one step)
  tinybpf link --input <file> [flags]   Link pre-compiled LLVM IR into a BPF ELF
  tinybpf init <name>               Scaffold a new BPF project
  tinybpf verify --input <file>     Validate a BPF ELF object
  tinybpf generate <object.bpf.o>  Generate Go loader from BPF ELF
  tinybpf clean-cache               Remove cached build artifacts
  tinybpf doctor [flags]            Check toolchain installation
  tinybpf version                   Print version information
  tinybpf help                      Show this message

Run 'tinybpf <command> --help' for details on a specific command.
`, version())
}

// newFlagSet creates a FlagSet with consistent usage formatting.
func newFlagSet(w io.Writer, usage, desc string) *flag.FlagSet {
	fs := flag.NewFlagSet("tinybpf", flag.ContinueOnError)
	fs.SetOutput(w)
	fs.Usage = func() {
		fmt.Fprintf(w, "Usage: %s\n\n%s\n", usage, desc)
		var hasFlags bool
		fs.VisitAll(func(f *flag.Flag) {
			if f.Usage != "" {
				hasFlags = true
			}
		})
		if !hasFlags {
			return
		}
		fmt.Fprintln(w, "\nFlags:")
		fs.VisitAll(func(f *flag.Flag) {
			if f.Usage == "" {
				return
			}
			fmt.Fprintf(w, "  -%s", f.Name)
			if !slices.Contains([]string{"", "false", "0", "0s"}, f.DefValue) {
				fmt.Fprintf(w, " (default %s)", f.DefValue)
			}
			fmt.Fprintf(w, "\n    \t%s\n", f.Usage)
		})
	}
	return fs
}

// parseFlags parses args and returns (exitCode, ok).
func parseFlags(fs *flag.FlagSet, args []string) (code int, ok bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 2, false
	}
	return 0, true
}

// runVersion prints the version information for the CLI.
func runVersion(stdout io.Writer) int {
	fmt.Fprintf(stdout, "tinybpf %s\n", version())
	return 0
}

// registerBuildFlags registers the flags of build and link: configPath, and those that set the settings of cfg, the
// flags' Config.
func registerBuildFlags(fs *flag.FlagSet, cfg *tinybpf.Config, configPath *string) {
	fs.StringVar(configPath, "config", "", "Path to tinybpf.json project config (default: auto-discovered).")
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
		"BPF program type (e.g. kprobe, xdp, tracepoint) every --section must belong to.")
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

// isSet reports whether cfg sets the field the dotted path name names.
func isSet(cfg tinybpf.Config, name string) bool {
	v := reflect.ValueOf(cfg)
	for f := range strings.SplitSeq(name, ".") {
		v = v.FieldByName(f)
	}
	return !v.IsZero()
}

// runBuildAndReport builds the Config of flags, the command line's, over file's, tinybpf.json's, and reports the
// result, or the error, with each setting it names named as the CLI sets it.
func runBuildAndReport(ctx context.Context, file, flags tinybpf.Config, stdout, stderr io.Writer) int {
	cfg := file
	cfg.Override(flags)
	cfg.Stdout, cfg.Stderr = stdout, stderr
	result, err := tinybpf.Build(ctx, cfg)
	if err != nil {
		return cliErrorf(stderr, "%s", nameSettings(err.Error(), flags, file))
	}
	// Intermediates are deleted after the build unless kept, dumped, or written to a directory of the user's.
	if result.TempDir != "" {
		fmt.Fprintf(stdout, "intermediates: %s\n", result.TempDir)
	}
	fmt.Fprintf(stdout, "wrote %s\n", result.Output)
	return 0
}

// registerToolFlags registers the flags that set tc's tools.
func registerToolFlags(fs *flag.FlagSet, tc *tinybpf.Toolchain) {
	fs.StringVar(&tc.LLVMDir, "llvm-dir", "", "Directory of the LLVM tools (e.g. /usr/lib/llvm-22/bin).")
	fs.StringVar(&tc.LLVMLink, "llvm-link", "", "Path to llvm-link binary.")
	fs.StringVar(&tc.Opt, "opt", "", "Path to opt binary.")
	fs.StringVar(&tc.LLC, "llc", "", "Path to llc binary.")
	fs.StringVar(&tc.LLVMAr, "llvm-ar", "", "Path to llvm-ar binary.")
}

// cliErrorf prints a formatted error message and returns exit code 1.
func cliErrorf(w io.Writer, format string, args ...any) int {
	fmt.Fprintf(w, "error: "+format+"\n", args...)
	return 1
}

// usageErrorf prints a formatted error message, shows the flagset usage, and returns exit code 2.
func usageErrorf(fs *flag.FlagSet, w io.Writer, format string, args ...any) int {
	fmt.Fprintf(w, "error: "+format+"\n", args...)
	fs.Usage()
	return 2
}

// runCleanCache removes all cached build artifacts.
func runCleanCache(stdout, stderr io.Writer) int {
	s, err := cache.Open()
	if err != nil {
		return cliErrorf(stderr, "opening cache: %v", err)
	}
	if err := s.Clean(); err != nil {
		return cliErrorf(stderr, "cleaning cache: %v", err)
	}
	fmt.Fprintf(stdout, "cleaned cache: %s\n", s.Dir())
	return 0
}
