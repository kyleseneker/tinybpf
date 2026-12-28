// Package tinybpf compiles Go source or pre-compiled LLVM IR into
// BPF ELF objects suitable for loading with cilium/ebpf or libbpf.
package tinybpf

import (
	"io"
	"time"
)

// Config describes a build: what it builds, the project's settings, which a project's tinybpf.json holds, and how it
// runs. The zero value of each field selects its default. A Config's JSON is tinybpf.json's: the settings that have a
// JSON key, under "build", and the Toolchain, under "toolchain". [LoadConfig] reads one, and [Config.Override] sets
// another's settings over it, as the CLI's flags do over a project's.
type Config struct {
	// Package is a Go package path to compile with TinyGo. Exactly one of Package and Inputs is set.
	Package string `json:"-"`

	// Inputs are LLVM modules to link: .ll, .bc, .o, and .a files. Exactly one of Package and Inputs is set.
	Inputs []string `json:"-"`

	// Output is the path the object is written to. Defaults to "bpf.o".
	Output string `json:"output,omitempty"`

	// CPU is the BPF CPU version llc generates code for: "v1", "v2", "v3", "v4", "generic", or "probe", the host
	// kernel's. Defaults to "v3".
	CPU string `json:"cpu,omitempty"`

	// Arch is the architecture of the kernels the object is for, "amd64" or "arm64", which sets the layout of
	// bpf.PtRegs. TinyGo compiles Package for Linux on it. Defaults to $GOARCH, which go generate sets to the target
	// of its build, and otherwise to the host's.
	Arch string `json:"arch,omitempty"`

	// Programs maps the names of the functions that are the object's programs to their sections, such as
	// "tracepoint/syscalls/sys_enter_connect", or to "" for a struct_ops program, whose section is struct_ops/<name>
	// unless Programs gives it a sleepable one, struct_ops.s/<name>. Defaults to the package's exported functions.
	Programs map[string]string `json:"programs,omitempty"`

	// ProgramType is a BPF program type, such as "kprobe" or "xdp", that the section of each of the object's programs
	// must be of, whether Programs, a struct_ops variable, or one of Inputs gives it.
	ProgramType string `json:"program_type,omitempty"`

	// OptProfile is the optimization profile: "conservative", "default", "aggressive", or "verifier-safe". Defaults
	// to "default".
	OptProfile string `json:"opt_profile,omitempty"`

	// PassPipeline is an opt pass pipeline, which opt runs in place of OptProfile's.
	PassPipeline string `json:"pass_pipeline,omitempty"`

	// CustomPasses are LLVM function passes opt runs after the pipeline.
	CustomPasses []string `json:"custom_passes,omitempty"`

	// Cache turns the content-addressed build cache, in the user cache directory, on or off. Defaults to on.
	Cache *bool `json:"cache,omitempty"`

	// Timeout is how long each tool may run. Defaults to 30s. Its JSON is a duration's text, such as "30s".
	Timeout time.Duration `json:"-"`

	// Toolchain names the tools the build runs.
	Toolchain Toolchain `json:"-"`

	// KeepTemp keeps the intermediate artifacts, in a temporary directory that [Result.TempDir] names.
	KeepTemp bool `json:"-"`

	// TempDir is a directory for the intermediate artifacts, which are then kept.
	TempDir string `json:"-"`

	// DumpIR writes the IR after each transform stage into the dump-ir directory of the intermediates, which it keeps.
	DumpIR bool `json:"-"`

	// Verbose logs each stage to Stdout, and what each tool writes to stderr to Stderr.
	Verbose bool `json:"-"`

	// Jobs is how many inputs are read at once. Defaults to 1.
	Jobs int `json:"-"`

	// Stdout receives the log. Defaults to [io.Discard].
	Stdout io.Writer `json:"-"`

	// Stderr receives what each tool writes to stderr, if Verbose is set. Defaults to [io.Discard].
	Stderr io.Writer `json:"-"`
}

// Toolchain names the tools a build runs, each by its path, or by a name without a slash, which is looked up on PATH.
// An LLVM tool not named is LLVMDir's, if it is set, or else PATH's, or else that of the newest LLVM installed off PATH,
// as Homebrew and apt.llvm.org install it. llvm-ar, which only archive inputs need, is LLVMDir's only if it has it.
// TinyGo, if not named, is PATH's.
type Toolchain struct {
	// LLVMDir is a directory of LLVM tools, such as /usr/lib/llvm-22/bin.
	LLVMDir  string `json:"llvm_dir,omitempty"`
	LLVMLink string `json:"llvm_link,omitempty"`
	Opt      string `json:"opt,omitempty"`
	LLC      string `json:"llc,omitempty"`
	LLVMAr   string `json:"llvm_ar,omitempty"`
	TinyGo   string `json:"tinygo,omitempty"`
}

// Result holds the outputs of a successful [Build].
type Result struct {
	// Output is the path to the final BPF ELF object.
	Output string

	// TempDir is the directory holding the intermediate artifacts, TinyGo's IR among them, when the build keeps them:
	// when KeepTemp or DumpIR is set or TempDir was specified. Otherwise it is empty.
	TempDir string

	// Programs lists the programs of the output object, as cilium/ebpf loads them.
	Programs []string

	// Maps lists the maps the output object declares, as cilium/ebpf loads them.
	Maps []string
}
