# Troubleshooting

Start with the first command that failed. The examples below use `go tool tinybpf` from a project module.
If you installed a standalone binary, replace it with `tinybpf`.

| Symptom | Start Here |
|---------|------------|
| Missing tools, wrong LLVM, or TinyGo rejects Go | [Setup Issues](#setup-issues) |
| `build` or `link` fails | [Build Errors](#build-errors) |
| The object exists but the Go command won't compile | [Generated Loader Errors](#generated-loader-errors) |
| `Load` fails or the hook is missing | [Load and Attach Errors](#load-and-attach-errors) |
| A verifier error names a register or instruction | [Debugging Verifier Rejections](verifier-debugging.md) |
| The command runs but prints nothing | [No Events](#no-events) |

## Setup Issues

### `tinybpf doctor` Reports Failures

Run these in the same directory as the failing command. That way `doctor` picks up the same config.

```bash
go version
go tool tinybpf version
go tool tinybpf doctor
```

If Go reports `no such tool "tinybpf"`, check `go env GOMOD GOWORK`. Use the module where you
[added the tool](getting-started.md#cli-only). If your version lacks a symbol shown in these docs,
check [Choosing a Version](getting-started.md#choosing-a-version).

### LLVM Version Mismatch

Compare the LLVM version in the TinyGo line with `llvm-link`, `opt`, and `llc`. An older LLVM on `PATH`
wins over a newer package-manager installation. A package build rejects it before compiling, while a build
from IR may report a parse error later.

On Debian or Ubuntu, install a supported LLVM from [apt.llvm.org](https://apt.llvm.org/) or follow the
[setup instructions](getting-started.md#automated). For an existing LLVM 22 installation, check it explicitly.

```bash
go tool tinybpf doctor --llvm-dir /usr/lib/llvm-22/bin
go tool tinybpf build --llvm-dir /usr/lib/llvm-22/bin ./bpf
```

On macOS, try `go tool tinybpf doctor --llvm-dir "$(brew --prefix llvm)/bin"` if using Homebrew's
unversioned formula. Save the LLVM directory that worked in [`toolchain.llvm_dir`](config-reference.md#toolchain-fields)
if appropriate for the project. Individual tool paths override that directory.

### TinyGo Rejects Your Go Version

An error like `requires go version ...` means the selected TinyGo cannot compile against the Go installation
it found. Compare `tinygo version` and `go version` with the [support matrix](support-matrix.md#toolchain).
Check `command -v go` and the TinyGo path reported by `doctor` before changing either installation.

### tinybpf Is Older Than Your Go

An error like `this tinybpf was built with go1.26.11, so it can't read the source of go1.27.5` means a standalone
binary predates the Go on `PATH`. Reinstall it with `go install`, or download a newer release. `go tool tinybpf` is
always built with your Go.

### TinyGo Not Found

`doctor` can warn about a missing TinyGo and still exit successfully. [Install TinyGo](https://tinygo.org/getting-started/install/)
for Go package builds. If it is installed outside `PATH`, use `--tinygo /path/to/tinygo` with both `doctor`
and `build`, or set `toolchain.tinygo`.

## Build Errors

Run `go tool tinybpf build -v ./bpf`. Read the first diagnostic and its hint. A failed build can leave a
previously built object in place, so check the exit status before using an existing file.

### A Go Construct Is Not Supported

```text
error: Go maps are not supported in BPF programs (probe.go:20)
```

A reachable operation needs the Go runtime. Replace a Go map with a [BPF map](writing-go-for-ebpf.md#maps)
or move the work into the command. If the diagnostic points at a library call, follow the operation named in
the error, such as `append` inside `strings.Repeat`. See [Unsupported](writing-go-for-ebpf.md#unsupported).

### Program Sections

For `program prog has no section`, ensure the `//export` name matches a key in `build.programs`. Check the
config in the current directory and its parents, up to the module's `go.mod`. Supplying even one `--program`
or `--section` replaces all the file's mappings. For the first probe, supply the full mapping to isolate
config issues.

```bash
go tool tinybpf build --section my_probe=tracepoint/syscalls/sys_enter_execve ./bpf
```

A valid section does not prove the target hook exists. See [Programs](config-reference.md#programs).

### `tinygo failed`

Check the first Go file and line in the diagnostic. Verify the package is a `main` package and its BPF
source has `//go:build tinygo`. To reproduce just the compiler step, use the target architecture from the
verbose log and request LLVM IR explicitly.

```bash
GOOS=linux GOARCH=amd64 tinygo build -gc=none -scheduler=none -panic=trap -opt=0 -o program.ll ./bpf
```

A successful compile produces `program.ll`. This isolates TinyGo. It skips tinybpf's source checks,
transformations, and code generation.

### An LLVM Tool Is Not Found

Check the resolved paths with `doctor`. `llvm-link`, `opt`, and `llc` are required. For archive inputs,
also check `llvm-ar`. See [tool overrides](cli-reference.md#tool-path-overrides) if the executables have
version suffixes such as `llc-22`.

### Input Files

[`link`](cli-reference.md#link) reads `.ll` or `.bc` directly. A `.o` must be bitcode or an ELF object
with a `.llvmbc` section. A finished BPF object belongs in `verify` or `generate`. For Clang input use
`-flto` or `-fembed-bitcode`. For a `.a` archive, inspect the members with `llvm-ar t lib.a`. Each member
must be a supported input. A diagnostic such as `lib.a(prog.o)` identifies the failing member.

### `llvm-link failed`

Check each input against the LLVM version in `doctor`. Look for syntax unsupported by that LLVM,
truncated bitcode, or duplicate definitions across modules. Try the same input alone to separate parsing
from linking failures.

### Errors from the IR Transform

Check the named Go line and [helper signature](writing-go-for-ebpf.md#helpers). For CO-RE reads or kfuncs,
try `build` with the source package. [Source information](architecture.md#what-go-source-adds) may be
missing from hand-supplied IR. If a diagnostic identifies a tinybpf bug, keep a minimal reproducer and
[collect the intermediate files](#debugging-summary).

### `opt failed`

Remove any `pass_pipeline` or `custom_passes` override and try
`go tool tinybpf build --opt-profile conservative ./bpf`. A configured pipeline overrides the profile.
The `opt` stage also includes [post-opt transformations](architecture.md#post-opt-stages), so check which
command or stage the error names.

### `llc failed`

| Message or Operation | Next Step |
|----------------------|-----------|
| Signed division or remainder | Use unsigned arithmetic where valid or target [`--cpu v4`](verifier-debugging.md#bpf-cpu-version) on a suitable kernel. |
| Floating point | Use scaled integers. |
| BPF stack limit exceeded | Move large buffers into a per-CPU array map. Use a checked pointer to the value to avoid a stack copy. |
| No BPF target | Run the selected `llc --version` and check the registered targets. Install a build with BPF support. |

### Writing the Output

Verify the parent directory is writable and the destination is a file path. The CLI resolves `-o` from
the working directory and [`build.output`](config-reference.md#auto-discovery) from the config file.
A failed write can leave the last successful object in place.

### ELF Validation

Use `go tool tinybpf verify build/my_probe.bpf.o` to check an existing object. The
[offline checks](cli-reference.md#verify) cover the ELF header, BTF names, address relocations, and how
cilium/ebpf reads the collection. If a fresh tinybpf build fails during validation, inspect the final
object in the work directory.

## Generated Loader Errors

| Symptom | What to Do |
|---------|------------|
| `undefined: Load` | Run `make generate`, then `go build .` to include the generated file. Check its package and architecture build tag. |
| `pattern ...: no matching files found` | Rebuild an embedded object after cleaning. |
| Too many or too few arguments to `Load` | Check [where the object sits](cli-reference.md#example) relative to the generated file. Only an external loader takes a path. |
| Field or type name conflict | Check for names that collide after conversion to exported Go fields or overlap generated types. For multiple objects use `--ident`. |
| Missing or stale fields | Rebuild the BPF package, regenerate the loader, and recompile the command in that order. |
| `exec format error` | Check `file ./my_probe` and `uname -m` on the Linux target. [Rebuild both sides](getting-started.md#cross-compiling-for-linux) for the same architecture. |

## Load and Attach Errors

First separate the error returned by `Load` from the one returned by the attachment call. A successful
load leaves the program inactive until you attach it.

- **Permission denied** can include a verifier rejection. Check for a [verifier log](verifier-debugging.md#get-the-log).
  Without one, check Linux capabilities, container policy, and access to tracefs. Root inside a restricted
  container may still lack BPF permissions.
- **Missing kernel types** can mean missing target BTF or a field absent on this kernel. Check
  `/sys/kernel/btf/vmlinux` and use [CO-RE checks](writing-go-for-ebpf.md#kernel-checks) for optional fields.
- **Missing `MapOptions.PinPath`** means a map requests pinning. Supply a directory on bpffs in
  [`LoadWithOptions`](writing-go-for-ebpf.md#pinning-a-map).
- **Tracepoint not found** means the event or tracefs may be absent. Check the target's event format,
  for example `sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_execve/format`.

### A kfunc Fails to Load

For `kfunc "bpf_task_from_pid": not supported`, look for the symbol in the target's BTF.

```bash
sudo bpftool btf dump file /sys/kernel/btf/vmlinux format raw | grep "FUNC 'bpf_task_from_pid'"
```

An entry confirms the symbol is described. The kernel must also allow it for your program type.
For a prototype mismatch, follow the entry's `type_id` to its `FUNC_PROTO` and compare parameter and return
types with the [Go declaration](writing-go-for-ebpf.md#kfuncs). Use `*bpfCoreTaskStruct` for
`struct task_struct *`. `unsafe.Pointer` represents `void *`. Guard optional symbols with
[`bpf.KsymExists`](writing-go-for-ebpf.md#checking-for-a-symbol) where supported.

## Verifier Issues

A successful offline check and a failed kernel load are compatible. Follow
[Debugging Verifier Rejections](verifier-debugging.md) to get the log, find the failing instruction, and
check the branch or resource lifetime that led to it.

## No Events

1. Wait for the command to report that it attached. Keep it running while triggering the hook.
2. For the first probe, run `/bin/true` from another terminal. A shell builtin like `true` can run without
   an exec. For the tutorial, wait for a two-second report and check the [controlled workload](tutorial.md#run-it).
3. Check filters such as UID or PID and confirm that `link.Tracepoint` names the event you triggered.
4. Check where output goes. `bpf.Printk` writes to tracefs, ring buffer events need a reader, and map
   counters require polling. Check helper return values if records are missing under load.

## Platform-Specific

### macOS

[Cross-compile](getting-started.md#cross-compiling-for-linux) for an existing Linux host or follow the
[VM workflow](https://github.com/kyleseneker/tinybpf/blob/main/CONTRIBUTING.md#vm-workflow) to run on a
local Linux kernel.

### Syscall Entry Tracepoint Programs Only Run on CPU 0

**Symptom:** a program on a `syscalls/sys_enter_*` tracepoint (for example `sys_enter_execve`, `sys_enter_openat`, or `sys_enter_connect`) misses most events, while `sys_exit_*` programs see them all. Pinning the traced process to CPU 0 (`taskset -c 0 ...`) makes the events appear.

**Cause:** a kernel regression in some stable 7.0 kernels, including Ubuntu's 7.0 cloud kernels on GitHub-hosted runners ([Ubuntu LP#2170225](https://bugs.launchpad.net/bugs/2170225), [runner-images#15003](https://github.com/actions/runner-images/issues/15003)). For syscalls whose arguments include user pointers, the kernel only calls the BPF program on the CPU where the loader opened the tracepoint's perf event, which is CPU 0 for both libbpf and cilium/ebpf. It is not specific to tinybpf.

**Fix:** use a kernel without the bad backport. If you cannot, attach to the `raw_syscalls/sys_enter` tracepoint and filter by syscall number, or use a kprobe on the syscall wrapper.

### Ubuntu 24.04

Ubuntu 24.04 ships LLVM 18, older than TinyGo's. See [LLVM version mismatch](#llvm-version-mismatch) to install TinyGo's.

## Debugging Summary

Keep the diagnostic and the first failing command. For a build problem, use a fresh work directory.

```bash
go tool tinybpf build -v --cache=false --dump-ir --tmpdir ./debug ./bpf
```

See [Inspecting a Build](architecture.md#inspecting-a-build) for the files to compare. A useful
[issue](https://github.com/kyleseneker/tinybpf/issues) includes the smallest failing source, config, tinybpf
version, `doctor` output, and the target kernel and architecture for load errors. Review logs and IR for
private source, paths, and captured data before sharing them.
