# Support Matrix

Use this page to choose a build host and a Linux target. The [toolchain](#toolchain) determines whether
you can build an object. The [running kernel](#kernels), its configuration, and your privileges determine
whether you can load and attach it.

## Support Policy

tinybpf is an experimental 0.x project. A minor release can change the CLI, config, Go API, and generated
code. Pin a [version](getting-started.md#choosing-a-version) and review the
[changelog](https://github.com/kyleseneker/tinybpf/blob/main/CHANGELOG.md) before upgrading.

The project tests supported combinations on pushes to `main`, pull requests, and weekly. It fixes regressions
on the supported toolchains without a deprecation or backport period.

- **TinyGo** follows the latest release. Its IR can change between versions. Pin an older tinybpf if you need
  to keep an older compiler.
- **Go** follows the upstream-supported releases that TinyGo accepts.
- **LLVM** ranges from TinyGo's bundled major through the newest stable major. An older LLVM may fail to
  parse TinyGo's IR.
- **Linux** covers the runner kernel and the active longterm and stable series from
  [kernel.org](https://kernel.org/category/releases.html). Individual features have additional requirements.
- **Loaders** target current cilium/ebpf, libbpf, and bpftool.

[toolchain.env](https://github.com/kyleseneker/tinybpf/blob/main/toolchain.env) supplies the build versions.
A non-blocking canary in the [compatibility workflow](https://github.com/kyleseneker/tinybpf/blob/main/.github/workflows/compat.yml)
also tests the newest releases to flag upcoming changes.

## Toolchain

| Dependency | Versions | Required | Purpose |
|------------|----------|----------|---------|
| Go | 1.26.x, 1.27.x | Yes | Build tinybpf and userspace commands, supply the Go toolchain for TinyGo |
| TinyGo | 0.45.x [^tinygo-patch] | For Go packages | Compile Go to LLVM IR (bundles LLVM 22) |
| `llvm-link` | 22, 23 | Yes | Link IR modules |
| `opt` | 22, 23 | Yes | Optimization pass pipeline |
| `llc` | 22, 23 | Yes | BPF code generation |
| `llvm-ar` | 22, 23 | For `.a` inputs | Expand archive inputs |
| `bpftool` | latest | Optional | Inspect BTF and verifier logs. Required for the project's Linux end-to-end tests. |

Use `go tool tinybpf doctor` or the standalone `tinybpf doctor` to check installed versions and paths.
The system LLVM tools must be able to read TinyGo's IR. Install a matching set even if TinyGo itself works.
[Tool resolution](config-reference.md#tool-resolution) explains which installation takes precedence.

[^tinygo-patch]: Tested patch release: 0.45.0 (bundles LLVM 22.1.4).

## Platforms

| Build Host | CI Toolchain Coverage | What CI Checks |
|------------|-----------------------|----------------|
| Linux amd64 | Both listed Go versions × both LLVM majors | Tests, example builds, offline checks, kernel loading, and kernel tests |
| Linux arm64 | Both listed Go versions × both LLVM majors | Tests, example builds, offline checks, kernel loading, and kernel tests |
| macOS arm64 | Newer Go version with TinyGo's LLVM major | Tests, example builds, and offline checks |

Both Linux architectures are valid [cross-compilation targets](getting-started.md#cross-compiling-for-linux).
macOS cannot load Linux BPF programs. A Linux VM runs its own kernel, so check features in the guest.

## Kernels

The [kernel matrix](https://github.com/kyleseneker/tinybpf/blob/main/.github/workflows/kernel-matrix.yml)
resolves the active longterm and stable series at run time and boots recent Ubuntu mainline amd64 builds.
It runs [example smoke checks](https://github.com/kyleseneker/tinybpf/blob/main/scripts/smoke-examples.sh)
against known workloads and [kernel tests](https://github.com/kyleseneker/tinybpf/tree/main/testdata/kernel)
under every optimization profile. Some checks exercise only available features. An example can pass a smoke
check by reporting a missing prerequisite when the kernel lacks it.

### Feature Requirements

These are feature baselines. Distribution backports, kernel configuration, and program type can change what
a particular host allows. A feature's introduction date does not extend the project's kernel support window.

| Feature | Target Requirement | Where to Check |
|---------|--------------------|----------------|
| First probe | BPF ring buffers (5.8+) and syscall tracepoints | `/sys/kernel/tracing/events/syscalls/sys_enter_execve/format` |
| Tutorial | Scheduler exec tracepoint and a hash map | `/sys/kernel/tracing/events/sched/sched_process_exec/format` |
| CO-RE | Matching target BTF, normally `CONFIG_DEBUG_INFO_BTF=y` | `/sys/kernel/btf/vmlinux` or matching BTF supplied to the loader |
| kfuncs | Kernel BTF, matching function prototypes, and permission for the program type | [kfuncs](writing-go-for-ebpf.md#kfuncs) |
| BPF LSM | Kernel configured with BPF LSM and `bpf` in the active LSM list | `/sys/kernel/security/lsm` |
| Numeric iterators | Linux 6.4+ with the iterator kfuncs | [Kernel Iterators](writing-go-for-ebpf.md#kernel-iterators) |
| sched_ext examples | Linux 6.12+ with `CONFIG_SCHED_CLASS_EXT=y` and BTF | `/sys/kernel/sched_ext/state` |

On a Linux target, `uname -r` identifies the running release. `sudo bpftool feature probe kernel` reports
many available maps, program types, and helpers. Check individual [example prerequisites](https://github.com/kyleseneker/tinybpf#examples)
and test the actual program on the intended kernel.
