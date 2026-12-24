# Support Matrix

Tested versions for `tinybpf`. This page is the canonical prerequisites list; other docs link here.

## Support Policy

tinybpf follows upstream releases rather than keeping old toolchains working.
"Supported" means tested in CI on every change to `main` and every pull request, and weekly, and fixed when it breaks. There are no
deprecation periods or backports.

- **TinyGo:** the latest release only. tinybpf rewrites the LLVM IR TinyGo
  emits, and each TinyGo release changes it. When a new TinyGo ships, tinybpf
  moves to it and drops the previous one. To stay on an older TinyGo, pin an
  older tinybpf.
- **Go:** the releases the Go project still supports (currently the latest
  two), within the range the supported TinyGo accepts.
- **LLVM:** from the major version TinyGo bundles through the newest stable
  release. LLVM older than TinyGo's bundled version cannot read its IR.
- **Kernels:** every [kernel.org](https://kernel.org/category/releases.html)
  longterm and stable series that is not end-of-life, plus the kernel GitHub's
  runners boot.
- **Loaders:** current cilium/ebpf, libbpf, and bpftool. Objects tinybpf
  produces must load with all three.
- **tinybpf itself:** 0.x. The CLI, config schema, Go API, and generated code
  can change in any minor release, and every breaking change is listed in the
  [CHANGELOG](https://github.com/kyleseneker/tinybpf/blob/main/CHANGELOG.md). Pin a version if you depend on it.

A canary job in the `compat` workflow builds against the newest TinyGo,
Go, and LLVM releases as soon as they are published. A failing canary is the
signal to move the versions below forward, and the repository's `toolchain.env`.

## Toolchain

| Dependency | Versions | Required | Purpose |
|------------|----------|----------|---------|
| Go | 1.26.x, 1.27.x | Yes | Build `tinybpf` and userspace loaders; TinyGo compiles against it |
| TinyGo | 0.45.x [^tinygo-patch] | Yes | Compile Go to LLVM IR (bundles LLVM 22) |
| `llvm-link` | 22, 23 | Yes | Link IR modules |
| `opt` | 22, 23 | Yes | Optimization pass pipeline |
| `llc` | 22, 23 | Yes | BPF code generation |
| `llvm-ar` | 22, 23 | For `.a` inputs | Expand archive inputs |
| `bpftool` | latest | Optional | Verifier debugging on Linux; required for the project's e2e and CI workflows, not for end users |

"Tested" means the `compat` workflow runs every Go and LLVM version
above with the listed TinyGo, on Linux amd64 and arm64: the full test suite,
then every example built with `tinybpf`, validated, and loaded through the
running kernel's verifier with `bpftool`, then the [kernel tests](#kernels). On
macOS it builds and validates every example without loading.

`tinybpf doctor` reads the installed TinyGo's bundled LLVM version and warns
if system LLVM is older, and warns if TinyGo is another release than the one
above or refuses the Go on `PATH`. LLVM that isn't on `PATH`, such as
Homebrew's keg-only `llvm` or apt.llvm.org's `/usr/lib/llvm-22/bin`, is found
without configuration. The full allowed-tool basename list lives in
`internal/llvm/runner.go`.

[^tinygo-patch]: Tested patch release: 0.45.0 (bundles LLVM 22.1.4).

## Platforms

| OS | Arch | Compile | Load |
|----|------|---------|------|
| Linux | amd64 | Yes | Yes |
| Linux | arm64 | Yes | Yes |
| macOS | arm64 | Yes | No (use QEMU VM) |

## Kernels

The `kernel-matrix` job reads the longterm and stable series from
kernel.org on each run (longterm 6.1, 6.6, 6.12, and 6.18 and
stable 7.3 as of December 2026), boots the newest point release of
each that Ubuntu's mainline builds have published for amd64, and runs every
example's runtime check there, `scripts/smoke.sh`, as E2E does on the GitHub
runner's kernel: each runs its example and checks what it reports for processes,
files, and packets with known values. The guest boots with the BPF LSM active,
for the `lsm` example. On a kernel without what an example needs, its check
instead requires the example to report what is missing: `sched_ext` and
`sched_ext_counter` need sched_ext (6.12+), `off_cpu` task storage (5.11+), and
`kfunc-task` the `bpf_task_from_pid` kfunc.

The guest then runs the kernel tests, the programs in `testdata/kernel`, built
under every optimization profile. Some run ordinary Go, such as copies,
comparisons, and indexes, and must give what Go gives. The others use the
kernel's features, such as iterators, timers, and `freplace`, on each kernel
that has them.

CO-RE and kfuncs require `CONFIG_DEBUG_INFO_BTF=y` on the kernel that loads the
object (default on most distros since 5.4); the machine that builds it needs none.
