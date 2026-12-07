# Support Matrix

Tested versions for `tinybpf`. This page is the canonical prerequisites list; other docs link here.

## Support policy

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
  [CHANGELOG](../CHANGELOG.md). Pin a version if you depend on it.

A canary job in the `compat` workflow builds against the newest TinyGo,
Go, and LLVM releases as soon as they are published. A failing canary is the
signal to move the pinned versions below forward.

## Toolchain

| Dependency | Versions | Required | Purpose |
|------------|----------|----------|---------|
| Go | 1.26.x, 1.27.x | Yes | Build `tinybpf` and userspace loaders; TinyGo compiles against it |
| TinyGo | 0.45.x [^tinygo-patch] | Yes | Compile Go to LLVM IR (bundles LLVM 22) |
| `llvm-link` | 22, 23 | Yes | Link IR modules |
| `opt` | 22, 23 | Yes | Optimization pass pipeline |
| `llc` | 22, 23 | Yes | BPF code generation |
| `llvm-ar` | 22, 23 | For `.a` inputs | Expand archive inputs |
| `llvm-objcopy` | 22, 23 | For `.o` inputs and kfunc BTF augmentation | Extract embedded bitcode; rewrite `.BTF` section |
| `pahole` | recent | For `--btf` without debug info | Generate `.BTF` when `llc` did not emit one |
| `bpftool` | latest | Optional | Verifier debugging on Linux; required for the project's e2e and CI workflows, not for end users |

"Tested" means the `compat` workflow runs every Go and LLVM version
above with the listed TinyGo, on Linux amd64 and arm64: the full test suite,
then every example built with `tinybpf`, validated, and loaded through the
running kernel's verifier with `bpftool`. On macOS it builds and validates
every example without loading.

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
kernel.org on each run (longterm 5.10, 5.15, 6.1, 6.6, 6.12, and 6.18 and
stable 7.3 as of November 2026), boots the newest point release of
each that Ubuntu's mainline builds have published for amd64, and runs the `bootstrap` example: it loads the
programs and checks that the pid, parent pid, filename, and exit code they read
through CO-RE match processes with known values. It also runs the `kprobe` and
`fentry` examples, which must report the pid, filename, and result of a known
unlink, the `profile` example, which must sample a busy Go program and
symbolize its function, the `minimal` example, which must print only for its
own pid, the `attach-types` example, each of whose six programs
must report a known exec, the `tc` example, which must report a loopback ping,
the `xdp` example, which must count loopback pings, the `cgroup_skb` example,
which must count the packets they send, the `sockfilter` example, which must
report a known UDP datagram, the `lsm` example, which must deny `bpf()` (the
guest boots with the BPF LSM active), and the `sched_ext` and
`sched_ext_counter` examples, which must enable their schedulers on kernels
with sched_ext (6.12+), where the counter's operation must count tasks, and
report its absence on older ones. The other examples are
verifier-loaded only on the GitHub runner's kernel, so per-kernel coverage
beyond these thirteen is untested.

CO-RE requires `CONFIG_DEBUG_INFO_BTF=y` (default on most distros since 5.4).
The same kernel-BTF requirement applies to kfuncs -- see the
[kfunc-task example](../examples/kfunc-task/).
