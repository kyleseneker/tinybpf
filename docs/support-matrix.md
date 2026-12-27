# Support Matrix

Use this page to choose a build host and a Linux target. The [toolchain](#toolchain) determines whether
you can build an object. The [running kernel](#kernels), its configuration, and your privileges determine
whether you can load and attach it. [Program Sections](#program-sections) shows how far each type of program is tested.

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

[toolchain.env](https://github.com/kyleseneker/tinybpf/blob/main/toolchain.env) supplies the build versions, and
[go.mod](https://github.com/kyleseneker/tinybpf/blob/main/go.mod) the oldest supported Go.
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

## Program Sections

tinybpf builds programs for these sections. Those that take a target, such as `kprobe/do_unlinkat`, are listed without
it. The last column links to examples, or to the kernel tests' programs, to start from.

| Support | What It Rests On |
|---------|------------------|
| Tested | An example or a kernel test runs a program in the section on real kernels and checks what it did. |
| Loads | A kernel test loads one, so the verifier accepts it. Nothing here attaches it. |
| Accepted | tinybpf accepts the section. Nothing here loads a program in it. |

| Section | Support | Programs |
|---------|---------|----------|
| `action` | Loads | [`see_action`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `cgroup/bind4` | Tested | [`bind4`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/bind6` | Tested | [`bind6`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/connect4` | Tested | [`connect4`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/connect6` | Tested | [`connect6`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/connect_unix` | Tested | [`connect_unix`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/dev` | Tested | [`device`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/getpeername4` | Tested | [`getpeername4`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/getpeername6` | Tested | [`getpeername6`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/getpeername_unix` | Tested | [`getpeername_unix`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/getsockname4` | Tested | [`getsockname4`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/getsockname6` | Tested | [`getsockname6`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/getsockname_unix` | Tested | [`getsockname_unix`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/getsockopt` | Tested | [`get_option`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/post_bind4` | Tested | [`post_bind4`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/post_bind6` | Tested | [`post_bind6`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/recvmsg4` | Tested | [`recvmsg4`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/recvmsg6` | Tested | [`recvmsg6`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/recvmsg_unix` | Tested | [`recvmsg_unix`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/sendmsg4` | Tested | [`sendmsg4`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/sendmsg6` | Tested | [`sendmsg6`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/sendmsg_unix` | Tested | [`sendmsg_unix`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/setsockopt` | Tested | [`set_option`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/skb` | Tested | [`cgroup_skb`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/sock` | Tested | [`mark_socket`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/sock_create` | Tested | [`open_socket`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`refuse_socket`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/sock_release` | Tested | [`close_socket`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup/sysctl` | Tested | [`sysctl`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `cgroup_skb/egress` | Tested | [cgroup_skb](https://github.com/kyleseneker/tinybpf/tree/main/examples/cgroup_skb) |
| `cgroup_skb/ingress` | Tested | [`cgroup_ingress`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `classifier` | Tested | [`context_fields`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/kernel.go) |
| `fentry` | Tested | [attach-types](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types), [fentry](https://github.com/kyleseneker/tinybpf/tree/main/examples/fentry), [fsdist](https://github.com/kyleseneker/tinybpf/tree/main/examples/fsdist), [kfunc-task](https://github.com/kyleseneker/tinybpf/tree/main/examples/kfunc-task) |
| `fentry.s` | Loads | [`see_fentry_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `fexit` | Tested | [fentry](https://github.com/kyleseneker/tinybpf/tree/main/examples/fentry), [fsdist](https://github.com/kyleseneker/tinybpf/tree/main/examples/fsdist) |
| `fexit.s` | Loads | [`see_fexit_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `flow_dissector` | Tested | [`dissect`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`leave_dissection`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `fmod_ret` | Loads | [`see_fmod_ret`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `fmod_ret.s` | Loads | [`see_fmod_ret_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `freplace` | Tested | [`replace_length`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/kernel.go), [`replace_scale`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/kernel.go) |
| `fsession` | Accepted | cilium/ebpf v0.22.0 can't load it |
| `fsession.s` | Accepted | cilium/ebpf v0.22.0 can't load it |
| `iter` | Tested | [task_iter](https://github.com/kyleseneker/tinybpf/tree/main/examples/task_iter) |
| `iter.s` | Loads | [`see_iter_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `kprobe` | Tested | [attach-types](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types), [bindsnoop](https://github.com/kyleseneker/tinybpf/tree/main/examples/bindsnoop), [fsdist](https://github.com/kyleseneker/tinybpf/tree/main/examples/fsdist), [kprobe](https://github.com/kyleseneker/tinybpf/tree/main/examples/kprobe), [traceparent](https://github.com/kyleseneker/tinybpf/tree/main/examples/traceparent) |
| `kprobe.multi` | Loads | [`see_kprobe_multi`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `kprobe.session` | Loads | [`see_kprobe_session`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `kretprobe` | Tested | [bindsnoop](https://github.com/kyleseneker/tinybpf/tree/main/examples/bindsnoop), [fsdist](https://github.com/kyleseneker/tinybpf/tree/main/examples/fsdist), [kprobe](https://github.com/kyleseneker/tinybpf/tree/main/examples/kprobe), [traceparent](https://github.com/kyleseneker/tinybpf/tree/main/examples/traceparent) |
| `kretprobe.multi` | Loads | [`see_kretprobe_multi`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `kretsyscall` | Loads | [`see_kretsyscall`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `ksyscall` | Tested | [attach-types](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types) |
| `lirc_mode2` | Accepted | Ubuntu's kernels, which the tests run on, are built without it |
| `lsm` | Tested | [lsm](https://github.com/kyleseneker/tinybpf/tree/main/examples/lsm) |
| `lsm.s` | Loads | [`see_lsm_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `lsm_cgroup` | Accepted | cilium/ebpf v0.22.0 can't load it |
| `lwt_in` | Tested | [`route_in`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `lwt_out` | Tested | [`route_out`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `lwt_seg6local` | Tested | [`route_segment`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `lwt_xmit` | Tested | [`route_xmit`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `netfilter` | Tested | [`nf_verdict`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `netkit/peer` | Tested | [`netkit_peer`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `netkit/primary` | Tested | [`netkit_primary`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `perf_event` | Tested | [profile](https://github.com/kyleseneker/tinybpf/tree/main/examples/profile) |
| `raw_tp` | Tested | [attach-types](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types) |
| `raw_tp.w` | Loads | [`see_raw_tp_w`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `raw_tracepoint` | Tested | [`panics`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/kernel.go) |
| `raw_tracepoint.w` | Loads | [`see_raw_tracepoint_w`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `sk_lookup` | Tested | [`lookup_exact`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`lookup_socket`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `sk_msg` | Tested | [`msg_redirect`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`msg_verdict`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `sk_reuseport` | Tested | [`reuseport_select`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `sk_reuseport/migrate` | Tested | [`reuseport_migrate`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `sk_skb` | Loads | [`see_sk_skb`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `sk_skb/stream_parser` | Tested | [`stream_parser`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `sk_skb/stream_verdict` | Tested | [`stream_verdict`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `sk_skb/verdict` | Tested | [`skb_verdict`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `socket` | Tested | [sockfilter](https://github.com/kyleseneker/tinybpf/tree/main/examples/sockfilter) |
| `sockops` | Tested | [`add_ends`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`sock_ops_bytes`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`sock_ops_header`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`sock_ops_settings`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`sock_ops_states`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `struct_ops` | Tested | [sched_ext_counter](https://github.com/kyleseneker/tinybpf/tree/main/examples/sched_ext_counter) |
| `struct_ops.s` | Tested | [`start`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/kernel.go) |
| `syscall` | Loads | [`see_syscall`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `tc` | Tested | [flows](https://github.com/kyleseneker/tinybpf/tree/main/examples/flows), [tc](https://github.com/kyleseneker/tinybpf/tree/main/examples/tc) |
| `tc/egress` | Tested | [`tc_egress`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `tc/ingress` | Tested | [`tc_ingress`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `tcx/egress` | Tested | [`tcx_egress`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `tcx/ingress` | Tested | [`count_texts`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`tcx_ingress`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `tp` | Tested | [attach-types](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types), [minimal](https://github.com/kyleseneker/tinybpf/tree/main/examples/minimal) |
| `tp_btf` | Tested | [attach-types](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types), [off_cpu](https://github.com/kyleseneker/tinybpf/tree/main/examples/off_cpu) |
| `tracepoint` | Tested | [bootstrap](https://github.com/kyleseneker/tinybpf/tree/main/examples/bootstrap), [execsnoop](https://github.com/kyleseneker/tinybpf/tree/main/examples/execsnoop) |
| `uprobe` | Tested | [uprobe](https://github.com/kyleseneker/tinybpf/tree/main/examples/uprobe) |
| `uprobe.multi` | Loads | [`see_uprobe_multi`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `uprobe.multi.s` | Loads | [`see_uprobe_multi_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `uprobe.s` | Loads | [`see_uprobe_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `uprobe.session` | Loads | [`see_uprobe_session`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `uprobe.session.s` | Loads | [`see_uprobe_session_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `uretprobe` | Loads | [`see_uretprobe`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `uretprobe.multi` | Loads | [`see_uretprobe_multi`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `uretprobe.multi.s` | Loads | [`see_uretprobe_multi_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `uretprobe.s` | Loads | [`see_uretprobe_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `usdt` | Loads | [`see_usdt`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `usdt.s` | Loads | [`see_usdt_s`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `xdp` | Tested | [rdns](https://github.com/kyleseneker/tinybpf/tree/main/examples/rdns), [xdp](https://github.com/kyleseneker/tinybpf/tree/main/examples/xdp) |
| `xdp.frags` | Tested | [`redirect_frags_to_devices`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go), [`xdp_frags`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `xdp.frags/cpumap` | Loads | [`see_xdp_frags_cpumap`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/sections.go) |
| `xdp.frags/devmap` | Tested | [`devmap_frags_entry`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `xdp/cpumap` | Tested | [`cpumap_entry`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
| `xdp/devmap` | Tested | [`devmap_entry`](https://github.com/kyleseneker/tinybpf/blob/main/testdata/kernel/hooks.go) |
