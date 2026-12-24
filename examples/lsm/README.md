# lsm

Denies every `bpf()` system call while it runs, from a BPF LSM (Linux Security Module) program on the `bpf` hook. A port of [lsm](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/lsm.bpf.c) from libbpf-bootstrap.

```mermaid
graph LR
    A["any process<br>bpf() syscall"] --> B["security_bpf<br>LSM hook"]
    subgraph Kernel
        B --> C["lsm_bpf or lsm_bpf_kernel"]
        C -- "-EPERM" --> A
    end
```

**Concepts:** a BPF LSM program that denies an operation, the verdict of earlier programs on the hook, a hook whose arguments changed between kernels, choosing which program to load from kernel BTF and skipping the other with the generated `LoadWith`

## Prerequisites

- Linux 5.10+ with BTF and the BPF LSM active: `/sys/kernel/security/lsm` must list `bpf` (boot with `bpf` in the `lsm=` kernel parameter if it does not)
- Root or `CAP_BPF` + `CAP_MAC_ADMIN`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Use an isolated test VM. While the link is active, all processes on that kernel lose access to `bpf()`,
including monitoring agents and administrative tools. Keep the first terminal open so you can detach the hook.

```bash
make build
go build -o build/ ./cmd/...
sudo build/lsm
```

In a second terminal, try listing programs while the hook is active.

```bash
sudo bpftool prog list
```

Expect `Operation not permitted` while the command is running. Press Ctrl+C in the first terminal,
then repeat `sudo bpftool prog list` to confirm access has returned.

`scripts/smoke.sh` (run in CI) checks that a `bpf()` call fails with `EPERM` while the command runs and works again after it exits.

## How it works

An LSM program's arguments, declared as parameters after its context, are the hook's, followed by the verdict of the programs that ran before it on the hook. The program keeps an earlier denial and otherwise returns `-EPERM`, so every `bpf()` call fails until the command detaches it. Since Linux 6.12 the verifier requires an LSM program to return 0 or an errno, so the earlier verdict is kept only when it is one.

Linux 6.15 added a `kernel` argument to the `bpf` hook, which made the verdict the fifth argument instead of the fourth. `lsm_bpf` declares four and `lsm_bpf_kernel` five; the verifier rejects a program that reads past the verdict, so only the one for the running kernel can load. The loader reads the hook's arguments from the kernel's BTF (`bpf_lsm_bpf`) and, in the function it passes to the generated `LoadWith`, sets the other program's spec to `nil` so it is not loaded, as libbpf's `bpf_program__set_autoload(prog, false)` does in C. It attaches the program last, with a single `bpf()` call, because once attached the program denies every later call, including the loader's: cilium/ebpf's `link.AttachLSM` reads the new link's info and fails, so the loader creates the link itself, or on kernels before 5.19, which cannot create LSM links, attaches with `BPF_RAW_TRACEPOINT_OPEN`, as libbpf does.

## Differences from the C version

- The C version reads the verdict from the fourth slot on every kernel, which since Linux 6.15 holds the `kernel` argument instead; the port loads the program that reads the right slot.
- The C version returns the earlier verdict unchecked, which the verifier rejects since Linux 6.12; the port keeps it only when it is an errno.
- The loader reports a missing BPF LSM before loading, instead of failing to attach.
- The command prints the tracefs path `/sys/kernel/tracing/trace_pipe` rather than the debugfs path, which needs debugfs mounted.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's lsm: the BPF program is licensed BSD-3-Clause and the startup message BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
