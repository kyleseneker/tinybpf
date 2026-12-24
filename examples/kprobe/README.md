# kprobe

Traces file deletions: a kprobe on the kernel's unlink function (`do_unlinkat`, or `filename_unlinkat` since Linux 7.0) prints the pid and filename of each unlink, and a kretprobe prints its result. A port of [kprobe](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/kprobe.bpf.c) from libbpf-bootstrap.

```mermaid
graph LR
    subgraph Kernel
        A["unlink function<br>kprobe"] --> C["bpf_trace_printk"]
        B["unlink function<br>kretprobe"] --> C
        C --> D["trace_pipe"]
    end
    subgraph Userspace
        D --> E["cat trace_pipe"]
    end
```

**Concepts:** a kprobe and kretprobe pair on one function, typed arguments and the return value, read from `pt_regs` with per-architecture layouts, a CO-RE read of `struct filename`, `bpf_printk`-style output with format strings in `.rodata`

## Prerequisites

- Linux 5.10+ with BTF (`CONFIG_DEBUG_INFO_BTF=y`) for the CO-RE read
- amd64 or arm64
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

The test below creates and unlinks one temporary file.
Match the filename at entry to the return value at exit by PID. Compare with [fentry](../fentry/) for
the same operation through typed kernel arguments.

```bash
make build
go build -o build/ ./cmd/...
sudo build/kprobe
```

Read the trace pipe in a second terminal.

```bash
sudo cat /sys/kernel/tracing/trace_pipe
```

Once both are running, trigger the probes from a third terminal.

```bash
file=$(mktemp) && unlink "$file"
```

```
          unlink-4242    [003] ...21  1802.411353: bpf_trace_printk: KPROBE ENTRY pid = 4242, filename = /tmp/tmp.Xb3kQ
          unlink-4242    [003] ...21  1802.411370: bpf_trace_printk: KPROBE EXIT: pid = 4242, ret = 0
```

`scripts/smoke.sh` (run in CI) unlinks a file and a missing file from known pids and checks the reported pid, filename, and result of each.

## How it works

The programs declare the probed function's arguments and its return value as parameters after the context, as C's `BPF_KPROBE(do_unlinkat, int dfd, struct filename *name)` and `BPF_KRETPROBE(do_unlinkat_exit, long ret)` do. The context is the function's saved registers, `struct pt_regs`, whose layout differs per architecture; tinybpf reads the parameters from the registers of the architecture being built for. When cross-compiling, use `go tool tinybpf build --arch arm64 ./bpf` (or `amd64`) and build the command for the matching Linux target. See [Cross-Compiling for Linux](../../docs/getting-started.md#cross-compiling-for-linux).

The loader finds the unlink function in the kernel's BTF and attaches both probes to it. `do_unlinkat` (the program) reads the `name` field of the function's second argument, a `struct filename *`, with `bpf.CoreRead`, C's `BPF_CORE_READ`, so the offset is relocated for the running kernel. `bpf.Printk` passes a NUL-terminated Go string constant to `bpf_trace_printk`, as C's `bpf_printk` passes a `static const char[]`. TinyGo places the string in `.rodata.str1.1`, which libbpf and cilium/ebpf load as a read-only map.

## Differences from the C version

- `bpf.Printk` takes up to three arguments, and its format strings end in `\x00`.
- Linux 7.0 renamed `do_unlinkat` to `filename_unlinkat`. The loader attaches to whichever the kernel has; the C version only probes `do_unlinkat`.
- The kretprobe reads the return value as the `int` the function returns; the C version reads the whole register as a `long`, so it prints errors such as -ENOENT as 4294967294.
- The command prints the tracefs path `/sys/kernel/tracing/trace_pipe` rather than the debugfs path, which needs debugfs mounted.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's kprobe: the BPF program is licensed BSD-3-Clause and the startup message BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
