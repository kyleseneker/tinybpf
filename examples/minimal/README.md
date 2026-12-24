# minimal

The smallest useful BPF program: a tracepoint on the `write()` system call that prints a line to the kernel trace pipe each time the loading process writes. A port of [minimal](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/minimal.bpf.c) from libbpf-bootstrap, and the place to start.

```mermaid
graph LR
    subgraph Kernel
        A["write()"] --> B["tp/syscalls/sys_enter_write<br>handle_tp"]
        B --> C{"pid == myPid?"}
        C -- yes --> D["bpf_printk"]
        D --> E["trace_pipe"]
    end
    subgraph Userspace
        F["minimal<br>sets myPid, writes a dot every second"] --> A
        E --> G["cat trace_pipe"]
    end
```

**Concepts:** a tracepoint program, a variable the loader sets before loading (the Go counterpart of the C version's global `my_pid`, which libbpf's skeleton sets through `skel->bss`), `bpf_printk`-style output

## Prerequisites

- Linux 5.10+
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Run these commands from `examples/minimal` in the checkout. The loader opens `build/minimal.bpf.o`
relative to that directory. Leave the command running while you inspect the trace pipe.

```bash
make build
go build -o build/ ./cmd/...
sudo build/minimal
```

Read the trace pipe in a second terminal.

```bash
sudo cat /sys/kernel/tracing/trace_pipe
```

```
         minimal-4242    [003] ....1  7302.135142: bpf_trace_printk: BPF triggered from PID 4242.
```

The command prints a dot to stderr every second, and each dot's `write()` prints a line.

`scripts/smoke.sh` (run in CI) checks that the trace pipe has lines for the command's pid and none for any other process.

## How it works

`handle_tp` runs on entry to every `write()` system call on the system. It compares the caller's pid, the upper half of `bpf_get_current_pid_tgid()`, with `myPid`, and prints only when they match.

`myPid` is a package-level variable, which tinybpf makes a global variable in the object's `.bss` section. The command's `LoadWith` sets it to the command's own pid before loading, through the generated `Specs`, as the C version sets `skel->bss->my_pid` between opening and loading the skeleton; the program reads it like any variable.

## Differences from the C version

- `bpf.Printk` format strings end in `\x00`.
- The command prints the tracefs path `/sys/kernel/tracing/trace_pipe` rather than the debugfs path, which needs debugfs mounted.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's minimal, licensed BSD-3-Clause and BSD-2-Clause; see [LICENSE](LICENSE). The scripts are MIT, like the rest of tinybpf.
