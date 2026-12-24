# fentry

Traces file deletions: an fentry program on the kernel's unlink function (`do_unlinkat`, or `filename_unlinkat` since Linux 7.0) prints the pid and filename of each unlink, and an fexit program prints them with the result. A port of [fentry](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/fentry.bpf.c) from libbpf-bootstrap.

```mermaid
graph LR
    subgraph Kernel
        A["unlink function<br>fentry"] --> C["bpf_trace_printk"]
        A --> M["names hash map<br>(tid → filename)"]
        M --> B["unlink function<br>fexit"]
        B --> C
        C --> D["trace_pipe"]
    end
    subgraph Userspace
        D --> E["cat trace_pipe"]
    end
```

**Concepts:** an fentry and fexit pair on one function, typed arguments and the return value, a direct CO-RE read through a kernel pointer (`name->name`), per-thread state from entry to exit in a hash map, retargeting a program before load, `bpf_printk`-style output

## Prerequisites

- Linux 5.10+ with BTF (`CONFIG_DEBUG_INFO_BTF=y`); arm64 needs 6.0+ for fentry
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

The test below creates and unlinks one temporary file.
Look for matching entry and exit lines with the same PID and a return value of zero.

```bash
make build
go build -o build/ ./cmd/...
sudo build/fentry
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
          unlink-4242    [003] ...11  1802.411353: bpf_trace_printk: fentry: pid = 4242, filename = /tmp/tmp.Xb3kQ
          unlink-4242    [003] ...11  1802.411370: bpf_trace_printk: fexit: pid = 4242, filename = /tmp/tmp.Xb3kQ, ret = 0
```

`scripts/smoke.sh` (run in CI) unlinks a file and a missing file from known pids and checks the reported pid, filename, and result of each.

## How it works

An fentry or fexit program's context is the traced function's arguments, one 8-byte slot each, followed for fexit by the return value. The programs declare them as parameters after the context, as C's `BPF_PROG(do_unlinkat, int dfd, struct filename *name)` does. The verifier knows the argument types from the kernel's BTF, so `name.Name` reads `name->name` directly, without `bpf_probe_read_kernel`, and tinybpf relocates the field offset for the running kernel.

Before Linux 7.0 the unlink function releases the `struct filename` before it returns, so fexit cannot read the name through its argument. `do_unlinkat` copies the filename into the `names` hash map under the thread id, and `do_unlinkat_exit` prints it from there and deletes the entry.

The sections name `filename_unlinkat`, so the object as built loads on current kernels, including with `bpftool prog load`, which resolves the target when it loads the program. The loader finds the kernel's unlink function in its BTF and, in the `configure` function it passes to the generated `LoadWith`, sets each program's `AttachTo` before loading, as libbpf's `bpf_program__set_attach_target` does.

## Differences from the C version

- `bpf.Printk` takes up to three arguments, and its format strings end in `\x00`.
- Linux 7.0 renamed `do_unlinkat` to `filename_unlinkat`. The sections name `filename_unlinkat` and the loader attaches to whichever the kernel has; the C version only traces `do_unlinkat`.
- fexit prints the filename saved at entry; the C version reads `name->name` at exit, after kernels before 7.0 have released it.
- The return value is read as the `int` the function returns; the C version reads the whole slot as a `long`, so it prints errors such as -ENOENT as 4294967294.
- The command prints the tracefs path `/sys/kernel/tracing/trace_pipe` rather than the debugfs path, which needs debugfs mounted.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's fentry: the BPF program is licensed BSD-3-Clause and the startup message BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
