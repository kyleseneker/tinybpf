# bootstrap

Traces process starts and exits: each `exec` is reported with its parent pid and filename, and each exit with its exit code and how long the process lived. A port of [bootstrap](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/bootstrap.bpf.c) from libbpf-bootstrap, the reference starting point for libbpf-based tools.

```mermaid
graph LR
    subgraph Kernel
        A["sched_process_exec<br>tracepoint"] --> B["execStart hash map<br>(pid → start time)"]
        A --> D["Ring buffer"]
        C["sched_process_exit<br>tracepoint"] --> B
        C --> D
    end
    subgraph Userspace
        D --> E["bootstrap<br>decodes + prints"]
    end
```

**Concepts:** paired scheduler tracepoints, per-pid state in a hash map, ring buffer reserve/submit, CO-RE reads of `task_struct` (`real_parent->tgid`, `exit_code`) and of the tracepoint record (`__data_loc_filename`), a global variable set by the loader, an event type the BPF program and user space share

## Prerequisites

- Linux 5.8+ (ring buffer) with BTF (`CONFIG_DEBUG_INFO_BTF=y`) for the CO-RE reads
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Start with the unfiltered command. Run `/bin/sleep 1` in another terminal and match the `EXEC` and
`EXIT` rows by PID.

```bash
make build
go build -o build/ ./cmd/...
sudo build/bootstrap
```

With the default settings, expect a pair of rows like these.

```
TIME     EVENT COMM             PID     PPID    FILENAME/EXIT CODE
14:02:11 EXEC  sleep            4242    4100    /bin/sleep
14:02:12 EXIT  sleep            4242    4100    [0] (1002ms)
```

To report only exits of processes that lived at least 500 ms, run `sudo build/bootstrap -d 500`.

`scripts/smoke.sh` (run in CI) checks the reported pid, parent pid, filename, exit code, and lifetime of processes with known values, then the in-kernel duration filter.

## How it works

`handle_exec` stores the exec time for the pid in `execStart`, then reserves a ring buffer record, a `bootstrap.Event`, and fills it with the pid, parent pid, `comm`, and filename. `handle_exit` ignores thread exits, computes the lifetime from `execStart`, and reports the exit code from `task->exit_code`. The parent pid and exit code are read through a `bpfCoreTaskStruct` pointer, and the filename offset through a `bpfCoreTraceEventRawSchedProcessExec` pointer, so all offsets are relocated for the running kernel.

`bootstrap.Event` is declared once, in `internal/bootstrap`, which the BPF program and the event decoder both import, as the C version's BPF program and user space both include `bootstrap.h`. The compiler lays it out the same for both, so the decoder copies a record into it instead of decoding fields at offsets written by hand.

`minDurationNs` is a `//go:section .rodata` variable in the BPF program. The loader sets it before load with the generated `LoadWith`, as the C version does with a `const volatile` global; when it is non-zero, exec events are skipped and short-lived processes are filtered in the kernel. `.rodata` is frozen once loaded, so the verifier knows its value.

## Differences from the C version

- The filename is read with `bpf_probe_read_kernel_str` instead of `bpf_probe_read_str`, which arm64 kernels do not provide.
- No `-v` flag for libbpf debug output.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's bootstrap: the BPF program is licensed BSD-3-Clause and the event layout and output format BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
