# execsnoop

Traces new processes as they call `execve`, printing the parent pid, return value, and full argument list. A port of [execsnoop](https://github.com/iovisor/bcc/blob/master/libbpf-tools/execsnoop.bpf.c) from BCC's libbpf-tools.

```mermaid
graph LR
    subgraph Kernel
        A["sys_enter_execve<br>tracepoint"] --> B["execs hash map<br>(event per pid)"]
        C["sys_exit_execve<br>tracepoint"] --> B
        C --> D["Perf event array"]
    end
    subgraph Userspace
        D --> E["execsnoop<br>decodes + prints"]
    end
```

**Concepts:** paired entry/exit tracepoints, per-pid state in a hash map, map values larger than the 512-byte BPF stack, bounded loops, `bpf_probe_read_user_str`, CO-RE read through a pointer field (`task->real_parent->tgid`), variable-length perf output

## Prerequisites

- Linux with tracepoint support and BTF (`CONFIG_DEBUG_INFO_BTF=y`) for the CO-RE parent pid read
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

With the default settings, run `/usr/bin/ls -la /tmp` in another terminal and
look for its arguments in `ARGS`. Command lines can contain secrets. Use a test host or a UID filter and
review the output before sharing it.

```bash
make build
go build -o build/ ./cmd/...
sudo build/execsnoop
```

| Arguments for `build/execsnoop` | Effect |
|---|---|
| `--uid 1000` | Trace only UID 1000 |
| `--failed` | Include failed execs |
| `--max-args 40` | Capture up to 40 arguments |

```
TIME     PCOMM            PID     PPID    RET ARGS
14:02:11 ls               4242    4100      0 /usr/bin/ls -la /tmp
```

`scripts/smoke.sh` (run in CI) execs a command with known arguments and checks that execsnoop reports its pid, parent pid, and argv, then checks that `--uid` filters in the kernel.

## How it works

`execve_enter` creates an entry in the `execs` map for the calling pid, then copies the filename and up to `--max-args` `argv` strings into it with `bpf_probe_read_user_str`. The event is about 7.7 KB, so it lives in the map rather than on the 512-byte BPF stack. `execve_exit` looks the entry up, adds the return value and `comm`, sends the used part of the event to userspace, and deletes the entry. The parent pid comes from `task->real_parent->tgid`, read through a `bpfCoreTaskStruct` pointer so the offsets are relocated for the running kernel.

The filters (`targUID`, `ignoreFailed`, `maxArgs`) are `//go:section .rodata` variables in the BPF program. The loader sets them before load with the generated `LoadWith`, as the C version does with `const volatile` globals, so filtering happens in the kernel; `.rodata` is frozen once loaded, so the verifier knows their values and skips the branches of unused filters.

## Differences from the C version

- No cgroup, time, name, or quote filters.

## Known issue

On some stable 7.0 kernels, including GitHub's Ubuntu runners, the kernel only runs programs on syscall entry tracepoints on CPU 0, so execsnoop misses execs that start on other CPUs. See [Syscall entry tracepoint programs only run on CPU 0](../../docs/troubleshooting.md#syscall-entry-tracepoint-programs-only-run-on-cpu-0).

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

The BPF program (`bpf/execsnoop.go`) is a port of BCC's libbpf-tools execsnoop and is licensed BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
