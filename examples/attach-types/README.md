# attach-types

Reports every exec from six programs, one of each attach type that can see it: a syscall kprobe, a kprobe, fentry, a tracepoint, a BTF-enabled tracepoint, and a raw tracepoint. A port of [chapter 7's hello](https://github.com/lizrice/learning-ebpf/tree/main/chapter7) from Liz Rice's *Learning eBPF*.

```mermaid
graph LR
    subgraph Kernel
        A["execve()"] --> B["ksyscall/execve<br>kprobe_sys_execve"]
        A --> C["tp/syscalls/sys_enter_execve<br>tp_sys_enter_execve"]
        A --> D["security_bprm_check"]
        D --> E["kprobe/security_bprm_check<br>kprobe_bprm_check"]
        D --> F["fentry/security_bprm_check<br>fentry_bprm_check"]
        A --> G["sched_process_exec"]
        G --> H["tp_btf/sched_process_exec<br>tp_btf_exec"]
        G --> I["raw_tp/sched_process_exec<br>raw_tp_exec"]
        B & C & E & F & H & I --> J["output<br>perf event array"]
    end
    subgraph Userspace
        J --> K["attach-types<br>prints each event"]
    end
```

**Concepts:** six attach types for one event and how each sees its arguments: a syscall kprobe through the system call's saved registers (`SyscallParm1`), a kprobe through `pt_regs` and `bpf_probe_read_kernel`, fentry and a BTF-enabled tracepoint through typed arguments read directly with CO-RE, a tracepoint through its record, and a raw tracepoint through untyped arguments; a perf event array; verifier logs with `LoadWithOptions`

## Prerequisites

- Linux 5.10+ with BTF (`CONFIG_DEBUG_INFO_BTF=y`); arm64 needs 6.0+ for fentry
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

```bash
make build
go build -o build/ ./cmd/...
sudo build/attach-types
# in another terminal:
/bin/true
```

The command prints each program's verifier log, then one line per program for each exec: pid, uid, command, path, and which program reported it.

```
4242   1000   bash             /bin/true        sys_execve
4242   1000   bash             /bin/true        tp_execve
4242   1000   bash             /bin/true        kprobe_exec
4242   1000   bash             /bin/true        fentry_exec
4242   1000   true             /bin/true        tp_btf_exec
4242   1000   true             /bin/true        raw_tp_exec
```

The first four programs run before the exec, while the process still runs the shell, and the last two after it, once it runs the new program. The path and command are truncated to 15 bytes, as in the C version. `bpf.Printk` lines from four of the programs appear in `/sys/kernel/tracing/trace_pipe`.

`scripts/smoke.sh` (run in CI) checks that the verifier logs were printed and that each program reports an exec whose pid and path are known.

## How it works

Each program fills in the same event, with the pid, uid, and command from helpers, and sends it through a perf event array. They differ in how they get the path:

| Program | Section | Path from |
|---------|---------|-----------|
| `kprobe_sys_execve` | `ksyscall/execve` | The system call's first argument. The kprobe is on `__x64_sys_execve` or `__arm64_sys_execve`, whose only argument points to the registers the system call was made with; `SyscallParm1` reads the argument from them with `bpf_probe_read_kernel` |
| `kprobe_bprm_check` | `kprobe/security_bprm_check` | `bprm->filename`, from the first argument in `pt_regs`, read with `bpf_probe_read_kernel` through a CO-RE-relocated offset |
| `fentry_bprm_check` | `fentry/security_bprm_check` | `bprm->filename`, read directly through the typed `struct linux_binprm *` argument |
| `tp_sys_enter_execve` | `tp/syscalls/sys_enter_execve` | The `filename` field of the tracepoint's record |
| `tp_btf_exec` | `tp_btf/sched_process_exec` | `bprm->filename`, read directly through the typed `struct linux_binprm *` argument |
| `raw_tp_exec` | `raw_tp/sched_process_exec` | `bprm->filename`, through the untyped third argument, read with `bpf_probe_read_kernel` |

`security_bprm_check` is the LSM hook the kernel calls for each binary handler an exec tries, so a script reports once for itself and once for its interpreter.

The command loads the object with `LoadWithOptions` and cilium/ebpf's `LogLevelBranch`, the verifier's level 1, so each program's `VerifierLog` holds its log, and attaches each program with the cilium/ebpf call for its type. `link.Kprobe("sys_execve", ...)` adds the architecture's prefix, as libbpf does for `ksyscall`.

## Differences from the C version

- The kprobe and fentry programs attach to `security_bprm_check` rather than `do_execve`, and read `bprm->filename` rather than `filename->name`. Linux 7.0 removed `do_execve`, and earlier kernels inline it, as the C version's README notes on arm64, where it leaves both programs out; they also inline the function it calls, `do_execveat_common`, or keep only a renamed copy of it. `security_bprm_check` is a global function with the same signature on every supported kernel.
- The BTF-enabled and raw tracepoint programs report the path, from their `struct linux_binprm` argument, and the command, which the C version's report neither. Its BTF-enabled tracepoint reads its context as the tracepoint's record, which it is not, and leaves those reads commented out with a TODO.
- The messages are names that fit the event's 12-byte field with its NUL, such as `kprobe_exec` and `fentry_exec`. The C version copies `fentry_execve` into it without its NUL, and prints past the field.
- The `bpf.Printk` lines print the path the program read rather than the user-space pointer, which `bpf_trace_printk` cannot read with `%s`.
- The command prints every program's verifier log. The C version gives libbpf one buffer, which each program's load overwrites.
- The command leaves out the `my_config` map, which the C version declares but does not use.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of learning-ebpf's chapter 7 hello, licensed under the Apache License 2.0; see [LICENSE](LICENSE). The tests and scripts are MIT, like the rest of tinybpf.
