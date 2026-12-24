# sched_ext_counter

A sched_ext scheduler with one operation written in Go: `running`, which sched_ext calls each time a task starts running on a CPU. It counts those calls and records each task's pid, and the kernel's default operations do the scheduling. The command makes it the system's scheduler and prints the count every second until interrupted.

```mermaid
graph LR
    subgraph Object
        A["countingSched<br>struct sched_ext_ops"] -- ".running" --> B["countRunning<br>struct_ops program"]
    end
    subgraph Kernel
        C["task starts running"] --> B
        B --> D["stats<br>count, last pid"]
    end
    subgraph Userspace
        D --> E["sched_ext_counter<br>prints the count every second"]
    end
```

**Concepts:** a struct_ops map with a function member, which tinybpf turns into a struct_ops program the map points to; a struct_ops program's typed arguments, read directly with CO-RE; atomic updates of a map value

## Prerequisites

- Linux 6.12+ with sched_ext (`CONFIG_SCHED_CLASS_EXT=y`)
- Root
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Use a test VM where `cat /sys/kernel/sched_ext/state` reports `disabled`. This example changes the
system scheduler. Watch the counter grow, press Ctrl+C to close the link, and check that the state
returns to `disabled`.

```bash
make build
go build -o build/ ./cmd/...
sudo build/sched_ext_counter
```

```
2026/11/29 18:40:01 scheduler counting attached
tasks started running: 1843 (last pid 1)
tasks started running: 3911 (last pid 4242)
```

`scripts/smoke.sh` (run in CI) checks that the kernel reports the scheduler enabled, with its name, while the command runs, disabled after, and that the count grew with a pid.

## How it works

`countingSched` is a struct_ops map, declared with `bpf.StructOps` as in [sched_ext](../sched_ext/), of `bpfCoreSchedExtOps`, which tinybpf names `struct sched_ext_ops` in BTF. Its `Running` member is a Go function, `countRunning`. tinybpf makes the function a struct_ops program in section `struct_ops/countRunning` and the member a pointer to it, as a C scheduler sets `.running = (void *)count_running`. cilium/ebpf loads the program for the kernel's `running` operation, which it finds by the member's name, and puts the program in the map.

The program takes the operation's arguments, here only `struct task_struct *p`, as parameters after its context. `countRunning` reads `p->pid` directly through the typed pointer, with the offset relocated by CO-RE, and updates the counts in an array map with `sync/atomic`, since the operation runs on every CPU.

The struct lists only the members the scheduler sets: its `name` and the `running` operation. sched_ext's defaults handle the rest, including choosing CPUs and dispatching tasks.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.
