# off_cpu

Records how long tasks wait off the CPU, in what state, and from which user stack. Waits of at least a threshold are reported as they end, and shorter ones summed by task, state, and stack. A port of [off_cpu.bpf.c](https://github.com/torvalds/linux/blob/master/tools/perf/util/bpf_skel/off_cpu.bpf.c), the BPF program behind `perf record --off-cpu`.

```mermaid
graph LR
    subgraph Kernel
        A["sched_switch<br>BTF tracepoint"] --> B["tstamp task storage<br>(task → when it left, stack)"]
        A --> C["offCPU hash map<br>(task, state, stack → total)"]
        A --> D["Perf buffer<br>(long waits)"]
        A --> S["stacks map"]
        N["task_newtask<br>BTF tracepoint"] --> F["taskFilter hash map"]
    end
    subgraph Userspace
        D --> E["off_cpu<br>prints samples"]
        C --> E
    end
```

**Concepts:** task local storage in a typed `bpf.Map`, CO-RE flavors for a field the kernel renamed (`task_struct___new` / `task_struct___old`), checking a field exists, an enum value the kernel's configuration sets, stack traces, a perf buffer, BTF tracepoints, following forks, variables set before load and written after it

## Prerequisites

- Linux 5.11+ (task local storage in tracing programs) with BTF (`CONFIG_DEBUG_INFO_BTF=y`)
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

For a short run, use the ten-second command below and run `sleep 1` in another terminal. Look for a
wait near 1,000 ms. For a PID filter, replace `4242` with a running process you control.

```bash
make build
go build -o build/ ./cmd/...
sudo build/off_cpu -d 10
```

| Arguments for `build/off_cpu` | Effect |
|---|---|
| `-t 100` | Report waits of at least 100 ms as they end and aggregate shorter waits |
| `-p 4242` | Follow PID 4242 and the processes it forks |
| `-cgroup` | Include each wait's cgroup ID |

```
Recording off-CPU time; waits of at least 500ms as they end, shorter ones at exit.
TIME     TGID    PID     OFF-CPU(ms) FRAMES
14:02:12 4242    4242           1003 6
14:02:12 4250    4250           1001 4

TGID    PID     STATE OFF-CPU(ms) FRAMES
4242    4242    S             268 6
4251    4251    S              50 4
```

`scripts/smoke.sh` (run in CI) records a process that waits one second for a child that sleeps, then for five children that sleep 50ms, and checks the samples of the one-second waits and the totals of the short ones, the children's included. It runs the process in a cgroup v2 cgroup, then again with the perf_event controller moved to a cgroup v1 hierarchy, in a cgroup there, and checks that each run reports the process's cgroup.

## How it works

`on_switch` runs on every context switch. If the task leaving the CPU is one to record (not a kernel thread, in an interruptible or uninterruptible sleep, and in the filters), it stores the time, its state, and its user stack in the task's `tstamp` storage, created on first use. For the task taking the CPU, it reads the stored time back: a wait of at least `offcpuThreshNs` is sent to userspace through the perf buffer with its stack, as a perf callchain, and a shorter one is added to `offCPU` under the task, state, and stack id.

The task's state is `task->__state` since Linux 5.14 and `task->state` before. The program declares a `bpfCoreTaskStruct___new` and a `bpfCoreTaskStruct___old` with one field each, checks which field the running kernel has with `bpf.CoreFieldExists`, and reads it through a variable of that flavor; the loader ignores the `___` suffix when it matches kernel types. Since Linux 5.18 the tracepoint passes the state, and the loader sets `hasPrevState` when the kernel's `btf_trace_sched_switch` has that parameter, as perf does.

With `-cgroup`, each wait records the task's cgroup id: its cgroup v2 cgroup, `task->cgroups->dfl_cgrp`, or, when the perf_event controller is mounted in a cgroup v1 hierarchy, as the loader finds in `/proc/mounts`, its cgroup there, `task->cgroups->subsys[perf_event_cgrp_id]->cgroup`. Which controllers the kernel is built with sets that index, so the program reads it with `bpf.CoreEnumValue[bpfCoreCgroupSubsysID]("perf_event_cgrp_id")`, which the loader relocates to the running kernel's value.

With `-p`, `on_newtask` adds each process the recorded process forks to `taskFilter`, so the children are recorded too. The loader sets the filter and threshold variables before load, and `enabled` once the programs are attached, through the variables `tinybpf generate` emits.

## Differences from the C version

- The command reports samples and totals itself, with the number of user frames, instead of writing them to `perf.data` for `perf report`; it has no CPU or cgroup filter flags, though the program keeps both filters.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of perf's off_cpu.bpf.c: the BPF program is licensed BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
