# kfunc-task

Demonstrates calling a pair of BPF **kfuncs** -- `bpf_task_from_pid` and `bpf_task_release` -- from a Go-authored fentry probe. The program hooks `do_sys_openat2`, looks up the calling task by its PID via the kernel kfunc, and emits `{pid, found}` events to userspace over a ring buffer.

```mermaid
graph LR
    subgraph Kernel
        A["do_sys_openat2<br>fentry"] --> B["eBPF probe"]
        B --> K1["bpf_task_from_pid<br>kfunc"]
        K1 --> K2["bpf_task_release<br>kfunc"]
        B --> C["Ring buffer"]
    end
    subgraph Userspace
        C --> D["Tracer<br>reads + logs events"]
    end
```

**Concepts:** kfuncs, BTF-based resolution, acquire/release reference semantics, ring buffer

## What is a kfunc?

Kfuncs are kernel functions exposed to BPF programs and resolved by the loader via kernel BTF rather than the fixed helper-ID table. They extend BPF beyond the ~211 numbered helpers and are the standard way modern kernel features (cgroup, task, dynptr, iterators, ...) are surfaced to BPF.

In tinybpf, a kfunc is a Go function declared without a body, named `bpfKfunc` plus the kfunc's name, with the types of the kernel's prototype:

```go
type bpfCoreTaskStruct struct{}

func bpfKfuncBpfTaskFromPid(pid int32) *bpfCoreTaskStruct
func bpfKfuncBpfTaskRelease(task *bpfCoreTaskStruct)
```

The build keeps the declaration as an extern (instead of rewriting it to a helper ID), strips the trailing TinyGo context pointer from the call, and gives it its Go declaration's prototype, as clang gives a C one. The BPF loader (`cilium/ebpf` in this example) then matches the prototype against kernel BTF at load time: `struct task_struct *` is `*bpfCoreTaskStruct`, a pointer to a struct, where `unsafe.Pointer` would be `void *`, which it refuses.

See [Writing Go for eBPF: kfuncs](../../docs/writing-go-for-ebpf.md#kfuncs) for details.

## Why these two kfuncs?

- `bpf_task_from_pid(pid) -> struct task_struct *` is a well-documented, `KF_ACQUIRE`-tagged kfunc that returns a referenced pointer or NULL.
- `bpf_task_release(task)` releases that reference. The verifier rejects programs that leak it.

This pair is the simplest credible kfunc use-case: one acquire, one release, no iteration, no intermediate state.

## Prerequisites

- Linux with BTF support and kernel **6.2+** (where `bpf_task_from_pid` became available; check `bpftool btf dump file /sys/kernel/btf/vmlinux format c | grep bpf_task_from_pid`)
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

```bash
make build
go build -o build/ ./cmd/...
sudo build/kfunc-task
```

Trigger file opens in another terminal:

```bash
cat /etc/hostname
```

Expected output:

```
2026-04-16T12:34:56Z pid=1234 task_found=1
```

`task_found=1` means the kfunc successfully resolved the current PID to a task struct. `task_found=0` would indicate the PID had already exited by the time the probe ran -- rare but possible under races.

`scripts/smoke.sh` (run in CI) opens a file from a known pid and checks that the program found that pid's task, or, on a kernel without `bpf_task_from_pid`, that loading the program fails for it.

## Troubleshooting

| Symptom | Resolution |
|---------|------------|
| `kfunc "bpf_task_from_pid": not supported` | The kernel is older than 6.2, or lacks the kfunc. Check `bpftool btf dump file /sys/kernel/btf/vmlinux format c \| grep bpf_task_from_pid` |
| `permission denied` at load | Run as root or grant `CAP_BPF` + `CAP_PERFMON` |
| Verifier rejects `reference not released` | The program must call `bpf_task_release` on every non-NULL return. The source does this; regressions here will be caught by the verifier. |
| Attach failure on `do_sys_openat2` | Different kernels expose different openat symbols. Check `ls /sys/kernel/tracing/events/syscalls/` or switch to `fentry/__x64_sys_openat`. |

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.
