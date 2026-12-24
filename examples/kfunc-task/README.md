# kfunc-task

Trace `do_sys_openat2` with an fentry program that looks up the caller's task by process ID. It sends
`{pid, found}` to a ring buffer and releases every task reference it acquires.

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

Kfuncs are kernel functions exposed to BPF programs. The loader resolves them by name and prototype
against kernel BTF. The kernel decides which kfuncs each kind of BPF program can call.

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

The program reports the lookup result and releases the task before sending the record. A full ring
buffer therefore cannot leave an outstanding reference.

## Prerequisites

- Linux with BTF, fentry support on `do_sys_openat2`, and the `bpf_task_from_pid` and `bpf_task_release` kfuncs
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

```bash
make build
go build -o build/ ./cmd/...
sudo build/kfunc-task
```

Run this in another terminal. Printing the shell's PID before `exec` lets you match the process to the event.

```bash
sh -c 'echo "pid=$$"; exec cat /etc/hostname'
```

Look for the same PID in the command's output.

```
2026-04-16T12:34:56Z pid=1234 task_found=1
```

`task_found=1` means the lookup returned a task reference. A zero means the lookup returned nil.
The record does not identify the reason.

`scripts/smoke.sh` (run in CI) opens a file from a known pid and checks that the program found that pid's task, or, on a kernel without `bpf_task_from_pid`, that loading the program fails for it.

## Troubleshooting

| Symptom | Resolution |
|---------|------------|
| `kfunc "bpf_task_from_pid": not supported` | Check [target BTF and kfunc availability](../../docs/troubleshooting.md#a-kfunc-fails-to-load). |
| `permission denied` at load | Check for a [verifier log](../../docs/verifier-debugging.md#get-the-log) before changing permissions. |
| Verifier rejects `reference not released` | The program must call `bpf_task_release` on every non-NULL return. The source does this; regressions here will be caught by the verifier. |
| Attach failure on `do_sys_openat2` | Check the kernel's BTF for the target function. Changing the hook requires a compatible signature and a rebuilt object. |

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.
