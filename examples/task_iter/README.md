# task_iter

Prints the pid, name, kernel stack depth, and state of every task, from an iterator program the kernel runs for each one. A port of [task_iter](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/task_iter.bpf.c) from libbpf-bootstrap.

```mermaid
graph LR
    subgraph Kernel
        A["task iterator"] -->|"each task"| B["iter/task<br>get_tasks"]
        B --> C["bpf_get_task_stack"]
        B --> D["bpf_seq_write"]
        D --> E["iterator file"]
    end
    subgraph Userspace
        F["task_iter<br>reads the file"] -->|"read()"| A
        E -->|"struct task_info"| F
    end
```

**Concepts:** an iterator program and its context, `struct bpf_iter__task`; writing records to the file user space reads; a task's kernel stack; CO-RE flavors of a renamed field; a per-CPU array as a buffer larger than the stack; a variable the loader sets

## Prerequisites

- Linux 5.10+ with BTF (`CONFIG_DEBUG_INFO_BTF=y`)
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

The command lists tasks once and exits. To filter the output to the current shell's process, use
`sudo build/task_iter "$$"` after building. A multithreaded process can have several rows.

```bash
make build
go build -o build/ ./cmd/...
sudo build/task_iter
```

Without a PID filter, the output includes both userspace tasks and kernel threads.

```
Task Info. Pid: 1. Process Name: systemd. Kernel Stack Len: 9. State: INTERRUPTIBLE
Task Info. Pid: 2. Process Name: kthreadd. Kernel Stack Len: 3. State: INTERRUPTIBLE
Task Info. Pid: 4242. Process Name: sleep. Kernel Stack Len: 8. State: INTERRUPTIBLE
```

`scripts/smoke.sh` (run in CI) starts a `sleep` and checks its line, among every task's and alone, and `kthreadd`'s.

## How it works

The command attaches `get_tasks` to the kernel's task iterator and opens a file from the link. Each `read()` of the file makes the kernel run the program for the next tasks, until the file's buffer is full.

The program's context has the file, `ctx.Meta.Seq`, and the task, `ctx.Task`, which is nil in a last call after every task. It reads the task's fields directly, since the verifier knows the pointer's type, fills in a record in a per-CPU array, as the record is larger than a program's stack, and writes it to the file with `bpf_seq_write`. The command reads one record after another until the end of the file.

Linux 5.14 renamed `task_struct`'s `state` to `__state`. The program declares a flavor of the struct for each and reads the field the kernel has.

## Differences from the C version

- The program skips the tasks of other processes itself, by a variable the loader sets. The C version gives the kernel the pid to iterate over, `linfo.task.pid`, which cilium/ebpf's `link.AttachIter` has no option for.
- `TASK_FREEZABLE`, which most sleeping tasks have beside their state since Linux 6.1, is left out of the state printed. The C version prints `<unknown>` for such a task.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's task_iter, licensed BSD-3-Clause and BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
