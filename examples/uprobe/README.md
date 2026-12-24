# uprobe

Traces calls to two of the command's own Go functions: uprobes print the arguments of each `uprobedAdd` and `uprobedSub` call, and uprobes on their return instructions print the results. A port of [uprobe](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/uprobe.bpf.c) from libbpf-bootstrap.

```mermaid
graph LR
    subgraph Userspace
        A["uprobedAdd / uprobedSub<br>(Go functions)"]
        E["cat trace_pipe"]
    end
    subgraph Kernel
        A -- "entry" --> B["uprobe_add / uprobe_sub"]
        A -- "each RET" --> C["uretprobe_add / uretprobe_sub"]
        B --> D["trace_pipe"]
        C --> D
    end
    D --> E
```

**Concepts:** uprobes on Go functions, arguments and results under Go's register ABI, return probes at each return instruction instead of uretprobes, attaching to one process or every process running an executable, `bpf_printk`-style output

## Prerequisites

- Linux 5.10+
- amd64 or arm64
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

The command probes its own Go functions and calls them once per second. No second workload is needed.
Keep the binary's symbols intact so the loader can find the functions. Read the trace pipe in a second
terminal and compare each entry with its return value.

```bash
make build
go build -o build/ ./cmd/...
sudo build/uprobe
```

In a second terminal, read the trace pipe.

```bash
sudo cat /sys/kernel/tracing/trace_pipe
```

```
          uprobe-4242    [001] ...11  1802.411353: bpf_trace_printk: uprobed_add ENTRY: a = 2, b = 3
          uprobe-4242    [001] ...11  1802.411360: bpf_trace_printk: uprobed_add EXIT: return = 5
          uprobe-4242    [001] ...11  1802.411366: bpf_trace_printk: uprobed_sub ENTRY: a = 4, b = 2
          uprobe-4242    [001] ...11  1802.411371: bpf_trace_printk: uprobed_sub EXIT: return = 2
```

`scripts/smoke.sh` (run in CI) checks the reported arguments and results of known calls and that the traced process survives its return probes.

## How it works

The command calls `uprobedAdd(i, i+1)` and `uprobedSub(i*i, i)` once a second; `//go:noinline` keeps a call to probe. The loader attaches `uprobe_add` and `uprobe_sub` to the functions' symbols, `main.uprobedAdd` and `main.uprobedSub`, in `/proc/self/exe`.

The probed functions are Go, so their arguments follow Go's register ABI rather than C's: on amd64 the first two integer arguments are in RAX and RBX, not RDI and RSI; on arm64 they are in X0 and X1, as in C. The programs read them with `bpf.PtRegs`'s `GoArg1`, `GoArg2`, and `GoResult`, which pick those registers for the architecture being built for.

A uretprobe replaces the return address on the stack with a kernel trampoline. Go's runtime walks goroutine stacks to collect garbage, grow stacks, and print tracebacks, and it fails on a return address it does not know ([golang/go#22008](https://github.com/golang/go/issues/22008)), so uretprobes on Go functions can crash the program. Instead, the loader decodes each function's machine code in the executable, finds its return instructions, and attaches `uretprobe_add` or `uretprobe_sub` as a uprobe at each one, where the result is in RAX or X0.

As in the C version, the `uprobedAdd` entry probe fires only in this process, and the other probes in every process running this executable.

## Differences from the C version

- The probed functions are Go functions, so the programs read Go's argument and result registers, and the return probes are uprobes on the return instructions rather than uretprobes.
- The command attaches every probe itself; cilium/ebpf has no equivalent of libbpf's auto-attach from section names such as `uprobe//proc/self/exe:uprobed_sub`, so all four sections are `uprobe`.
- `bpf.Printk` takes up to three arguments, and its format strings end in `\x00`.
- The command prints the tracefs path `/sys/kernel/tracing/trace_pipe` rather than the debugfs path, which needs debugfs mounted.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's uprobe: the BPF program is licensed BSD-3-Clause and the command's probed functions and loop BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
