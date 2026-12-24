# profile

Samples every CPU at a fixed frequency and prints the kernel and user stacks of whatever was running, symbolized. A port of [profile](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/profile.bpf.c) from libbpf-bootstrap, the core of a sampling profiler.

```mermaid
graph LR
    subgraph Kernel
        A["perf event per CPU<br>(cycles or cpu-clock)"] --> B["profile<br>bpf_get_stack × 2"]
        B --> C["Ring buffer"]
    end
    subgraph Userspace
        C --> D["profile<br>symbolizes + prints"]
    end
```

**Concepts:** a `perf_event` program attached to a sampling perf event on each CPU, kernel and user stacks with `bpf_get_stack` written straight into a ring buffer record too large for the BPF stack, symbolization from `/proc/kallsyms` and ELF symbol tables and DWARF data, with inlined functions

## Prerequisites

- Linux 5.10+ (ring buffer)
- Root or `CAP_BPF` + `CAP_PERFMON` (and root to read real addresses from `/proc/kallsyms`)
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

The command below uses software sampling. In another terminal, run `build/burn -for 5s` from the same directory.
This example workload uses one CPU for five seconds. Look for `main.burnCPU` in a sampled userspace stack.

```bash
make build
go build -o build/ ./cmd/...
sudo build/profile -f 99 --sw-event
```

| Arguments for `build/profile` | Effect |
|---|---|
| No flags | Sample CPU cycles once per second per CPU |
| `-f 99 --sw-event` | Sample a software clock 99 times per second per CPU, useful in VMs |

```
COMM: burn (pid=7504) @ CPU 3
No Kernel Stack
Userspace:
00000000004aa319: main.burnCPU @ 0x4aa2c0+0x59 .../examples/profile/cmd/burn/main.go:23
00000000004aa265: main.main @ 0x4aa1c0+0xa5 .../examples/profile/cmd/burn/main.go:13
0000000000449fb5: runtime.main @ 0x449ce0+0x2d5 .../src/runtime/proc.go:290
0000000000480c21: runtime.goexit.abi0 @ 0x480c20+0x1 .../src/runtime/asm_amd64.s:1771

COMM: swapper/0 (pid=0) @ CPU 0
Kernel:
ffffffff892cfb1b: pv_native_safe_halt @ 0xffffffff892cfb10+0xb
ffffffff892d2129: arch_cpu_idle @ 0xffffffff892d2120+0x9
ffffffff892d23d3: default_idle_call @ 0xffffffff892d23a0+0x33
ffffffff880210f7: cpuidle_idle_call @ 0xffffffff88020fe0+0x117
ffffffff88021280: do_idle @ 0xffffffff880211f0+0x90
...
```

`scripts/smoke.sh` (run in CI) profiles a Go program that spins in a known function and checks that the function appears, symbolized, in its sampled user stack, and that kernel stacks are symbolized.

## How it works

The command opens a perf event on every online CPU that fires `-f` times a second, counting CPU cycles or, with `--sw-event`, the cpu-clock software event, for machines such as VMs without a hardware PMU. The loader attaches `profile` to each event through a BPF link on kernels that support one (5.15+) and the `PERF_EVENT_IOC_SET_BPF` ioctl otherwise, as libbpf does.

On each sample, `profile` reserves a ring buffer record for the pid, CPU, `comm`, and the two stacks, 2 KB in all, far over the 512-byte BPF stack, and has `bpf_get_stack` write the kernel stack and then, with `BPF_F_USER_STACK`, the user stack directly into it. A sample that interrupts user code has no kernel stack.

The command resolves kernel addresses against `/proc/kallsyms`, and user addresses by finding the file mapped at each address in `/proc/<pid>/maps`, translating the address to that ELF file's virtual address, and looking it up in the file's symbol tables, with the source line and any inlined functions from its DWARF data when it has some: the line table gives the innermost line, and each inlined subroutine entry the line its caller called it from. Every frame after the first is a return address, just past its call, so it is looked up at the address minus one to name the line of the call.

## Differences from the C version

- Symbolization is written in Go rather than done with blazesym, a Rust library a Go program cannot link without cgo. It reports the same function names, source lines, and inlined functions.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's profile: the BPF program is licensed BSD-3-Clause, and the event layout, flags, perf event setup, and output format BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
