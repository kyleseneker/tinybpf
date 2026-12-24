# sched_ext

Makes a sched_ext scheduler the system's scheduler until interrupted. The scheduler sets only its name, so the kernel's default operations schedule every task. A port of [sched_ext](https://github.com/cilium/ebpf/tree/main/examples/sched_ext) from cilium/ebpf's examples, and tinybpf's first struct_ops example.

```mermaid
graph LR
    subgraph Object
        A["minimalSched<br>struct sched_ext_ops<br>name = minimal"]
    end
    subgraph Kernel
        B["struct_ops map"] --> C["sched_ext<br>default operations"]
    end
    subgraph Userspace
        D["sched_ext<br>loads and links the map"]
    end
    A --> D --> B
```

**Concepts:** a struct_ops map, declared with `bpf.StructOps` and attached through a BPF link; a Go struct named after the kernel's (`bpfCoreSchedExtOps` for `struct sched_ext_ops`), whose members the loader copies into the kernel's struct by name; an object with no programs

## Prerequisites

- Linux 6.12+ with sched_ext (`CONFIG_SCHED_CLASS_EXT=y`)
- Root
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Run this in a test VM without another active sched_ext scheduler. Check
`cat /sys/kernel/sched_ext/state` first. The expected starting state is `disabled`.
Attaching changes scheduling for the whole guest.

```bash
make build
go build -o build/ ./cmd/...
sudo build/sched_ext
```

In a second terminal, check the active scheduler.

```bash
cat /sys/kernel/sched_ext/state /sys/kernel/sched_ext/root/ops
```

```
enabled
minimal
```

Interrupting the command closes the link, and the kernel's default scheduler takes over again.

`scripts/smoke.sh` (run in CI) checks that the kernel reports the scheduler enabled, with its name, while the command runs, and disabled after.

## How it works

In C, a struct_ops map is a variable of the kernel's struct type in the `.struct_ops.link` section. In Go, `minimalSched` is a package-level variable of `bpfCoreSchedExtOps`, which, like the structs tinybpf relocates with CO-RE, takes its kernel name from its Go name. The program's `main` passes its address to `bpf.StructOps`, which declares it a struct_ops map. TinyGo keeps a variable only if code takes its address, and tinybpf removes `main` and the call, and places the variable in `.struct_ops.link`.

cilium/ebpf loads the variable as a struct_ops map: it finds `struct sched_ext_ops` in the kernel's BTF, copies each member of the Go struct into the kernel's by name, here only `name`, and creates the map. `link.AttachStructOps` registers the scheduler; sched_ext's defaults handle every operation the struct leaves unset.

## Differences from the C version

- The command takes the object's path with `--object`.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of cilium/ebpf's sched_ext, licensed MIT; see [LICENSE](LICENSE). The scripts are MIT, like the rest of tinybpf.
