# tinybpf

Write [eBPF](https://ebpf.io/) programs in Go, compile them with TinyGo and run them in the Linux kernel. tinybpf
builds a standard BPF object that [cilium/ebpf](https://github.com/cilium/ebpf),
[libbpf](https://github.com/libbpf/libbpf) and [bpftool](https://github.com/libbpf/bpftool) can load, then generates a
typed Go loader from it.

## Getting Started

| Task | Guide |
|------|-------|
| Install Go, TinyGo and LLVM | [Toolchain Install](getting-started.md) |
| Write a program and its loader, then run them | [Tutorial](tutorial.md) |
| Start from a complete program | [Examples](https://github.com/kyleseneker/tinybpf#examples) |

## How a Build Works

`tinybpf build` compiles a Go package with TinyGo and turns the result into a BPF object. `tinybpf generate` reads the
object and writes a Go loader with a field for each program and map. You can build on macOS, but loading a program
needs Linux and root.

```mermaid
flowchart LR
    Source["Go source"] -->|TinyGo| IR["LLVM IR"]
    IR -->|tinybpf build| Object["BPF object"]
    Object -->|tinybpf generate| Loader["Go loader"]
    Loader -->|loads into| Kernel["Linux kernel"]
```

[Architecture](architecture.md) covers each stage.

## Documentation

| Topic | What You'll Find |
|-------|------------------|
| [Writing Go for eBPF](writing-go-for-ebpf.md) | The Go a program can use, maps, helpers, CO-RE and kfuncs, with the C each replaces |
| [Debugging Verifier Rejections](verifier-debugging.md) | The verifier's log, from a rejection to the Go line |
| [Troubleshooting](troubleshooting.md) | Setup issues and build errors |
| [CLI Reference](cli-reference.md) | Every command, flag and default |
| [Config Reference](config-reference.md) | `tinybpf.json` schema and merge rules |
| [Support Matrix](support-matrix.md) | Tested toolchain versions, platforms and kernels |
| [Architecture](architecture.md) | How a build works, stage by stage |
| [Project Layout](project-layout.md) | A map of the packages |

These docs follow [main](https://github.com/kyleseneker/tinybpf). tinybpf is experimental, and any minor release can
change the CLI, config, Go API or generated code. Check the
[changelog](https://github.com/kyleseneker/tinybpf/blob/main/CHANGELOG.md) for what your version has, and the
[support policy](support-matrix.md#support-policy) for what's supported.
