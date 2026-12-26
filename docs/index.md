# tinybpf

Write [eBPF](https://ebpf.io/) programs in Go and run them in the Linux kernel. tinybpf compiles a Go package
into a BPF object and can generate the Go code that loads it. Use the same types on both sides of a map, pass
settings to the kernel program before loading it, and receive events in an ordinary Go command.

## Getting Started

| Task | Guide |
|------|-------|
| Check the tools and build your first probe | [Toolchain Install](getting-started.md) |
| Count successful execs, read a map, and diagnose a rejected program | [Tutorial](tutorial.md) |
| Port a C program or check which Go features work | [Writing Go for eBPF](writing-go-for-ebpf.md) |
| Find a complete example for a particular hook | [Examples](https://github.com/kyleseneker/tinybpf#examples) |

These docs follow [main](https://github.com/kyleseneker/tinybpf). The quick start and tutorial use a tagged
release. [Choose a version](getting-started.md#choosing-a-version) before using features from the
[unreleased changes](https://github.com/kyleseneker/tinybpf/blob/main/CHANGELOG.md#unreleased).

## How a Build Works

```mermaid
flowchart LR
    Source["Go package"] -->|tinybpf build| Object["BPF object"]
    Object -->|tinybpf generate| Loader["Go loader"]
    Loader -->|Load| Program["Verified program"]
    Program -->|Attach| Hook["Kernel hook"]
```

1. **Build** on Linux or macOS. TinyGo and LLVM produce a BPF ELF file with program instructions, map definitions,
   and type information (BTF). `tinybpf verify` repeats the build's offline checks.
2. **Generate** a loader if you want named Go fields for programs, maps, and variables. The object also works with
   [cilium/ebpf](https://github.com/cilium/ebpf), [libbpf](https://github.com/libbpf/libbpf), and
   [bpftool](https://github.com/libbpf/bpftool) directly.
3. **Load and attach** on Linux. The kernel verifier checks the instructions at load time. Your command attaches
   the loaded program to a hook, such as a tracepoint, and keeps the link open while it reads results.

## Documentation

| Topic | What You'll Find |
|-------|------------------|
| [Writing Go for eBPF](writing-go-for-ebpf.md) | Maps, helpers, program arguments, loops, CO-RE, and kfuncs |
| [Generated Loaders](cli-reference.md#using-the-loader) | Embedded objects, loading from a path, and configuring a collection |
| [Testing Programs](testing.md) | Run a program on a made-up packet in a Go test, or attach it and cause its event |
| [Debugging Verifier Rejections](verifier-debugging.md) | Get the full log and trace a failing instruction to Go |
| [Troubleshooting](troubleshooting.md) | Isolate setup, build, load, and attachment failures |
| [CLI Reference](cli-reference.md) | Commands, flags, and defaults |
| [Config Reference](config-reference.md) | `tinybpf.json`, precedence, and building from Go |
| [Support Matrix](support-matrix.md) | Tested toolchains, platforms, kernels, and program sections |
| [Architecture](architecture.md) | IR transformations, BTF, and the build cache |
| [Project Layout](project-layout.md) | Where to find implementation, tests, and examples |

tinybpf is experimental. Minor releases can change the CLI, config, Go API, and generated code.
See the [support policy](support-matrix.md#support-policy).
