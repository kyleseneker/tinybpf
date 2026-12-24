# tinybpf

Write [eBPF](https://ebpf.io/) programs in Go, compile them with TinyGo and run them in the Linux kernel. tinybpf
builds a standard BPF object that [cilium/ebpf](https://github.com/cilium/ebpf),
[libbpf](https://github.com/libbpf/libbpf) and [bpftool](https://github.com/libbpf/bpftool) can load, then generates a
typed Go loader from it.

tinybpf is experimental, and any minor release can change the CLI, config, Go API or generated code. See the
[support policy](support-matrix.md#support-policy) for details.

These pages follow the `main` branch. The [changelog](https://github.com/kyleseneker/tinybpf/blob/main/CHANGELOG.md)
lists what isn't in a release yet.

## Getting started

[Install the toolchain](getting-started.md), then create a project with tinybpf as a Go tool:

```bash
mkdir my_probe && cd my_probe
go mod init my_probe
go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf@latest
go tool tinybpf init my_probe
```

Build the program and its loader, then run it. Loading a program needs Linux and root:

```bash
make build
make generate
go mod tidy
go build -o my_probe .
sudo ./my_probe
```

The [tutorial](tutorial.md) goes on to write a program and its loader. For complete programs, see the
[examples](https://github.com/kyleseneker/tinybpf#examples).

## Documentation

| Page | What it covers |
| --- | --- |
| [Toolchain install](getting-started.md) | Installing Go, TinyGo and LLVM, and editor setup |
| [Tutorial](tutorial.md) | A program and its loader, from `init` to running it, and a verifier rejection |
| [Writing Go for eBPF](writing-go-for-ebpf.md) | The Go a program can use, maps, helpers, CO-RE and kfuncs, with the C each replaces |
| [Debugging verifier rejections](verifier-debugging.md) | The verifier's log, from a rejection to the Go line |
| [Troubleshooting](troubleshooting.md) | Setup issues and build errors |
| [CLI reference](cli-reference.md) | Every command, flag and default |
| [Config reference](config-reference.md) | `tinybpf.json` schema and merge rules |
| [Support matrix](support-matrix.md) | Tested toolchain versions, platforms and kernels |
| [Architecture](architecture.md) | How a build works, stage by stage |
| [Project layout](project-layout.md) | A map of the packages |
