<p align="center">
  <img src="docs/assets/logo.svg" height="160" alt="">
</p>

<h1 align="center">tinybpf</h1>

<p align="center">
  Write eBPF programs in Go. Compile with TinyGo. Run in the Linux kernel.
</p>

<p align="center">
  <a href="https://github.com/kyleseneker/tinybpf/actions/workflows/ci.yml"><img src="https://github.com/kyleseneker/tinybpf/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/kyleseneker/tinybpf/releases"><img src="https://img.shields.io/github/v/release/kyleseneker/tinybpf" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/kyleseneker/tinybpf" alt="License"></a>
</p>

<p align="center">
  <a href="https://kyle.seneker.io/tinybpf/">Documentation</a> ·
  <a href="docs/tutorial.md">Tutorial</a> ·
  <a href="#examples">Examples</a> ·
  <a href="docs/cli-reference.md">CLI Reference</a>
</p>

---

> **Status:** Experimental (0.x), with one maintainer. Minor releases can change the CLI, config, Go API, and generated code. Pin your version and check the [changelog](CHANGELOG.md) when upgrading.

## Why tinybpf?

Write the [eBPF](https://ebpf.io/) program and the command that runs it in Go. The kernel side uses a
[subset of Go](docs/writing-go-for-ebpf.md#the-go-a-program-can-use) with typed BPF maps, kernel helpers, and
CO-RE field reads. The command is an ordinary Go program that uses [cilium/ebpf](https://github.com/cilium/ebpf)
to load the object, attach to a hook, and read the results.

```mermaid
graph LR
    A["Go source"] --> B["TinyGo"]
    B --> C["LLVM IR"]
    C --> D["tinybpf"]
    D --> E["bpf.o"]
    E --> F["tinybpf generate"]
    F --> G["typed Go loader"]
```

`tinybpf build` turns TinyGo's LLVM IR into a standard BPF ELF object. Use it directly with
[libbpf](https://github.com/libbpf/libbpf), [bpftool](https://github.com/libbpf/bpftool), or cilium/ebpf.
`tinybpf generate` reads that same object and writes a Go loader with named fields for programs, maps, and variables.

## Quick Start

[Install Go, TinyGo, and LLVM](docs/getting-started.md) first. On Linux, create a project that traces calls to
`execve`. The CLI and the kernel-side `bpf` package come from the same Go module.

```bash
mkdir my_probe && cd my_probe
go mod init my_probe
go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf@v0.14.0
go tool tinybpf doctor
go tool tinybpf init my_probe
make generate
go mod tidy
go build -o my_probe .
sudo ./my_probe
```

Run `/bin/true` in another terminal. The command prints the process ID of each caller, including other processes
on the machine. Press Ctrl+C to detach.

```text
tracing execs; press Ctrl+C to stop
exec by pid 48213
```

`make generate` builds `build/my_probe.bpf.o` and generates `my_probe_bpf.go`. The loader embeds the object, so
you can copy just the binary to another compatible Linux machine. On macOS, follow the
[cross-compilation steps](docs/getting-started.md#cross-compiling-for-linux).

### Prerequisites

The [support matrix](docs/support-matrix.md) lists the tested Go, TinyGo, and LLVM versions. A build needs no
kernel headers or root access. Running this example requires a Linux kernel with BPF ring buffers and the
`syscalls/sys_enter_execve` tracepoint, plus permission to load and attach BPF programs.

### How the Probe Works

`init` writes this entry point in `bpf/my_probe.go`. The upper 32 bits of `GetCurrentPidTgid` hold the process ID.
The program sends four bytes to the ring buffer on each syscall entry, even if the exec later fails.

```go
var events = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 1 << 24}

//export my_probe
func my_probe(ctx unsafe.Pointer) int32 {
	pid := uint32(bpf.GetCurrentPidTgid() >> 32)
	bpf.RingbufOutput(unsafe.Pointer(&events), unsafe.Pointer(&pid), 4, 0)
	return 0
}
```

In `main.go`, `Load` creates the map and loads the program. The command attaches `objs.MyProbe` with
`link.Tracepoint` and reads `objs.Events` with `ringbuf.NewReader`. The
[tutorial](docs/tutorial.md) changes the hook to count successful execs by name and shows how to diagnose a
verifier rejection.

## Examples

These examples use the CLI and `bpf` package from the same checkout. Many are ports of
[libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap), [libbpf-tools](https://github.com/iovisor/bcc/tree/master/libbpf-tools),
[cilium/ebpf](https://github.com/cilium/ebpf/tree/main/examples), or
[OpenTelemetry eBPF Instrumentation](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation).
The port READMEs link to their sources and explain the differences. For projects outside this checkout, see
[Choosing a Version](docs/getting-started.md#choosing-a-version).

### Tracing and Observability

| Example | Hook type | What it demonstrates |
|---------|-----------|---------------------|
| [minimal](examples/minimal/) | Tracepoint | Set a PID filter before loading and print the caller's writes to tracefs |
| [kprobe](examples/kprobe/) | Kprobe and kretprobe | Read the filename and return code of an unlink operation from function probes |
| [uprobe](examples/uprobe/) | Uprobe | Read arguments and results of Go functions using Go's register ABI |
| [fentry](examples/fentry/) | Fentry and fexit | Trace the same unlink operation with typed arguments and CO-RE |
| [bootstrap](examples/bootstrap/) | Scheduler tracepoints | Pair exec and exit events to measure process lifetimes with a ring buffer |
| [execsnoop](examples/execsnoop/) | Syscall tracepoints | Keep per-process state across syscall entry and exit to report arguments and errors |
| [bindsnoop](examples/bindsnoop/) | Kprobes | Trace socket binds, read kernel bitfields, and filter by port or cgroup |
| [fsdist](examples/fsdist/) | Fentry or kprobes | Choose hooks at load time and build latency histograms for a filesystem |
| [attach-types](examples/attach-types/) | Six tracing hooks | Compare the same exec across six hooks and inspect each verifier log |
| [profile](examples/profile/) | Perf events | Sample user and kernel stacks on each CPU and resolve symbols |
| [off_cpu](examples/off_cpu/) | BTF tracepoints | Measure time off CPU with task storage, perf buffers, and stack traces |
| [task_iter](examples/task_iter/) | Task iterator | Read task state and kernel stack depth through an iterator file |
| [traceparent](examples/traceparent/) | Kprobes | Find an HTTP trace ID across receives using a closure with `bpf.Loop` |

### Networking and Policy

| Example | Hook type | What it demonstrates |
|---------|-----------|---------------------|
| [cgroup_skb](examples/cgroup_skb/) | Cgroup SKB | Count egress packets at the cgroup v2 root using a shared atomic counter |
| [xdp](examples/xdp/) | XDP | Parse packet headers and count source IPv4 addresses in an LRU map |
| [sockfilter](examples/sockfilter/) | Socket filter | Read packet metadata through a raw socket and ring buffer |
| [tc](examples/tc/) | TC | Inspect IPv4 packets on loopback ingress with a clsact filter |
| [flows](examples/flows/) | TC ingress and egress | Aggregate flow statistics and read them under a spin lock |
| [rdns](examples/rdns/) | XDP | Parse DNS responses with tail calls and a per-CPU scratch buffer |

### Security

| Example | Hook type | What it demonstrates |
|---------|-----------|---------------------|
| [lsm](examples/lsm/) | BPF LSM | Choose a compatible hook signature at load time and deny `bpf()` system-wide |

### Scheduling

| Example | Hook type | What it demonstrates |
|---------|-----------|---------------------|
| [sched_ext](examples/sched_ext/) | struct_ops | Register a scheduler that uses the kernel's default operations |
| [sched_ext_counter](examples/sched_ext_counter/) | struct_ops | Implement the scheduler's `running` callback and count invocations |

### Kfuncs

| Example | Hook type | What it demonstrates |
|---------|-----------|---------------------|
| [kfunc-task](examples/kfunc-task/) | Fentry | Acquire and release a task reference through BTF-resolved kfuncs |

### Running an Example

From the repository root, try the smallest tracepoint example on Linux. The checked-in loader reads the object
from disk, so run it from the example directory and keep the object in `build/`.

```bash
cd examples/minimal
make build
go build -o build/ ./cmd/...
sudo build/minimal
```

Read `/sys/kernel/tracing/trace_pipe` in another terminal as described in [minimal](examples/minimal/).
Use a test VM for the LSM and scheduler examples. They affect the whole system while attached.

## Library Usage

Call [`tinybpf.Build`](https://pkg.go.dev/github.com/kyleseneker/tinybpf#Build) from a build tool. For the
`my_probe` project above, pass the package and section explicitly.

```go
result, err := tinybpf.Build(context.Background(), tinybpf.Config{
	Package:  "./bpf",
	Output:   "build/my_probe.bpf.o",
	Programs: map[string]string{"my_probe": "tracepoint/syscalls/sys_enter_execve"},
})
if err != nil {
	return err
}
fmt.Println(result.Output, result.Programs, result.Maps)
```

To reuse `tinybpf.json`, [load the config](docs/config-reference.md#building-from-go) and set `Package` before calling
`Build`.

## How It Compares

If you already use cilium/ebpf with [bpf2go](https://pkg.go.dev/github.com/cilium/ebpf/cmd/bpf2go), the
userspace APIs for links, maps, and readers carry over. bpf2go compiles C with Clang. tinybpf compiles Go with
TinyGo and LLVM. See [C to Go](docs/writing-go-for-ebpf.md#c-to-go) for equivalents of common libbpf patterns
and [language limits](docs/writing-go-for-ebpf.md#unsupported) before porting a program.

## Documentation

| Document | Description |
|----------|-------------|
| [Toolchain Install](docs/getting-started.md) | Check the tools and build your first probe |
| [Tutorial](docs/tutorial.md) | Count successful execs, read a map, and diagnose a rejected program |
| [Writing Go for eBPF](docs/writing-go-for-ebpf.md) | Maps, helpers, program arguments, loops, CO-RE, and kfuncs |
| [Testing Programs](docs/testing.md) | Run a program on a made-up packet in a Go test, or attach it and cause its event |
| [Debugging Verifier Rejections](docs/verifier-debugging.md) | Get the full log and trace a failing instruction to Go |
| [Troubleshooting](docs/troubleshooting.md) | Isolate setup, build, load, and attachment failures |
| [CLI Reference](docs/cli-reference.md) | Commands, flags, and defaults |
| [Config Reference](docs/config-reference.md) | `tinybpf.json`, precedence, and building from Go |
| [Support Matrix](docs/support-matrix.md) | Tested toolchains, platforms, kernels, and program sections |
| [Architecture](docs/architecture.md) | IR transformations, BTF, and the build cache |
| [Project Layout](docs/project-layout.md) | Where to find implementation, tests, and examples |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[code of conduct](CODE_OF_CONDUCT.md). Report security issues as described in
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Individual example ports include their upstream licenses.
