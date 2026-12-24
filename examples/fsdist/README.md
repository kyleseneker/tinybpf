# fsdist

Summarizes the latency of a file system's reads, writes, opens, fsyncs, and getattrs as power-of-two histograms. A port of [fsdist](https://github.com/iovisor/bcc/blob/master/libbpf-tools/fsdist.bpf.c) from BCC's libbpf-tools.

```mermaid
graph LR
    subgraph Kernel
        A["file system's functions<br>fentry or kprobe"] --> B["starts hash map<br>(entry time per thread)"]
        C["file system's functions<br>fexit or kretprobe"] --> B
        C --> D["hists<br>(global array)"]
    end
    subgraph Userspace
        D --> E["fsdist<br>reads, clears + prints"]
    end
```

**Concepts:** one object for every kernel: fentry and fexit pairs where the kernel can attach them and kprobe and kretprobe pairs where it cannot, chosen at load; attach targets set at load; programs dropped before load; histograms in a global array with atomic adds, read and cleared from userspace; `.rodata` options set before load

## Prerequisites

- Linux with kprobe support; fentry and fexit need BTF (`CONFIG_DEBUG_INFO_BTF=y`, and `CONFIG_DEBUG_INFO_BTF_MODULES=y` for a file system built as a module)
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Choose the filesystem that backs your test files. On Linux, `findmnt -no FSTYPE -T .` shows the type
for the current directory. The command below assumes ext4. Once it starts, read a file on that mount
in a second terminal. Expect five one-second summaries.

```bash
make build
go build -o build/ ./cmd/...
sudo build/fsdist --type ext4 1 5
```

| Arguments for `build/fsdist` | Effect |
|---|---|
| `--type ext4` | Trace ext4 until Ctrl+C |
| `--type nfs --pid 1216` | Trace only process 1216 on NFS |
| `--type xfs 1 10` | Print ten one-second XFS summaries |
| `--type btrfs --milliseconds 5` | Print Btrfs latencies in milliseconds every five seconds |
| `--type ext4 --timestamp 1` | Include timestamps in one-second ext4 summaries |

The file systems are btrfs, ext4, fuse, nfs, xfs, f2fs, bcachefs, and zfs. Named `<fs>dist`, such as `ext4dist`, the command traces that file system without `--type`.

```
Tracing ext4 operation latency... Hit Ctrl-C to end.

operation = 'read'
     usecs               : count    distribution
         0 -> 1          : 44       |****************************************|
         2 -> 3          : 5        |****                                    |
         4 -> 7          : 19       |*****************                       |
         8 -> 15         : 26       |***********************                 |

operation = 'fsync'
     usecs               : count    distribution
         0 -> 1          : 0        |                                        |
         ...
       128 -> 255        : 3        |***                                     |
       256 -> 511        : 39       |****************************************|
       512 -> 1023       : 7        |*******                                 |
```

`scripts/smoke.sh` (run in CI on every supported kernel) mounts an ext4 file system on a loop device, does each operation on it, and checks that fsdist printed a histogram of each, then checks that `--pid` filters in the kernel, and `--milliseconds`, `--timestamp`, and an interval and count.

## How it works

The object has two pairs of programs for each operation: an fentry and fexit pair and a kprobe and kretprobe pair, all on the VFS function the operation goes through, such as `vfs_read`, so the object loads as it is, with bpftool too. The loader checks, as the C version does, whether the kernel can attach an fentry program to each of the file system's functions, by loading and attaching an empty one. If it can, the loader sets each fentry and fexit program's `AttachTo` to its function and drops the kprobes, setting their specs to nil in the generated `LoadWith`, as libbpf's `bpf_program__set_autoload(false)` does; if not, it drops the fentry and fexit programs and attaches the kprobes by name. A file system without a function for an operation, such as xfs's getattr, gets neither of its pairs.

The entry programs keep the time each thread entered its operation in the `starts` map. The return programs take the latency from it in microseconds, or milliseconds, and add one to its power-of-two bucket of the operation's histogram with `atomic.AddUint32`. The histograms are `hists`, a global array of structs in `.bss`, which the command reads and clears every interval through its `ebpf.Variable`, as the C version does through its skeleton's `bss`.

The options (`targetPid`, `inMs`) are `//go:section .rodata` variables, set before load with the generated `LoadWith`, as the C version sets its `const volatile` globals.

## Differences from the C version

- The programs' sections name the VFS functions, not placeholders such as `dummy_file_read`, which no loader can load fentry programs on before setting their targets.
- There is no `--verbose` flag for libbpf's debug output.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

The BPF program (`bpf/fsdist.go`) and the histogram printing (`internal/hist`) are ports of BCC's libbpf-tools fsdist and its helpers, and are licensed BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
