# bindsnoop

Traces the binds of IPv4 and IPv6 sockets, printing the process, the return value, the protocol, the socket options set, the bound device, port, and address. A port of [bindsnoop](https://github.com/iovisor/bcc/blob/master/libbpf-tools/bindsnoop.bpf.c) from BCC's libbpf-tools.

```mermaid
graph LR
    subgraph Kernel
        A["inet_bind / inet6_bind<br>kprobes"] --> B["sockets hash map<br>(socket per thread)"]
        C["inet_bind / inet6_bind<br>kretprobes"] --> B
        C --> D["Perf event array"]
    end
    subgraph Userspace
        D --> E["bindsnoop<br>decodes + prints"]
    end
```

**Concepts:** kprobe and kretprobe pairs on two functions, a kernel pointer kept in a map between them, CO-RE bit field reads (`skc_reuse:4`, and `sk_protocol` before 5.6), CO-RE flavors of a struct whose bit fields Linux 6.6 moved into a flags word, `bpf_current_task_under_cgroup` with a cgroup array, `.rodata` filters set before load, perf output

## Prerequisites

- Linux with kprobe support and BTF (`CONFIG_DEBUG_INFO_BTF=y`) for the CO-RE reads
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

To see a local bind, run
`python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 8080))'` in another terminal
with port 8080 available. Look for `python3` and `127.0.0.1` in the same row.

```bash
make build
go build -o build/ ./cmd/...
sudo build/bindsnoop
```

| Arguments for `build/bindsnoop` | Effect |
|---|---|
| `--timestamp` | Include a timestamp on each row |
| `--failed` | Include failed binds |
| `--pid 1216` | Trace only process 1216 |
| `--ports 80,81` | Trace ports 80 and 81 |
| `--cgroup /sys/fs/cgroup/system.slice` | Trace only tasks under this cgroup v2 directory |

```
PID     COMM             RET PROTO OPTS  IF   PORT  ADDR
2914    python3          0   TCP   ...Rr 0    8080  127.0.0.1
2914    python3          0   UDP   FTN.. 0    8081  127.0.0.1
2914    python3          0   TCP   ..... 1    8082  ::1
```

The options are `IP_FREEBIND` (`F`), `IP_TRANSPARENT` (`T`), `IP_BIND_ADDRESS_NO_PORT` (`N`), `SO_REUSEADDR` (`R`), and `SO_REUSEPORT` (`r`).

`scripts/smoke.sh` (run in CI on every supported kernel) binds sockets with each option over IPv4 and IPv6, and one to a port in use, and checks each line bindsnoop prints, then checks that `--failed`, `--ports`, `--pid`, and `--cgroup` filter in the kernel.

## How it works

The kprobes on `inet_bind` and `inet6_bind` keep each call's `struct socket *` in the `sockets` map, by thread. The kretprobes look it up, read the socket's `struct sock` through it, and send the bind's port, address, protocol, bound device, options, and return value to userspace, then delete the entry.

The options are bit fields, read with `bpf.CoreReadBitfield` at the running kernel's offsets. `SO_REUSEADDR` and `SO_REUSEPORT` are `sock_common`'s `skc_reuse:4` and `skc_reuseport:1`. The other three were `inet_sock` bit fields until Linux 6.6 moved them into the `inet_flags` word: the program declares both versions of `inet_sock` with `___` flavor suffixes, as the C version's `core_fixes.bpf.h` does, and checks which one the kernel has with `bpf.CoreFieldExists`, so the loader drops the other branch. `sk_protocol` is a bit field before Linux 5.6 and a `u16` since, and `bpf.CoreReadBitfield` reads either.

The filters (`filterCg`, `targetPid`, `ignoreErrors`, `filterByPort`) are `//go:section .rodata` variables, set before load with the generated `LoadWith`, as the C version sets its `const volatile` globals. The ports and the cgroup go in the `ports` and `cgroupMap` maps after load.

## Differences from the C version

- The kretprobe reads the 4 bytes of an IPv4 socket's `inet_saddr`, not 16 bytes from its address.
- Errors and lost events go to stderr, and there is no `--verbose` flag for libbpf's debug output.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

The BPF program (`bpf/bindsnoop.go`) is a port of BCC's libbpf-tools bindsnoop and is licensed BSD-2-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
