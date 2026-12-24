# cgroup_skb

Attaches a program to the egress hook of the cgroup v2 root that counts the packets its processes send, and prints the count every second. A port of [cgroup_skb](https://github.com/cilium/ebpf/tree/main/examples/cgroup_skb) from cilium/ebpf's examples.

```mermaid
graph LR
    subgraph Kernel
        A["Packet sent by a process<br>in the cgroup"] --> B["count_egress_packets<br>cgroup_skb/egress"]
        B --> C["pktCount<br>array: one u64 count"]
        B --> D["allow (1)"]
    end
    subgraph Userspace
        C --> E["cgroup_skb<br>prints the count every second"]
    end
```

**Concepts:** a cgroup SKB program attached to a cgroup through a BPF link, an array map with a single entry, a 64-bit atomic increment with `sync/atomic`

## Prerequisites

- Linux 5.10+ with cgroup v2 mounted
- Root or `CAP_BPF` + `CAP_NET_ADMIN`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

After the first count appears, run `ping -c 5 127.0.0.1` in another terminal. Expect the count to grow
by at least five. The root hook also sees traffic from other processes. Press Ctrl+C to detach.

```bash
make build
go build -o build/ ./cmd/...
sudo build/cgroup_skb
```

```
2026/11/28 20:10:01 Counting packets...
2026/11/28 20:10:02 number of packets: 14
2026/11/28 20:10:03 number of packets: 31
```

`scripts/smoke.sh` (run in CI) pings the loopback address and checks that the count grows by at least the echo requests sent, and that the program is detached after the command exits.

## How it works

The command finds the first cgroup2 mount in `/proc/mounts`, usually `/sys/fs/cgroup`, and attaches `count_egress_packets` to its egress hook. A program on a cgroup also runs for every cgroup below it, so on the root it sees every IP packet that a process on the system sends from a socket.

The program's context is the packet's `struct __sk_buff`, which it does not read. It looks up the map's only entry, adds 1 with `atomic.AddUint64` since the program runs on several CPUs at once, and returns 1 to let the packet through; returning 0 would drop it. An array map's entries always exist, so the update path for a missing entry, which the C version also has, never runs.

## Differences from the C version

- The command takes the object's path with `--object`.
- `atomic.AddUint64` replaces `__sync_fetch_and_add`. tinybpf compiles it to BPF's non-fetching atomic add when its result is unused, which every supported kernel accepts.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of cilium/ebpf's cgroup_skb, licensed MIT; see [LICENSE](LICENSE). The tests and scripts are MIT, like the rest of tinybpf.
