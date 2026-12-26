# xdp

Attaches an XDP program to a network interface that counts the packets from each IPv4 source address in an LRU hash map, and prints the map every second. A port of [xdp](https://github.com/cilium/ebpf/tree/main/examples/xdp) from cilium/ebpf's examples.

```mermaid
graph LR
    subgraph Kernel
        A["Incoming packet"] --> B["xdp_prog_func<br>XDP hook"]
        B --> C["xdpStatsMap<br>LRU hash: source IPv4 -> count"]
        B --> D["XDP_PASS"]
    end
    subgraph Userspace
        C --> E["xdp<br>prints the map every second"]
    end
```

**Concepts:** an XDP program attached through a BPF link, direct packet access to the Ethernet and IPv4 headers bounded by `data_end`, an LRU hash map, atomic increments with `sync/atomic`

## Prerequisites

- Linux 5.10+
- Root or `CAP_BPF` + `CAP_NET_ADMIN`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Use a test interface without an existing XDP attachment. On loopback, wait for the attachment message
before running `ping` in a second terminal. Stop the command with Ctrl+C to remove the link.

```bash
make build
go build -o build/ ./cmd/...
sudo build/xdp lo
```

Trigger traffic from another terminal.

```bash
ping -c 3 127.0.0.1
```

```
2026/11/28 19:40:02 Attached XDP program to iface "lo" (index 1)
2026/11/28 19:40:02 Press Ctrl-C to exit and remove the program
2026/11/28 19:40:05 Map contents:
	127.0.0.1 => 6
```

Each ping counts twice on `lo`: the echo request and the echo reply both come from 127.0.0.1. `scripts/smoke.sh` (run in CI) pings the loopback address and checks the count, and that the program is detached after the command exits. It also runs `bpf/xdp_test.go`, which runs the program on a packet for a new address, a known one, and one that another CPU adds first.

## How it works

`xdp_prog_func` runs for each packet the interface receives, before the kernel allocates a socket buffer for it. Its context is `struct xdp_md`, whose `data` and `data_end` bound the packet. The program reads the Ethernet header, returns early unless the packet is IPv4, then reads the source address from the IPv4 header, after checking that each header lies within the packet, as the verifier requires.

For a known address the program increments the value with `atomic.AddUint32`. For a new one it writes 1
with `bpf.NoExist`, which fails if another CPU added the address first. The program then increments that
CPU's entry. The 16-entry LRU map evicts older entries to make room, and an evicted address starts again
from 1, so treat these as approximate counts.

The program returns `XDP_PASS` for every packet, including non-IPv4 traffic.

The command attaches the program through a BPF link, in native mode when the interface's driver supports XDP and in generic mode otherwise, as for `lo`. Closing the link on exit detaches it.

## Differences from the C version

- The command takes the object's path with `--object`, before the interface name.
- A new address is added with `bpf.NoExist` and a retry. The C version uses `BPF_ANY`, so two CPUs that see a new address at once overwrite each other's first count.
- `atomic.AddUint32` replaces `__sync_fetch_and_add`. tinybpf compiles it to BPF's non-fetching atomic add when its result is unused, which every supported kernel accepts.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of cilium/ebpf's xdp, licensed MIT; see [LICENSE](LICENSE). The scripts are MIT, like the rest of tinybpf.
