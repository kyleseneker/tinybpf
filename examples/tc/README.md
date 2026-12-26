# tc

Attaches a TC (traffic control) program to the loopback interface's ingress that prints the total length and TTL of each IPv4 packet. A port of [tc](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/tc.bpf.c) from libbpf-bootstrap.

```mermaid
graph LR
    subgraph Kernel
        A["lo ingress<br>clsact qdisc"] --> B["tc_ingress<br>cls_bpf, direct action"]
        B --> C["bpf_trace_printk"]
        C --> D["trace_pipe"]
    end
    subgraph Userspace
        E["tc<br>creates qdisc + filter"] --> A
        D --> F["cat trace_pipe"]
    end
```

**Concepts:** a TC program attached through a clsact qdisc and a direct-action cls_bpf filter, direct packet access to the Ethernet and IPv4 headers bounded by `data_end`, network byte order with `bpf.Htons` and `bpf.Ntohs`, `bpf_printk`-style output

## Prerequisites

- Linux 5.10+
- Root or `CAP_BPF` + `CAP_NET_ADMIN`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Use loopback on a test machine. The command changes the ingress filter and may create a clsact qdisc.
Press Ctrl+C in the first terminal when finished so the loader can clean up the filter and any qdisc it created.

```bash
make build
go build -o build/ ./cmd/...
sudo build/tc
```

In a second terminal, read the trace pipe.

```bash
sudo cat /sys/kernel/tracing/trace_pipe
```

In a third terminal, generate loopback traffic.

```bash
ping -c 3 127.0.0.1
```

```
            ping-4242    [002] b..1.  1802.411353: bpf_trace_printk: Got IP packet: tot_len: 84, ttl: 64
```

`scripts/smoke.sh` (run in CI) pings the loopback address and checks the reported total length and TTL, and that the qdisc the command created is gone after it exits. It also runs `bpf/tc_test.go`, which runs the program on an IPv4 packet and one of another protocol, and checks what each prints.

## How it works

The command attaches `tc_ingress` as libbpf's `bpf_tc_hook_create` and `bpf_tc_attach` do in the C version: it adds a clsact qdisc to `lo` unless one exists, and a cls_bpf filter on its ingress side with handle 1 and priority 1, in direct-action mode so the program's return value is the verdict. On exit it removes the filter, and the qdisc if it created it. This works on every supported kernel; TCX links, which need Linux 6.6, are not used.

The program's context is the packet's `struct __sk_buff`. `tc_ingress` returns early unless the packet is IPv4, compares `skb->protocol` with `bpf.Htons(ETH_P_IP)`, then reads the IPv4 header directly from packet memory between `skb->data` and `skb->data_end`, after checking that both headers lie within it, as the verifier requires. `bpf.Ntohs` converts the total length to host byte order.

## Differences from the C version

- `bpf.Printk` takes up to three arguments, and its format strings end in `\x00`.
- The command prints the tracefs path `/sys/kernel/tracing/trace_pipe` rather than the debugfs path, which needs debugfs mounted.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's tc, licensed BSD-2-Clause; see [LICENSE](LICENSE). The scripts are MIT, like the rest of tinybpf.
