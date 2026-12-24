# rdns

Prints the host name and IPv4 addresses of each DNS response an interface receives. A port of the reverse DNS tracker ([rdns_xdp.c](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/blob/51051cfec595/bpf/rdns/rdns_xdp.c)) of [OpenTelemetry eBPF Instrumentation](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation) (OBI), which OBI uses to name the addresses of the flows it reports.

```mermaid
graph LR
    subgraph Kernel
        X["XDP dns_response_tracker<br>(UDP from port 53)"] --> O["dataOffStorage per-CPU array<br>(UDP header offset)"]
        X -- "tail call through rdnsXdpProgs" --> P["parse_dns_response<br>(checks the DNS header<br>and question sections)"]
        O --> P
        P --> R["ringBuffer<br>(256-byte records)"]
    end
    subgraph Userspace
        R --> U["rdns<br>parses the A records"]
    end
```

**Concepts:** tail calls through a `bpf.ProgArray` whose programs are set at load, a per-CPU array as scratch memory between a program and the program it tail calls, a `//go:section .rodata` debug flag set before load, bounded loops over packet bytes, a ring buffer, XDP

## Prerequisites

- Linux 5.8+ (ring buffer)
- Root or `CAP_BPF` + `CAP_NET_ADMIN`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Build the receiver and test sender, then start the receiver on loopback. Use `-iface eth0` to select
a different interface or `-debug` to also print diagnostics to tracefs.

```bash
make build
go build -o build/ ./cmd/...
sudo build/rdns
```

Run the sender in another terminal. It needs UDP port 53 free on the loopback address. If a local DNS
service already uses that port, try this in a test VM.

```bash
sudo build/respond -name v4.tinybpf.test -a 192.0.2.1,192.0.2.2 -to 127.0.0.1:5353
sudo build/respond -name v6.tinybpf.test -a 192.0.2.3 -to '[::1]:5353'
```

Both responses contain IPv4 A records, even though the second travels over IPv6. Look for these rows
in the receiver and press Ctrl+C to detach.

```
Tracing DNS responses on lo... Hit Ctrl-C to end.
TIME     HOST                           IPS
16:54:37 v4.tinybpf.test                192.0.2.1,192.0.2.2
16:54:37 v6.tinybpf.test                192.0.2.3
```

`scripts/smoke.sh` (run in CI) attaches `rdns` to `lo`, sends DNS responses from port 53 over IPv4 and IPv6 with `cmd/respond`, and a DNS query, and checks that `rdns` prints each response and not the query.

## How it works

`dns_response_tracker` finds the UDP datagrams from port 53, past the IPv6 extension headers, stores the offset of their UDP header in `dataOffStorage`, and tail calls `parse_dns_response` through `rdnsXdpProgs`. Its `Programs` puts `parse_dns_response` at index 0 when the object loads, as the C program's `.values` does:

```go
var rdnsXdpProgs = bpf.ProgArray{
    MaxEntries: 1,
    Programs:   []bpf.Program{tailParseDNSResponse: parse_dns_response},
}

rdnsXdpProgs.TailCall(ctx, tailParseDNSResponse)
```

`parse_dns_response` checks that the datagram looks like a DNS response, walks the labels of up to 4 question sections, and copies the message a byte at a time into a 256-byte ring buffer record. The verifier only accepts the label walk unrolled, as clang -O2 unrolls it in C, which tinybpf's `default` and `aggressive` profiles do too. `rdns` parses each record with OBI's DNS parser and prints the A records.

`rdns -debug` sets `bpfDebug` before load. The variable is in `.rodata`, which is frozen once loaded, so with it at 0 the verifier knows the printing never runs, as with C's `volatile const`.

## Differences from the C version

- The command prints each response instead of storing it for naming flows, and attaches to one interface where OBI attaches to every interface that isn't virtual.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of OBI's reverse DNS tracker: the BPF program and the DNS parser are licensed Apache-2.0; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
