# flows

Aggregates the packets and bytes an interface sends and receives into flows by addresses, ports, and protocol, and prints them as it reads and empties the flow map. A port of the network flow monitor ([flows.c](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/blob/51051cfec595/bpf/netolly/flows.c)) of [OpenTelemetry eBPF Instrumentation](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation) (OBI), behind its network metrics.

```mermaid
graph LR
    subgraph Kernel
        I["TC ingress"] --> A["aggregatedFlows hash map<br>(flow → packets, bytes, lock)"]
        E["TC egress"] --> A
        I --> R["directFlows ring buffer<br>(flows not inserted)"]
        E --> R
        I --> D["flowDirections, connInitiators<br>LRU hash maps"]
        E --> D
    end
    subgraph Userspace
        A --> U["flows<br>reads and empties the map<br>under each value's lock"]
        R --> U
    end
```

**Concepts:** a `bpf.BpfSpinLock` in a typed `bpf.Map` value, atomic adds under the lock, reading values under their locks (`BPF_F_LOCK`) in batches, checking a field of `__sk_buff` exists with CO-RE, a ring buffer for overflow, TC ingress and egress, variables and map sizes set before load

## Prerequisites

- Linux 5.8+ (ring buffer)
- Root or `CAP_BPF` + `CAP_NET_ADMIN`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

Start on loopback. The command adds TC filters and may create a clsact qdisc. Press Ctrl+C for normal
cleanup. To generate a recognizable UDP flow, run `build/send -for 1s` in a second terminal and compare
the printed endpoints with the next report.

```bash
make build
go build -o build/ ./cmd/...
sudo build/flows
```

The default report covers five seconds on `lo`. To monitor a different test interface, use a command such as
`sudo build/flows -iface eth0 -i 10s`. The sample below shows TCP and ICMP traffic on loopback.

```
Monitoring flows on lo... Hit Ctrl-C to end.
TIME     PROTO  SRC                    DST                    DIR     INIT    PACKETS        BYTES FLAGS
04:08:34 TCP    127.0.0.1:45945        127.0.0.1:8080         egress  src          12          814 SYN|PSH|FIN_ACK
04:08:34 TCP    127.0.0.1:8080         127.0.0.1:45945        ingress dst           8          556 PSH|SYN_ACK|FIN_ACK
04:08:34 ICMP   127.0.0.1:0            127.0.0.1:0            -       -            12         1176 -
packets: 32 total, 0 ignored, 0 collisions
flows sent through the ring buffer: 0
```

`scripts/smoke.sh` (run in CI) does what OBI's concurrent flow count test does: `cmd/send` sends one UDP flow from several CPUs at once while `flows` reads and empties its map every 50ms, and the script checks that the CPUs raced to insert the flow, and that `flows` counted no packet twice and lost at most 0.5%.

## How it works

`obi_ingress_flow_parse` and `obi_egress_flow_parse` parse the Ethernet, IPv4 or IPv6, and TCP or UDP headers of each packet into a `flowID`, and add the packet to the flow's `flowMetrics` in `aggregatedFlows`. The same flow can be busy on several CPUs at once, so `addToFlow` holds the `bpf.BpfSpinLock` in the value while it adds the packets and bytes and updates the last time and flags:

```go
flow.Lock.Lock()
atomic.AddUint32(&flow.Packets, packets)
atomic.AddUint64(&flow.Bytes, bytes)
if flow.EndMonoTimeNs < now {
    flow.EndMonoTimeNs = now
}
flow.Lock.Unlock()
```

A flow not in the map is inserted with `NoExist`. When another CPU inserted it first, the packet is added to that CPU's entry and counted as a collision; when the map is full, the flow is sent through `directFlows`. TCP flags give a new flow's direction and initiator, which `flowDirections` and `connInitiators` remember until the connection's FIN or RST.

`flows` reads the map with `BatchLookupAndDelete` and the `ebpf.LookupLock` flag, so the kernel copies each value under its lock, and merges in the flows from the ring buffer. On a GRO or TSO packet, which stands for several segments on the wire, `skbWireSize` reads `__sk_buff`'s `gso_segs` through a `bpfCore__SkBuff`, after checking with `bpf.CoreFieldExists` that the kernel has it.

## Differences from the C version

- OBI's debug logger, which `trace_messages` enables, also copies each message to a ring buffer for OBI's userspace; the port prints to the trace pipe only.
- The command prints the flows instead of exporting them as OpenTelemetry or Prometheus metrics, and attaches with a clsact qdisc and filters on one interface where OBI uses tcx where the kernel has it, on the interfaces it discovers.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of OBI's network flow monitor: the BPF program and the flow reader are licensed Apache-2.0; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
