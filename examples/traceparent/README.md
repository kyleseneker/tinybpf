# traceparent

Prints the [W3C trace context](https://www.w3.org/TR/trace-context/) of each HTTP/1 request the machine's processes receive over plain TCP: the trace the request belongs to and the span that sent it, from its `traceparent` header. A port of how [OpenTelemetry eBPF Instrumentation](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation) (OBI) finds them ([http1_traceparent.h](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/blob/fce2218f46f5/bpf/common/http1_traceparent.h)), which OBI uses to put the spans it reports in the traces their clients started.

```mermaid
graph LR
    subgraph Kernel
        A["tcp_recvmsg<br>kprobe"] --> B["activeRecvArgs hash map<br>(socket and buffers per thread)"]
        B --> C["tcp_recvmsg<br>kretprobe: scans the headers<br>in a bpf_loop"]
        C <--> D["http1HeaderScans hash map<br>(unfinished scan per connection)"]
        E["tcp_close<br>kprobe"] -- drops --> D
        C --> F["requests ring buffer"]
    end
    subgraph Userspace
        F --> G["traceparent<br>decodes + prints"]
    end
```

**Concepts:** a closure as the callback of `bpf.Loop`, a state machine kept in a map between calls, per-CPU arrays as scratch memory, `bpf.CoreEnumValue` for an enum whose values change between kernels, a kprobe and kretprobe pair, ring buffer

## Prerequisites

- Linux 5.17+ (`bpf_loop`) with BTF (`CONFIG_DEBUG_INFO_BTF=y`)
- Root or `CAP_BPF` + `CAP_PERFMON`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

```bash
make build
go build -o build/ ./cmd/...
sudo build/traceparent
```

In a second terminal, start a local test server with `python3 -m http.server 8080 --bind 127.0.0.1`.
From a third terminal, send a plain HTTP request with a known trace context. Look for that same value
in the trace output, then stop the server and tracer with Ctrl+C.

```bash
curl -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' http://127.0.0.1:8080/
```

```
TIME     PID     COMM             LOCAL                 PEER                  TRACEPARENT
18:52:24 2914    python3          127.0.0.1:8080        127.0.0.1:54179       00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
```

`scripts/smoke.sh` (run in CI on every supported kernel) receives requests over IPv4 and IPv6, whole, 20 bytes at a time, and into several buffers, and checks the line `traceparent` prints for each, and that requests without a valid `traceparent` header give none.

## How it works

The kprobe on `tcp_recvmsg` keeps each call's socket and user buffers, and the kretprobe scans what was received. If it starts with a request's method, `headerScan.read` scans up to 16 KiB of headers a byte at a time, reading them 1024 bytes at a time as it reaches them. That is too many iterations for a loop the verifier walks, so C calls `bpf_loop` with a callback and a struct of what it uses. In Go the callback is a closure:

```go
bpf.Loop(n, func(i uint64) int64 {
    if i >= maxHeaderSize {
        return 1
    }
    offset := i % readChunkSize
    if offset == 0 {
        chunk := min(n-uint32(i), readChunkSize)
        if bpf.ProbeRead(unsafe.Pointer(buf), chunk, unsafe.Add(src, i)) != 0 {
            s.done(false)
            return 1
        }
    }
    s.next(buf[offset])
    if s.Phase == phaseHeadersDone {
        return 1
    }
    return 0
}, 0)
```

`headerScan.next` is a state machine, so the headers can end anywhere in a receive: a scan that isn't done goes in the `http1HeaderScans` map, by process and connection, and goes on with the connection's next receive. The kprobe on `tcp_close` drops one whose connection closes first.

The kernel describes a receive's buffers as an `ITER_IOVEC` or, for a single buffer since Linux 6.0, an `ITER_UBUF`. Their numbers have changed between kernels, so the programs take them from the running kernel's `enum iter_type` with `bpf.CoreEnumValue`.

## Differences from the C version

- The programs send each trace context to userspace. OBI keeps it for the spans it makes of the request and its response, and also finds those of HTTP/2 and gRPC requests and of TLS connections.
- A receive into one buffer is scanned where it is. OBI copies up to 8192 bytes of it first, for the parsers of the other protocols it traces.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

The BPF program (`bpf/traceparent.go`) is a port of OBI's and is licensed Apache-2.0; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
