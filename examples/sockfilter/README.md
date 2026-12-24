# sockfilter

Prints the protocol, addresses, and ports of each IPv4 packet arriving on an interface, from a socket filter attached to a raw packet socket. A port of [sockfilter](https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/sockfilter.bpf.c) from libbpf-bootstrap.

```mermaid
graph LR
    subgraph Kernel
        A["packets on lo"] --> B["raw packet socket"]
        B --> C["socket_handler<br>socket filter"]
        C --> D["Ring buffer"]
    end
    subgraph Userspace
        D --> E["sockfilter<br>decodes + prints"]
    end
```

**Concepts:** a socket filter attached to an `AF_PACKET` socket with `SO_ATTACH_BPF`, packet bytes read with `bpf_skb_load_bytes`, IPv4 fragment detection, a ring buffer, network byte order with `bpf.Ntohs`

## Prerequisites

- Linux 5.10+ (ring buffer)
- Root or `CAP_BPF` + `CAP_NET_RAW`
- [Toolchain requirements](../../docs/getting-started.md#prerequisites)

## Build and run

The command waits for packets on loopback. Send a UDP datagram from a second terminal using the Python snippet below.

```bash
make build
go build -o build/ ./cmd/...
sudo build/sockfilter
```

To watch another interface, run `sudo build/sockfilter -i eth0`.

```python
import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("127.0.0.1", 40001))
    sock.sendto(b"tinybpf", ("127.0.0.1", 40002))
```

Expect a line with the two loopback ports.

```
interface: lo	protocol: UDP	127.0.0.1:40001(src) -> 127.0.0.1:40002(dst)
```

`scripts/smoke.sh` (run in CI) sends a UDP datagram between known loopback ports and checks the reported interface, protocol, addresses, and ports.

## How it works

The command opens a raw packet socket bound to the interface and attaches `socket_handler` to it with `SO_ATTACH_BPF`, so the program sees every packet the socket would receive. The program reads the EtherType, skips everything but unfragmented IPv4, and reserves a ring buffer record for the protocol, addresses, and the first four bytes after the IP header, which are the ports for TCP and UDP. It returns the packet's length, so the socket keeps the whole packet. The command prints only packets addressed to this host (`PACKET_HOST`).

## Differences from the C version

- The program writes every field of the ring buffer record. A record is not zeroed, and the C version writes one byte of the four-byte protocol field and no addresses for GRE packets, so userspace could read stale bytes from an earlier record and drop the event.
- A protocol without a name in the C version's table prints as its number.

See [Troubleshooting](../../docs/troubleshooting.md) for general guidance.

## License

This example is a port of libbpf-bootstrap's sockfilter, licensed BSD-3-Clause; see [LICENSE](LICENSE). The rest of the example is MIT, like the rest of tinybpf.
