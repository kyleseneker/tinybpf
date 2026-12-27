# Testing Programs

`tinybpf verify` checks an object without a kernel. A test runs its programs in one, so it also shows that the
verifier accepts them and that they do what you meant. Write it in Go beside your command, on the same generated
loader, and run it with `go test`.

There are two ways to run a program from a test.

- [Run it on a packet](#run-a-program-on-a-packet) or a context that the test makes up, with cilium/ebpf's
  `Program.Run`. Nothing is attached and no traffic is needed. The kernel does this for
  [some program types](#what-the-kernel-can-run), mostly network ones.
- [Attach it and cause the event](#attach-the-others) for the rest, such as tracepoints and kprobes.

Both need Linux and root. [Where to Run Tests](#where-to-run-tests) covers macOS and CI.

## Run a Program on a Packet

This project drops UDP packets by destination port. Create it as in the [tutorial](tutorial.md#create-the-project),
but from `main`, since `bpf.XDPMd` is [not in a release yet](getting-started.md#choosing-a-version).

```bash
mkdir udpfilter && cd udpfilter
go mod init udpfilter
go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf@main
go tool tinybpf init udpfilter
rm main.go
```

`main.go` is the command that attaches the scaffold's program. The test needs none. Replace `bpf/udpfilter.go` with
the program.

```go
//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// blocked has an entry for each UDP port to block, which counts the packets dropped.
var blocked = bpf.Map[uint16, uint64]{Type: bpf.MapTypeHash, MaxEntries: 64}

// udpPacket is an Ethernet frame with an IPv4 header, without options, and a UDP header.
type udpPacket struct {
	EthDest, EthSource  [6]byte
	EthProto            uint16
	VersionIHL, TOS     uint8
	TotalLen, ID, Frag  uint16
	TTL, Protocol       uint8
	Check               uint16
	Source, Dest        [4]byte
	SourcePort, DstPort uint16
	UDPLen, UDPCheck    uint16
}

//export udpfilter
func udpfilter(ctx *bpf.XDPMd) int32 {
	data, end := uintptr(ctx.Data), uintptr(ctx.DataEnd)
	if data+unsafe.Sizeof(udpPacket{}) > end {
		return bpf.XDPPass
	}
	packet := (*udpPacket)(unsafe.Pointer(data))
	if packet.EthProto != bpf.Htons(0x0800) || packet.VersionIHL != 0x45 || packet.Protocol != 17 ||
		packet.Frag&bpf.Htons(0x1fff) != 0 { // only the first fragment of a packet has the ports
		return bpf.XDPPass
	}
	port := bpf.Ntohs(packet.DstPort)
	dropped := blocked.Lookup(&port)
	if dropped == nil {
		return bpf.XDPPass
	}
	atomic.AddUint64(dropped, 1)
	return bpf.XDPDrop
}

func main() {}
```

Replace `tinybpf.json` to put it in the `xdp` section.

```json
{
  "build": {
    "output": "build/udpfilter.bpf.o",
    "programs": {
      "udpfilter": "xdp"
    }
  }
}
```

The test goes in `udpfilter_test.go`, next to the loader that `make generate` writes. Each case loads the program,
blocks port 53, and runs the program once.

```go
package main

import (
	"encoding/binary"
	"os"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf/bpf"
)

func TestUDPFilter(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading BPF programs needs root")
	}
	const udp, tcp = 17, 6
	tests := []struct {
		name    string
		packet  []byte
		want    uint32
		dropped uint64
	}{
		{"a blocked port", ipv4Packet(udp, 53), bpf.XDPDrop, 1},
		{"another port", ipv4Packet(udp, 54), bpf.XDPPass, 0},
		{"the blocked port over TCP", ipv4Packet(tcp, 53), bpf.XDPPass, 0},
		{"a UDP header cut short", ipv4Packet(udp, 53)[:41], bpf.XDPPass, 0},
		{"a later fragment", laterFragment(ipv4Packet(udp, 53)), bpf.XDPPass, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			defer objs.Close()
			if err := objs.Blocked.Put(uint16(53), uint64(0)); err != nil {
				t.Fatal(err)
			}

			got, err := objs.Udpfilter.Run(&ebpf.RunOptions{Data: tt.packet})
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("returned %d, want %d", got, tt.want)
			}
			var dropped uint64
			if err := objs.Blocked.Lookup(uint16(53), &dropped); err != nil {
				t.Fatal(err)
			}
			if dropped != tt.dropped {
				t.Errorf("counted %d dropped packets, want %d", dropped, tt.dropped)
			}
		})
	}
}

// ipv4Packet returns an Ethernet frame with an IPv4 packet of the given protocol to the given port.
func ipv4Packet(protocol byte, port uint16) []byte {
	packet := make([]byte, 60)
	binary.BigEndian.PutUint16(packet[12:], 0x0800) // the frame holds IPv4
	packet[14] = 0x45                               // version 4, five words of header
	packet[23] = protocol
	binary.BigEndian.PutUint16(packet[36:], port)
	return packet
}

// laterFragment makes an IPv4 packet a later fragment of one, which has data where the first has the ports.
func laterFragment(packet []byte) []byte {
	packet[21] = 1 // the fragment's offset, in 8 bytes
	return packet
}
```

Build the object and its loader, then run the test on Linux. `-exec sudo` compiles the test as you and runs it as root.

```bash
make generate
go mod tidy
go test -exec sudo -v .
```

```text
--- PASS: TestUDPFilter (0.00s)
    --- PASS: TestUDPFilter/a_blocked_port (0.00s)
    --- PASS: TestUDPFilter/another_port (0.00s)
    --- PASS: TestUDPFilter/the_blocked_port_over_TCP (0.00s)
    --- PASS: TestUDPFilter/a_UDP_header_cut_short (0.00s)
    --- PASS: TestUDPFilter/a_later_fragment (0.00s)
```

- Write the packet's bytes out in the test. If it shared the program's `udpPacket`, a field in the wrong place would be
  wrong in both and the test would pass.
- Cover the packets that real traffic rarely has, such as the one cut a byte short.
- Load the program again for each case, as here, or reset its maps. They keep their entries from one run to the next.
- Run `make generate` again after changing the program. The test uses the object that the loader embeds.

The kernel returns the program's result and does nothing with it. A packet that the program redirects goes nowhere. To
see where it arrives, [attach the program](#attach-the-others).

## Set Up a Run

A program often depends on more than the packet.

- **Maps:** `Put` the entries it reads, as the test above does.
- **Global variables:** [set them](writing-go-for-ebpf.md#global-variables) with `LoadWith` before the program loads.
- **Context fields:** give a context as `RunOptions.Context`. An XDP program's `bpf.XDPMd` needs `DataEnd` set to the
  length of the packet, as here.

```go
opts := &ebpf.RunOptions{Data: packet, Context: bpf.XDPMd{DataEnd: uint32(len(packet)), IngressIfindex: 1}}
```

`bpf.SkBuff` and `bpf.BpfSkLookup` hold pointers, which `Run` doesn't take, so pass their bytes. This runs a `tc`
program on a packet with a mark.

```go
skb := bpf.SkBuff{Mark: 7}
ret, err := objs.Classify.Run(&ebpf.RunOptions{
	Data:    packet,
	Context: unsafe.Slice((*byte)(unsafe.Pointer(&skb)), unsafe.Sizeof(skb)),
})
```

The kernel works out the length, protocol, and addresses of a packet from its bytes, and refuses a `bpf.SkBuff` that
sets them. You can set `Mark`, `Priority`, `IngressIfindex`, `Ifindex`, `Cb`, `Tstamp`, `WireLen`, `GsoSegs`, `GsoSize`,
and `Hwtstamp`.

## Check a Run

| What the Program Changes | How to Read It |
|--------------------------|----------------|
| Its result | The first value `Run` returns |
| A map or a global variable | `Lookup` on the map, or `Get` on the variable |
| The packet | `ret, packet, err := objs.Rewrite.Test(packet)` returns it as the program left it |
| The context, such as the packet's mark | Pass a second context's bytes as `RunOptions.ContextOut` |
| A ring buffer | Open the reader before the run, and read with a deadline so that a missing event fails the test |
| The trace pipe | Read `/sys/kernel/tracing/trace_pipe`, as the [tc example's test](https://github.com/kyleseneker/tinybpf/blob/main/examples/tc/bpf/tc_test.go) does |

Some cases can't be set up from outside, such as another CPU adding a map entry between a program's lookup and its
update. The [xdp example's test](https://github.com/kyleseneker/tinybpf/blob/main/examples/xdp/bpf/xdp_test.go) makes
the lookup find nothing by changing that instruction in the program's spec before loading it.

## What the Kernel Can Run

| Section | What to Pass |
|---------|--------------|
| `xdp`, `xdp.frags` | `Data`, an Ethernet frame. `Context`, a `bpf.XDPMd`, is optional. |
| `tc`, `classifier`, `action`, `tcx/*`, `netkit/*`, `socket`, `cgroup_skb/*`, `cgroup/skb`, `lwt_in`, `lwt_out`, `lwt_xmit` | `Data`, an Ethernet frame, even for a program that sees the packet without its Ethernet header. `Context`, a `bpf.SkBuff`, is optional. |
| `flow_dissector` | `Data`, an Ethernet frame. The packet that `Test` returns is the `bpf.BpfFlowKeys` that the program filled in. |
| `netfilter` | `Data`, an IPv4 packet without an Ethernet header. Linux 6.4+. |
| `sk_lookup` | `Context`, a `bpf.BpfSkLookup`, and no `Data` |
| `raw_tracepoint/*` | `Context`, the arguments as a `[]uint64` |
| `syscall` | `Context`, a struct of your own |

An Ethernet frame is at least 14 bytes long. For the sections that take a `bpf.SkBuff`, a frame that says it holds IPv4
or IPv6 must have all of that header too. `Run` fails with `invalid argument` for a shorter one.

`Run` fails for every other program but `fentry`, `fexit`, and `fmod_ret` ones, for which it succeeds **without**
running the program on your function. Attach all of these.

## Attach the Others

A test can attach a program as your command does, cause the event, and read the result. This one tests the
[tutorial's](tutorial.md) `execcount`, in `execcount_test.go` in that project.

```go
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf/link"
)

func TestExeccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading BPF programs needs root")
	}
	objs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	tp, err := link.Tracepoint("sched", "sched_process_exec", objs.Execcount, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Close()

	// The kernel names a task after the script it runs, and nothing else runs one of this name.
	const name, want = "execcount-test", 3
	script := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for range want {
		if err := exec.Command(script).Run(); err != nil {
			t.Fatal(err)
		}
	}

	var comm [16]byte
	copy(comm[:], name)
	var got uint64
	if err := objs.Execs.Lookup(comm, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("counted %d execs, want %d", got, want)
	}
}
```

- The program sees every such event on the machine while it is attached. Give yours something to tell it by, such as a
  name, a process ID, or a port.
- Network programs see real packets. Attach them to `lo`, or to an interface in a network namespace of the test's own,
  so that a mistake can't cut off the machine.
- tinybpf's own tests attach a program to
  [each network hook](https://github.com/kyleseneker/tinybpf/blob/main/internal/kerneltest/hooks_test.go) and check what
  happens to real connections.

## Test Plain Go Code Without a Kernel

A program can import your own packages. Code that needs no helper or map, such as a parser or a calculation, can live in
one without the `tinygo` build tag. An ordinary `go test` then covers it on any system, without root. The verifier still
has to accept it as part of the program, so keep a test that loads the program as well.

## Where to Run Tests

**From macOS,** compile the test for Linux and run it in a virtual machine or on a server. The test binary contains the
object, so it is the only file to copy. This is for an arm64 target. For an amd64 one, build the object and loader
[for it](getting-started.md#cross-compiling-for-linux) first.

```bash
GOOS=linux GOARCH=arm64 go test -c -o udpfilter.test .
```

```bash
sudo ./udpfilter.test -test.v
```

**In GitHub Actions,** the `ubuntu` runners allow `sudo`, so the same command works after the steps that
[install the toolchain](getting-started.md#install).

```yaml
- run: make generate
- run: go test -exec sudo -v ./...
```

Without `sudo` these tests are skipped, and `go test` still succeeds. Look for `PASS` lines from them the first time a
workflow runs.

**On other kernels,** the same program can be refused or behave differently. Run the test on the oldest kernel you
support as well as the newest. [vimto](https://github.com/go-vimto/vimto), which cilium/ebpf's own tests use, runs
`go test` in a virtual machine with the kernel you choose, such as one of
[cilium's builds](https://github.com/cilium/ci-kernels).
