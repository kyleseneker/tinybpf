package main

import (
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/kyleseneker/tinybpf/examples/tc/internal/loader"
)

// TestTCIngress runs the program in the kernel on a packet, on the object make build writes.
func TestTCIngress(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading BPF programs needs root; scripts/smoke.sh runs it")
	}
	objs, err := loader.Load("../build/tc.bpf.o")
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	// Since Linux 6.17, the kernel turns this on some time after the program loads, and drops what is printed before.
	if err := os.WriteFile("/sys/kernel/tracing/events/bpf_trace/bpf_trace_printk/enable", []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	trace, err := syscall.Open("/sys/kernel/tracing/trace_pipe", syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(trace) }()

	const ipv4, ipv6 = 0x0800, 0x86dd // ETH_P_IP, ETH_P_IPV6
	tests := []struct {
		name   string
		packet []byte
		want   string // what the program prints
	}{
		{name: "an IPv4 packet", packet: packet(ipv4, 291, 7), want: "Got IP packet: tot_len: 291, ttl: 7\n"},
		{name: "a packet of another protocol", packet: packet(ipv6, 291, 7), want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			readTrace(t, trace) // what was printed before
			ret, err := objs.TcIngress.Run(&ebpf.RunOptions{Data: tt.packet})
			if err != nil {
				t.Fatal(err)
			}
			const tcActOK = 0
			if ret != tcActOK {
				t.Errorf("the program returned %d, want TC_ACT_OK, %d", ret, tcActOK)
			}
			_, got, _ := strings.Cut(readTrace(t, trace), "bpf_trace_printk: ")
			if got != tt.want {
				t.Errorf("the program printed %q, want %q", got, tt.want)
			}
		})
	}
}

// packet returns an Ethernet frame of the given protocol that holds an IPv4 header with the given total length and TTL.
func packet(protocol, totalLength uint16, ttl uint8) []byte {
	packet := make([]byte, 64)
	binary.BigEndian.PutUint16(packet[12:], protocol)
	packet[14] = 0x45 // version 4, five words of header
	binary.BigEndian.PutUint16(packet[16:], totalLength)
	packet[22] = ttl
	return packet
}

// readTrace returns the lines in the kernel's trace pipe, open without blocking as fd, which reading removes from it.
func readTrace(t *testing.T, fd int) string {
	t.Helper()
	var lines strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := syscall.Read(fd, buf)
		switch {
		case errors.Is(err, syscall.EINTR):
		case errors.Is(err, syscall.EAGAIN):
			return lines.String()
		case err != nil:
			t.Fatal(err)
		default:
			lines.Write(buf[:n])
		}
	}
}
