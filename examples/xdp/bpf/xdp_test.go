package main

import (
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/kyleseneker/tinybpf/examples/xdp/internal/loader"
)

// TestXDPProgFunc runs the program in the kernel on a packet, on the object make build writes.
func TestXDPProgFunc(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading BPF programs needs root; scripts/smoke.sh runs it")
	}
	source := netip.MustParseAddr("192.0.2.1")
	tests := []struct {
		name    string
		counted uint32 // the packets the map has for the source address, or 0 if it lacks the address
		missed  bool   // whether the program's first lookup finds nothing, as one before another CPU adds the address does
		want    uint32
	}{
		{name: "a new address", want: 1},
		{name: "a known address", counted: 5, want: 6},
		{name: "a new address that another CPU adds first", counted: 1, missed: true, want: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs, err := loader.LoadWith("../build/xdp.bpf.o", func(specs *loader.Specs) error {
				if tt.missed {
					return missFirstLookup(specs.XdpProgFunc)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer objs.Close()
			if tt.counted > 0 {
				if err := objs.XdpStatsMap.Put(source, tt.counted); err != nil {
					t.Fatal(err)
				}
			}
			ret, err := objs.XdpProgFunc.Run(&ebpf.RunOptions{Data: ipv4Packet(source)})
			if err != nil {
				t.Fatal(err)
			}
			const xdpPass = 2
			if ret != xdpPass {
				t.Errorf("the program returned %d, want XDP_PASS, %d", ret, xdpPass)
			}
			var got uint32
			if err := objs.XdpStatsMap.Lookup(source, &got); err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("counted %d packets from %s, want %d", got, source, tt.want)
			}
		})
	}
}

// ipv4Packet returns an Ethernet frame that holds an IPv4 header with the given source address.
func ipv4Packet(source netip.Addr) []byte {
	packet := make([]byte, 64)
	packet[12], packet[13] = 0x08, 0x00 // ETH_P_IP
	packet[14] = 0x45                   // version 4, five words of header
	copy(packet[26:], source.AsSlice())
	return packet
}

// missFirstLookup changes the program's first map lookup to one that finds nothing.
func missFirstLookup(prog *ebpf.ProgramSpec) error {
	for i, ins := range prog.Instructions {
		if ins.IsBuiltinCall() && ins.Constant == int64(asm.FnMapLookupElem) {
			prog.Instructions[i] = asm.Mov.Imm(asm.R0, 0).WithMetadata(ins.Metadata)
			return nil
		}
	}
	return errors.New("the program looks up no map entry")
}
