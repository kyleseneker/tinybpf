package flow

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// v4 returns an IPv4 address as the programs store it, IPv4-mapped.
func v4(a, b, c, d byte) [16]byte {
	return [16]byte{10: 0xff, 11: 0xff, 12: a, 13: b, 14: c, 15: d}
}

func TestIDSrc(t *testing.T) {
	tests := []struct {
		name string
		id   ID
		want string
	}{
		{"IPv4", ID{SrcIP: v4(127, 0, 0, 1), SrcPort: 41324}, "127.0.0.1:41324"},
		{"IPv6", ID{SrcIP: netip.MustParseAddr("2001:db8::1").As16(), SrcPort: 443}, "[2001:db8::1]:443"},
		{"no address, as for an ethertype other than IP", ID{}, "[::]:0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.id.Src().String(); got != tt.want {
				t.Errorf("Src() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestIDDst(t *testing.T) {
	tests := []struct {
		name string
		id   ID
		want string
	}{
		{"IPv4", ID{DstIP: v4(127, 0, 0, 2), DstPort: 8080}, "127.0.0.2:8080"},
		{"IPv6", ID{DstIP: netip.MustParseAddr("::1").As16(), DstPort: 53}, "[::1]:53"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.id.Dst().String(); got != tt.want {
				t.Errorf("Dst() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestIDProtocol(t *testing.T) {
	tests := []struct {
		proto uint8
		want  string
	}{
		{1, "ICMP"}, {6, "TCP"}, {17, "UDP"}, {58, "ICMPv6"}, {132, "132"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := (ID{TransportProtocol: tt.proto}).Protocol(); got != tt.want {
				t.Errorf("Protocol() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestMetricsAdd(t *testing.T) {
	tests := []struct {
		name   string
		m, src Metrics
		want   Metrics
	}{
		{
			name: "into an empty flow",
			src:  Metrics{Bytes: 100, Packets: 1, StartMonoTimeNs: 10, EndMonoTimeNs: 10, Flags: 0x02, IfaceDirection: 1, Initiator: 1},
			want: Metrics{Bytes: 100, Packets: 1, StartMonoTimeNs: 10, EndMonoTimeNs: 10, Flags: 0x02, IfaceDirection: 1, Initiator: 1},
		},
		{
			name: "an earlier flow, whose first packet gives the direction and initiator",
			m:    Metrics{Bytes: 100, Packets: 1, StartMonoTimeNs: 20, EndMonoTimeNs: 30, Flags: 0x10, IfaceDirection: 255},
			src:  Metrics{Bytes: 60, Packets: 2, StartMonoTimeNs: 10, EndMonoTimeNs: 15, Flags: 0x02, IfaceDirection: 1, Initiator: 2},
			want: Metrics{Bytes: 160, Packets: 3, StartMonoTimeNs: 10, EndMonoTimeNs: 30, Flags: 0x12, IfaceDirection: 1, Initiator: 2},
		},
		{
			name: "a later flow, which ends it later",
			m:    Metrics{Bytes: 100, Packets: 1, StartMonoTimeNs: 10, EndMonoTimeNs: 20, IfaceDirection: 0, Initiator: 1},
			src:  Metrics{Bytes: 50, Packets: 1, StartMonoTimeNs: 25, EndMonoTimeNs: 40, IfaceDirection: 1, Initiator: 2},
			want: Metrics{Bytes: 150, Packets: 2, StartMonoTimeNs: 10, EndMonoTimeNs: 40, IfaceDirection: 0, Initiator: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.m.Add(&tt.src)
			if tt.m != tt.want {
				t.Errorf("got %+v, want %+v", tt.m, tt.want)
			}
		})
	}
}

func TestMetricsDirection(t *testing.T) {
	tests := []struct {
		dir  uint8
		want string
	}{
		{0, "ingress"}, {1, "egress"}, {255, "-"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			m := Metrics{IfaceDirection: tt.dir}
			if got := m.Direction(); got != tt.want {
				t.Errorf("Direction() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestMetricsInitiatedBy(t *testing.T) {
	tests := []struct {
		initiator uint8
		want      string
	}{
		{0, "-"}, {1, "src"}, {2, "dst"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			m := Metrics{Initiator: tt.initiator}
			if got := m.InitiatedBy(); got != tt.want {
				t.Errorf("InitiatedBy() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestMetricsFlagNames(t *testing.T) {
	tests := []struct {
		name  string
		flags uint16
		want  string
	}{
		{"none", 0, "-"},
		{"one", 0x02, "SYN"},
		{"TCP flags and flags of the monitor's own", 0x02 | 0x08 | 0x200, "SYN|PSH|FIN_ACK"},
		{"all", 0x7ff, "FIN|SYN|RST|PSH|ACK|URG|ECE|CWR|SYN_ACK|FIN_ACK|RST_ACK"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := Metrics{Flags: tt.flags}
			if got := m.FlagNames(); got != tt.want {
				t.Errorf("FlagNames() = %s, want %s", got, tt.want)
			}
		})
	}
}

// rawRecord encodes a flow_record as the programs write it: the metrics, then the id, then 4 bytes of padding.
func rawRecord(m Metrics, id ID) []byte {
	b := binary.NativeEndian.AppendUint64(nil, m.Bytes)
	b = binary.NativeEndian.AppendUint64(b, m.StartMonoTimeNs)
	b = binary.NativeEndian.AppendUint64(b, m.EndMonoTimeNs)
	b = binary.NativeEndian.AppendUint32(b, m.Packets)
	b = binary.NativeEndian.AppendUint16(b, m.Flags)
	b = append(b, m.IfaceDirection, m.Initiator, m.Errno, 0, 0, 0)
	b = binary.NativeEndian.AppendUint32(b, 0) // lock
	b = append(b, id.SrcIP[:]...)
	b = append(b, id.DstIP[:]...)
	b = binary.NativeEndian.AppendUint32(b, id.IfIndex)
	b = binary.NativeEndian.AppendUint16(b, id.EthProtocol)
	b = binary.NativeEndian.AppendUint16(b, id.SrcPort)
	b = binary.NativeEndian.AppendUint16(b, id.DstPort)
	b = append(b, id.TransportProtocol, 0)
	return append(b, 0, 0, 0, 0)
}

func TestDecodeRecord(t *testing.T) {
	m := Metrics{Bytes: 106, StartMonoTimeNs: 5, EndMonoTimeNs: 5, Packets: 1, IfaceDirection: 255, Errno: 7}
	id := ID{SrcIP: v4(127, 0, 0, 1), DstIP: v4(127, 0, 0, 2), IfIndex: 1, EthProtocol: 0x0800, SrcPort: 40000, DstPort: 53, TransportProtocol: 17}
	tests := []struct {
		name    string
		raw     []byte
		want    Record
		wantErr bool
	}{
		{"a flow_record of 88 bytes", rawRecord(m, id), Record{Metrics: m, ID: id}, false},
		{"a short sample", rawRecord(m, id)[:80], Record{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecodeRecord(tt.raw)
			if (err != nil) != tt.wantErr {
				t.Fatalf("DecodeRecord() error = %v, want error %v", err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("DecodeRecord() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestMerge(t *testing.T) {
	a := ID{SrcPort: 1}
	b := ID{SrcPort: 2}
	tests := []struct {
		name  string
		flows map[ID]*Metrics
		id    ID
		m     Metrics
		want  map[ID]Metrics
	}{
		{
			name:  "a new flow",
			flows: map[ID]*Metrics{a: {Packets: 1, Bytes: 10}},
			id:    b,
			m:     Metrics{Packets: 2, Bytes: 20},
			want:  map[ID]Metrics{a: {Packets: 1, Bytes: 10}, b: {Packets: 2, Bytes: 20}},
		},
		{
			name:  "a flow already read, as one the ring buffer sent while the map held it",
			flows: map[ID]*Metrics{a: {Packets: 1, Bytes: 10, StartMonoTimeNs: 5}},
			id:    a,
			m:     Metrics{Packets: 2, Bytes: 20, StartMonoTimeNs: 7},
			want:  map[ID]Metrics{a: {Packets: 3, Bytes: 30, StartMonoTimeNs: 5}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			Merge(tt.flows, tt.id, &tt.m)
			if len(tt.flows) != len(tt.want) {
				t.Fatalf("got %d flows, want %d", len(tt.flows), len(tt.want))
			}
			for id, want := range tt.want {
				if got := tt.flows[id]; got == nil || *got != want {
					t.Errorf("flow %v = %+v, want %+v", id, got, want)
				}
			}
		})
	}
}
