package event

import (
	"encoding/binary"
	"strings"
	"testing"
)

// request is a request over IPv4, as the BPF program fills it in.
var request = Request{
	SAddr:    [16]byte{10: 0xff, 0xff, 127, 0, 0, 1},
	DAddr:    [16]byte{10: 0xff, 0xff, 192, 0, 2, 7},
	SPort:    8080,
	DPort:    40000,
	Pid:      1234,
	TraceID:  [16]byte{0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36},
	ParentID: [8]byte{0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7},
	Flags:    1,
	Comm:     [16]byte{'n', 'g', 'i', 'n', 'x'},
}

func TestDecode(t *testing.T) {
	raw, err := binary.Append(nil, binary.LittleEndian, request)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		raw     []byte
		want    Request
		wantErr string
	}{
		{name: "request", raw: raw, want: request},
		{name: "short", raw: raw[:Size-1], wantErr: "record is 83 bytes, want 84"},
		{name: "long", raw: append(raw[:Size:Size], 0), wantErr: "record is 85 bytes, want 84"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Decode(tt.raw)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestRequestLocal(t *testing.T) {
	v6 := Request{SAddr: [16]byte{15: 1}, SPort: 443}
	for _, tt := range []struct {
		name string
		r    Request
		want string
	}{
		{"IPv4", request, "127.0.0.1:8080"},
		{"IPv6", v6, "[::1]:443"},
	} {
		if got := tt.r.Local().String(); got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestRequestPeer(t *testing.T) {
	if got, want := request.Peer().String(), "192.0.2.7:40000"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestRequestCommString(t *testing.T) {
	full := Request{Comm: [16]byte([]byte("sixteen-byte-com"))}
	for _, tt := range []struct {
		r    Request
		want string
	}{{request, "nginx"}, {full, "sixteen-byte-com"}, {Request{}, ""}} {
		if got := tt.r.CommString(); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

func TestRequestTraceparent(t *testing.T) {
	if got, want := request.Traceparent(), "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
