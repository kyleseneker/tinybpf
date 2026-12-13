package event

import (
	"encoding/binary"
	"testing"
)

// record returns a perf record of b, as the BPF program writes it: padded to struct bind_event's size.
func record(b Bind) []byte {
	raw, err := binary.Append(nil, binary.NativeEndian, b)
	if err != nil {
		panic(err)
	}
	return append(raw, make([]byte, Size-len(raw))...)
}

func TestDecode(t *testing.T) {
	bind := Bind{Addr: [16]byte{127, 0, 0, 1}, TsUs: 7, Pid: 4242, BoundDevIf: 1, Ret: -98, Port: 8080, Proto: 6,
		Opts: 0b11000, Ver: 4, Task: [16]byte{'n', 'c'}}
	tests := []struct {
		name    string
		raw     []byte
		want    Bind
		wantErr bool
	}{
		{name: "a record of struct bind_event's size", raw: record(bind), want: bind},
		{name: "a record padded past it", raw: append(record(bind), 0, 0, 0, 0), want: bind},
		{name: "a short record", raw: record(bind)[:Size-1], wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Decode(tt.raw)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Decode error = %v, want error %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("Decode = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestBindComm(t *testing.T) {
	tests := []struct {
		task [16]byte
		want string
	}{
		{[16]byte{'n', 'c'}, "nc"},
		{[16]byte{'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'}, "0123456789abcdef"},
		{[16]byte{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := (Bind{Task: tt.task}).Comm(); got != tt.want {
				t.Errorf("Comm = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBindProtoName(t *testing.T) {
	tests := []struct {
		proto uint16
		want  string
	}{
		{6, "TCP"},
		{17, "UDP"},
		{132, "UNK"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := (Bind{Proto: tt.proto}).ProtoName(); got != tt.want {
				t.Errorf("ProtoName = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBindOptsString(t *testing.T) {
	tests := []struct {
		opts uint8
		want string
	}{
		{0, "....."},
		{0b00001, "F...."},
		{0b00110, ".TN.."},
		{0b11000, "...Rr"},
		{0b11111, "FTNRr"},
		{0b11100000, "....."},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := (Bind{Opts: tt.opts}).OptsString(); got != tt.want {
				t.Errorf("OptsString = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBindAddrString(t *testing.T) {
	tests := []struct {
		name string
		addr [16]byte
		ver  uint8
		want string
	}{
		{"IPv4", [16]byte{127, 0, 0, 1}, 4, "127.0.0.1"},
		{"IPv6", [16]byte{15: 1}, 6, "::1"},
		{"IPv4-mapped IPv6", [16]byte{10: 0xff, 11: 0xff, 12: 10, 15: 1}, 6, "::ffff:10.0.0.1"},
		{"IPv6 any", [16]byte{}, 6, "::"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (Bind{Addr: tt.addr, Ver: tt.ver}).AddrString(); got != tt.want {
				t.Errorf("AddrString = %q, want %q", got, tt.want)
			}
		})
	}
}
