package event

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// encode writes e as the BPF program sends it.
func encode(e Event) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.NativeEndian, e) // cannot fail for a fixed-size struct
	return buf.Bytes()
}

func TestDecode(t *testing.T) {
	tests := []struct {
		name    string
		raw     []byte
		want    Event
		wantErr bool
	}{
		{name: "found", raw: encode(Event{PID: 12345, Found: 1}), want: Event{PID: 12345, Found: 1}},
		{name: "not found", raw: encode(Event{PID: 7}), want: Event{PID: 7}},
		{name: "short", raw: make([]byte, Size-1), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Decode(tt.raw)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("Decode() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
