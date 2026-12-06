package event

import (
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
)

// encode lays out words as the BPF program writes them, with the 4 bytes of padding perf adds to raw samples.
func encode(words ...uint64) []byte {
	b := make([]byte, len(words)*8+4)
	for i, w := range words {
		binary.NativeEndian.PutUint64(b[i*8:], w)
	}
	return b
}

func TestDecodeSample(t *testing.T) {
	tests := []struct {
		name    string
		raw     []byte
		want    Sample
		wantErr string
	}{
		{
			name: "two user frames",
			raw:  encode(4242<<32|4243, uint64(time.Second), 3, perfContextUser, 0x401000, 0x402000, 77),
			want: Sample{Tgid: 4242, Pid: 4243, OffCPU: time.Second, Stack: []uint64{0x401000, 0x402000}, CgroupID: 77},
		},
		{
			name: "no user frames",
			raw:  encode(1<<32|1, 5, 1, perfContextUser, 0),
			want: Sample{Tgid: 1, Pid: 1, OffCPU: 5, Stack: []uint64{}, CgroupID: 0},
		},
		{
			name:    "too short",
			raw:     encode(1, 2, 1, perfContextUser),
			wantErr: "too short",
		},
		{
			name:    "callchain longer than the sample",
			raw:     encode(1, 2, 9, perfContextUser, 0),
			wantErr: "callchain of 9 entries",
		},
		{
			name:    "callchain without the user marker",
			raw:     encode(1, 2, 1, 0, 0),
			wantErr: "not PERF_CONTEXT_USER",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecodeSample(tt.raw)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Tgid != tt.want.Tgid || got.Pid != tt.want.Pid || got.OffCPU != tt.want.OffCPU ||
				!slices.Equal(got.Stack, tt.want.Stack) || got.CgroupID != tt.want.CgroupID {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestStateName(t *testing.T) {
	tests := []struct {
		state uint32
		want  string
	}{
		{1, "S"},
		{2, "D"},
		{0x80, "0x80"},
	}
	for _, tt := range tests {
		if got := StateName(tt.state); got != tt.want {
			t.Errorf("StateName(%d) = %q, want %q", tt.state, got, tt.want)
		}
	}
}

func TestFrames(t *testing.T) {
	tests := []struct {
		stack []uint64
		want  int
	}{
		{[]uint64{0x1, 0x2, 0, 0}, 2},
		{[]uint64{0x1, 0x2}, 2},
		{[]uint64{0, 0x2}, 0},
	}
	for _, tt := range tests {
		if got := Frames(tt.stack); got != tt.want {
			t.Errorf("Frames(%v) = %d, want %d", tt.stack, got, tt.want)
		}
	}
}
