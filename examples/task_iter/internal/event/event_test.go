package event

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"testing"
)

// encode writes rs as the BPF program does.
func encode(rs ...record) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.NativeEndian, rs) // cannot fail for a fixed-size struct
	return buf.Bytes()
}

func TestRead(t *testing.T) {
	sleeping := record{PID: 42, TID: 43, State: 1, Comm: [16]byte{'s', 'l', 'e', 'e', 'p', 0, 'x'}, KstackLen: 2,
		Kstack: [maxStackLen]uint64{7, 8, 9}}
	noStack := record{PID: 1, TID: 1, Comm: [16]byte{'i', 'n', 'i', 't'}, KstackLen: -95}
	tests := []struct {
		name    string
		raw     []byte
		want    []string
		stack   []uint64 // the last task's
		wantErr error
	}{
		{name: "none"},
		{name: "a sleeping task", raw: encode(sleeping), stack: []uint64{7, 8},
			want: []string{"Task Info. Pid: 42. Process Name: sleep. Kernel Stack Len: 2. State: INTERRUPTIBLE"}},
		{name: "two tasks, the second without a stack", raw: encode(sleeping, noStack),
			want: []string{
				"Task Info. Pid: 42. Process Name: sleep. Kernel Stack Len: 2. State: INTERRUPTIBLE",
				"Error getting kernel stack for task. Task Info. Pid: 1. Process Name: init. Kernel Stack Error: -95. State: RUNNING",
			}},
		{name: "part of a task", raw: encode(sleeping)[:Size-1], wantErr: io.ErrUnexpectedEOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := bytes.NewReader(tt.raw)
			var got []string
			var last Task
			for {
				task, err := Read(r)
				if err == io.EOF && tt.wantErr == nil { //nolint:errorlint // Read returns it as it is
					break
				}
				if err != nil {
					if !errors.Is(err, tt.wantErr) || tt.wantErr == nil {
						t.Fatalf("Read error = %v, want %v", err, tt.wantErr)
					}
					return
				}
				got, last = append(got, task.String()), task
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("read\n%q\nwant\n%q", got, tt.want)
			}
			if !slices.Equal(last.KernelStack, tt.stack) {
				t.Errorf("the last task's stack = %v, want %v", last.KernelStack, tt.stack)
			}
		})
	}
}

func TestStateName(t *testing.T) {
	tests := []struct {
		state uint32
		want  string
	}{
		{0, "RUNNING"},
		{0x402, "IDLE"},
		{0x2001, "INTERRUPTIBLE"},
		{0x80, "<unknown>"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := stateName(tt.state); got != tt.want {
				t.Errorf("stateName(%#x) = %q, want %q", tt.state, got, tt.want)
			}
		})
	}
}
