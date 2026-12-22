// Package reader prints the requests the traceparent BPF programs send.
package reader

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/kyleseneker/tinybpf/examples/traceparent/internal/event"
)

// Run prints a line to out for each request in the ring buffer rb, with the time it was read, until the context is
// cancelled.
func Run(ctx context.Context, rb *ebpf.Map, out io.Writer) error {
	rd, err := ringbuf.NewReader(rb)
	if err != nil {
		return fmt.Errorf("create ring buffer reader: %w", err)
	}
	defer func() { _ = rd.Close() }()

	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	fmt.Fprintf(out, "%-8s %-7s %-16s %-21s %-21s %s\n", "TIME", "PID", "COMM", "LOCAL", "PEER", "TRACEPARENT")
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("read ring buffer: %w", err)
		}
		r, err := event.Decode(record.RawSample)
		if err != nil {
			return fmt.Errorf("decode request: %w", err)
		}
		fmt.Fprintf(out, "%-8s %-7d %-16s %-21s %-21s %s\n",
			time.Now().Format(time.TimeOnly), r.Pid, r.CommString(), r.Local(), r.Peer(), r.Traceparent())
	}
}
