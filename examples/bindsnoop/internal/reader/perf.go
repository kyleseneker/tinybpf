// Package reader prints bindsnoop events from the perf event array.
package reader

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"

	"github.com/kyleseneker/tinybpf/examples/bindsnoop/internal/event"
)

// Run prints bind events to out, each with the time it was read if timestamp is set, until the context is cancelled.
// It reports lost samples to errOut.
func Run(ctx context.Context, eventsMap *ebpf.Map, out, errOut io.Writer, timestamp bool) error {
	rd, err := perf.NewReader(eventsMap, 16*4096)
	if err != nil {
		return fmt.Errorf("create perf reader: %w", err)
	}
	defer func() { _ = rd.Close() }()

	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	if timestamp {
		fmt.Fprintf(out, "%-8s ", "TIME(s)")
	}
	fmt.Fprintf(out, "%-7s %-16s %-3s %-5s %-5s %-4s %-5s %-48s\n",
		"PID", "COMM", "RET", "PROTO", "OPTS", "IF", "PORT", "ADDR")
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("read perf event: %w", err)
		}
		if record.LostSamples > 0 {
			fmt.Fprintf(errOut, "lost %d events on CPU #%d\n", record.LostSamples, record.CPU)
			continue
		}
		b, err := event.Decode(record.RawSample)
		if err != nil {
			fmt.Fprintf(errOut, "decode error: %v\n", err)
			continue
		}
		if timestamp {
			fmt.Fprintf(out, "%8s ", time.Now().Format(time.TimeOnly))
		}
		fmt.Fprintf(out, "%-7d %-16s %-3d %-5s %-5s %-4d %-5d %-48s\n",
			b.Pid, b.Comm(), b.Ret, b.ProtoName(), b.OptsString(), b.BoundDevIf, b.Port, b.AddrString())
	}
}
