// Command off_cpu records how long tasks wait off the CPU, and from which user stack, like perf record --off-cpu.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/perf"

	"github.com/kyleseneker/tinybpf/examples/off_cpu/internal/event"
	"github.com/kyleseneker/tinybpf/examples/off_cpu/internal/loader"
)

// maxStacks is how many frames a stack in the stacks map holds, as MAX_STACKS.
const maxStacks = 32

func main() {
	var objectPath string
	var pid uint
	var threshMs, seconds uint64
	var cgroups bool
	flag.StringVar(&objectPath, "object", "build/off_cpu.bpf.o", "Path to BPF object built by tinybpf.")
	flag.UintVar(&pid, "p", 0, "Record only this process and the processes it forks.")
	flag.Uint64Var(&threshMs, "t", 500, "Report waits of at least this many ms as they end; sum shorter ones.")
	flag.Uint64Var(&seconds, "d", 0, "Record for this many seconds, or until interrupted when 0.")
	flag.BoolVar(&cgroups, "cgroup", false, "Report each wait's cgroup id, as perf's --all-cgroups.")
	flag.Parse()

	err := run(os.Stdout, objectPath, uint32(pid), time.Duration(threshMs)*time.Millisecond,
		time.Duration(seconds)*time.Second, cgroups)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run records until interrupted or for duration, printing each long wait as it ends and the totals at the end, with
// cgroups each one's cgroup id.
func run(w io.Writer, objectPath string, pid uint32, thresh, duration time.Duration, cgroups bool) error {
	loaded, err := loader.LoadAndAttach(objectPath, pid, thresh, cgroups)
	if err != nil {
		return fmt.Errorf("failed to load/attach: %w", err)
	}
	defer loaded.Close()
	objs := loaded.Objects

	rd, err := perf.NewReader(objs.OffcpuOutput, os.Getpagesize()*16)
	if err != nil {
		return fmt.Errorf("open perf reader: %w", err)
	}
	defer func() { _ = rd.Close() }()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if duration > 0 {
		ctx, cancel = context.WithTimeout(ctx, duration)
		defer cancel()
	}
	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	fmt.Fprintf(w, "Recording off-CPU time; waits of at least %v as they end, shorter ones at exit.\n", thresh)
	fmt.Fprintf(w, "%-8s %-7s %-7s %11s ", "TIME", "TGID", "PID", "OFF-CPU(ms)")
	endLine(w, cgroups, "FRAMES", "CGROUP")
	for {
		rec, err := rd.Read()
		if errors.Is(err, perf.ErrClosed) {
			break
		}
		if err != nil {
			return fmt.Errorf("read sample: %w", err)
		}
		if rec.LostSamples > 0 {
			fmt.Fprintf(w, "lost %d samples\n", rec.LostSamples)
			continue
		}
		s, err := event.DecodeSample(rec.RawSample)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "%-8s %-7d %-7d %11d ", time.Now().Format("15:04:05"), s.Tgid, s.Pid, s.OffCPU.Milliseconds())
		endLine(w, cgroups, len(s.Stack), s.CgroupID)
	}
	return printTotals(w, objs.OffCPU, objs.Stacks, cgroups)
}

// endLine ends a line with its FRAMES column and, when cgroups are recorded, its CGROUP column.
func endLine(w io.Writer, cgroups bool, frames, cgroup any) {
	if cgroups {
		fmt.Fprintf(w, "%-6v %v\n", frames, cgroup)
		return
	}
	fmt.Fprintf(w, "%v\n", frames)
}

// total is a sum of waits shorter than the threshold.
type total struct {
	key    event.Key
	offCPU time.Duration
	frames int
}

// printTotals prints the sums of the shorter waits, longest first, with cgroups each one's cgroup id.
func printTotals(w io.Writer, offCPU, stacks *ebpf.Map, cgroups bool) error {
	var totals []total
	var key event.Key
	var ns uint64
	iter := offCPU.Iterate()
	for iter.Next(&key, &ns) {
		var stack [maxStacks]uint64
		frames := 0
		if err := stacks.Lookup(key.StackID, &stack); err == nil {
			frames = event.Frames(stack[:])
		}
		totals = append(totals, total{key: key, offCPU: time.Duration(ns), frames: frames})
	}
	if err := iter.Err(); err != nil {
		return fmt.Errorf("read totals: %w", err)
	}
	slices.SortFunc(totals, func(a, b total) int { return cmp.Compare(b.offCPU, a.offCPU) })

	fmt.Fprintf(w, "\n%-7s %-7s %-5s %11s ", "TGID", "PID", "STATE", "OFF-CPU(ms)")
	endLine(w, cgroups, "FRAMES", "CGROUP")
	for _, t := range totals {
		fmt.Fprintf(w, "%-7d %-7d %-5s %11d ", t.key.Tgid, t.key.Pid, event.StateName(t.key.State),
			t.offCPU.Milliseconds())
		endLine(w, cgroups, t.frames, t.key.CgroupID)
	}
	return nil
}
