// Command flows attaches OBI's network flow monitor to an interface and prints the flows it aggregates. At each
// interval it reads and empties the flow map, as OBI's userspace does at its cache active timeout, merges in the flows
// the programs sent through the ring buffer, and prints the packets and bytes of each flow. At exit it prints the
// programs' packet counts.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/kyleseneker/tinybpf/examples/flows/internal/flow"
	"github.com/kyleseneker/tinybpf/examples/flows/internal/loader"
)

func main() {
	var (
		objectPath, iface, direction string
		interval                     time.Duration
		cfg                          loader.Config
	)
	flag.StringVar(&objectPath, "object", "build/flows.bpf.o", "Path to BPF object built by tinybpf.")
	flag.StringVar(&iface, "iface", "lo", "Interface to monitor.")
	flag.StringVar(&direction, "direction", "both", "Packets to monitor: ingress, egress, or both.")
	flag.DurationVar(&interval, "i", 5*time.Second, "How often to read and print the flows.")
	var maxFlows, sampling uint
	flag.UintVar(&maxFlows, "max-flows", 5000, "How many flows the flow map holds.")
	flag.UintVar(&sampling, "sampling", 0, "When not 0, monitor 1 in this many packets.")
	flag.BoolVar(&cfg.PortGuessing, "port-guessing", false, "Guess the direction of a flow without TCP flags from its ports.")
	flag.BoolVar(&cfg.TraceMessages, "trace-messages", false, "Print failed insertions to the kernel trace pipe.")
	flag.Parse()

	switch direction {
	case "ingress":
		cfg.Ingress = true
	case "egress":
		cfg.Egress = true
	case "both":
		cfg.Ingress, cfg.Egress = true, true
	default:
		fmt.Fprintf(os.Stderr, "-direction %q is not ingress, egress, or both\n", direction)
		os.Exit(2)
	}
	if maxFlows == 0 || maxFlows > 1<<24 || sampling > 1<<31 {
		fmt.Fprintln(os.Stderr, "-max-flows must be from 1 to 2^24, and -sampling at most 2^31")
		os.Exit(2)
	}
	cfg.CacheMaxFlows = uint32(maxFlows)
	cfg.Sampling = uint32(sampling)

	if err := run(objectPath, iface, interval, cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run attaches the programs to iface and prints the flows every interval until interrupted.
func run(objectPath, iface string, interval time.Duration, cfg loader.Config) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	loaded, err := loader.LoadAndAttach(objectPath, ifc.Index, cfg)
	if err != nil {
		return fmt.Errorf("failed to load/attach: %w", err)
	}
	defer loaded.Close()
	objs := loaded.Objects

	rd, err := ringbuf.NewReader(objs.DirectFlows)
	if err != nil {
		return fmt.Errorf("open ring buffer: %w", err)
	}
	defer func() { _ = rd.Close() }()
	records := make(chan flow.Record)
	go readRecords(rd, records)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	fmt.Printf("Monitoring flows on %s... Hit Ctrl-C to end.\n", iface)
	fmt.Printf("%-8s %-6s %-22s %-22s %-7s %-4s %10s %12s %s\n",
		"TIME", "PROTO", "SRC", "DST", "DIR", "INIT", "PACKETS", "BYTES", "FLAGS")
	flows := map[flow.ID]*flow.Metrics{}
	direct := map[uint8]int{} // flows sent through the ring buffer, by the errno of their failed insertion
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case r := <-records:
			flow.Merge(flows, r.ID, &r.Metrics)
			direct[r.Metrics.Errno]++
		case <-ticker.C:
			if err := evict(objs, flows); err != nil {
				return err
			}
		case <-ctx.Done():
			if err := evict(objs, flows); err != nil {
				return err
			}
			stats, err := flow.SumPacketCounts(objs.FlowPacketStats)
			if err != nil {
				return fmt.Errorf("read packet counts: %w", err)
			}
			fmt.Printf("packets: %d total, %d ignored, %d collisions\n", stats.Total, stats.Ignored, stats.Collisions)
			fmt.Printf("flows sent through the ring buffer: %s\n", errnoCounts(direct))
			return nil
		}
	}
}

// errnoCounts returns the number of flows sent through the ring buffer, followed by the count for each errno of their
// failed insertions, most frequent first, as in "3 (errno 16: 2, errno 7: 1)".
func errnoCounts(direct map[uint8]int) string {
	total := 0
	errnos := make([]uint8, 0, len(direct))
	for e, n := range direct {
		total += n
		errnos = append(errnos, e)
	}
	if total == 0 {
		return "0"
	}
	sort.Slice(errnos, func(i, j int) bool {
		if direct[errnos[i]] != direct[errnos[j]] {
			return direct[errnos[i]] > direct[errnos[j]]
		}
		return errnos[i] < errnos[j]
	})
	parts := make([]string, len(errnos))
	for i, e := range errnos {
		parts[i] = fmt.Sprintf("errno %d: %d", e, direct[e])
	}
	return fmt.Sprintf("%d (%s)", total, strings.Join(parts, ", "))
}

// readRecords sends the flows in the ring buffer to records until rd is closed.
func readRecords(rd *ringbuf.Reader, records chan<- flow.Record) {
	for {
		rec, err := rd.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		r, err := flow.DecodeRecord(rec.RawSample)
		if err != nil {
			continue
		}
		records <- r
	}
}

// evict reads and empties the flow map, merging its flows into flows, and prints and forgets them all.
func evict(objs *loader.Objects, flows map[flow.ID]*flow.Metrics) error {
	if err := flow.LookupAndDelete(objs.AggregatedFlows, flows); err != nil {
		return fmt.Errorf("read flows: %w", err)
	}
	ids := make([]flow.ID, 0, len(flows))
	for id := range flows {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return flows[ids[i]].StartMonoTimeNs < flows[ids[j]].StartMonoTimeNs })
	now := time.Now().Format(time.TimeOnly)
	for _, id := range ids {
		m := flows[id]
		fmt.Printf("%-8s %-6s %-22s %-22s %-7s %-4s %10d %12d %s\n",
			now, id.Protocol(), id.Src(), id.Dst(), m.Direction(), m.InitiatedBy(), m.Packets, m.Bytes, m.FlagNames())
	}
	clear(flows)
	return nil
}
