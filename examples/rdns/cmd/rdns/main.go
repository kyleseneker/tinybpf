// Command rdns attaches OBI's reverse DNS tracker to an interface and prints the host name and IPv4 addresses of each
// DNS response the interface receives, as OBI stores them to name the addresses of the flows it reports.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/kyleseneker/tinybpf/examples/rdns/internal/dns"
	"github.com/kyleseneker/tinybpf/examples/rdns/internal/loader"
)

func main() {
	objectPath := flag.String("object", "build/rdns.bpf.o", "Path to BPF object built by tinybpf.")
	ifaceName := flag.String("iface", "lo", "Interface to attach to.")
	debug := flag.Bool("debug", false, "Print what the programs find to the kernel trace pipe.")
	flag.Parse()

	if err := run(*objectPath, *ifaceName, *debug); err != nil {
		log.Fatal(err)
	}
}

// run attaches the programs to the named interface and prints each DNS response they send until interrupted.
func run(objectPath, ifaceName string, debug bool) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("lookup network iface %q: %w", ifaceName, err)
	}
	loaded, err := loader.LoadAndAttach(objectPath, iface.Index, debug)
	if err != nil {
		return err
	}
	defer loaded.Close()

	rd, err := ringbuf.NewReader(loaded.Objects.RingBuffer)
	if err != nil {
		return fmt.Errorf("open ring buffer: %w", err)
	}
	defer func() { _ = rd.Close() }()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	fmt.Printf("Tracing DNS responses on %s... Hit Ctrl-C to end.\n", iface.Name)
	fmt.Printf("%-8s %-30s %s\n", "TIME", "HOST", "IPS")
	var record ringbuf.Record
	for {
		if err := rd.ReadInto(&record); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil
			}
			log.Printf("reading from ring buffer: %v", err)
			continue
		}
		if entry := dns.Parse(record.RawSample); entry != nil {
			fmt.Println(formatEntry(time.Now(), entry))
		}
	}
}

// formatEntry returns the line rdns prints for entry, received at t.
func formatEntry(t time.Time, entry *dns.Entry) string {
	return fmt.Sprintf("%-8s %-30s %s", t.Format(time.TimeOnly), entry.HostName, strings.Join(entry.IPs, ","))
}
