// Command traceparent prints the W3C trace context of each HTTP/1 request that the processes of this machine receive
// over plain TCP, as OpenTelemetry eBPF Instrumentation finds it to put a request in the trace its client started.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kyleseneker/tinybpf/examples/traceparent/internal/loader"
	"github.com/kyleseneker/tinybpf/examples/traceparent/internal/reader"
)

func main() {
	objectPath := flag.String("object", "build/traceparent.bpf.o", "Path to BPF object built by tinybpf.")
	flag.Parse()

	if err := run(*objectPath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run loads and attaches the programs and prints requests until interrupted.
func run(objectPath string) error {
	loaded, err := loader.LoadAndAttach(objectPath)
	if err != nil {
		return err
	}
	defer loaded.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return reader.Run(ctx, loaded.Objects.Requests, os.Stdout)
}
