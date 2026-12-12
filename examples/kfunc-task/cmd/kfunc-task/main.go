package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kyleseneker/tinybpf/examples/kfunc-task/internal/loader"
	"github.com/kyleseneker/tinybpf/examples/kfunc-task/internal/reader"
)

func main() {
	var objectPath string
	flag.StringVar(&objectPath, "object", "build/kfunc-task.bpf.o", "Path to BPF object built by tinybpf.")
	flag.Parse()

	if err := run(objectPath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run loads and attaches the program and prints events until interrupted.
func run(objectPath string) error {
	loaded, err := loader.LoadAndAttach(objectPath)
	if err != nil {
		return fmt.Errorf("failed to load/attach: %w", err)
	}
	defer loaded.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	fmt.Fprintf(os.Stdout, "attached fentry/do_sys_openat2; reading events from %s\n", objectPath)
	fmt.Fprintln(os.Stdout, "press Ctrl+C to stop")
	if err := reader.Run(ctx, loaded.Objects.Events, os.Stdout); err != nil {
		return fmt.Errorf("reader error: %w", err)
	}
	return nil
}
