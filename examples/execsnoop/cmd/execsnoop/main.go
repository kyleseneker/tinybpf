// Command execsnoop traces new processes via execve, like BCC's libbpf-tools execsnoop.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/kyleseneker/tinybpf/examples/execsnoop/internal/loader"
	"github.com/kyleseneker/tinybpf/examples/execsnoop/internal/reader"
)

func main() {
	var objectPath string
	cfg := loader.Config{}
	flag.StringVar(&objectPath, "object", "build/execsnoop.bpf.o", "Path to BPF object built by tinybpf.")
	flag.Int64Var(&cfg.UID, "uid", -1, "Only show processes run by this uid.")
	flag.BoolVar(&cfg.IncludeFailed, "failed", false, "Also show failed exec calls.")
	flag.IntVar(&cfg.MaxArgs, "max-args", 20, fmt.Sprintf("Maximum number of arguments to capture (1-%d).", loader.MaxArgsLimit))
	flag.Parse()

	if err := run(objectPath, cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run loads and attaches the programs and prints events until interrupted.
func run(objectPath string, cfg loader.Config) error {
	loaded, err := loader.LoadAndAttach(objectPath, cfg)
	if err != nil {
		return fmt.Errorf("failed to load/attach: %w", err)
	}
	defer loaded.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := reader.Run(ctx, loaded.Objects.Events, os.Stdout, cfg.MaxArgs); err != nil {
		return fmt.Errorf("reader error: %w", err)
	}
	return nil
}
