// Command bindsnoop traces the binds of IPv4 and IPv6 sockets, like BCC's libbpf-tools bindsnoop.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/kyleseneker/tinybpf/examples/bindsnoop/internal/loader"
	"github.com/kyleseneker/tinybpf/examples/bindsnoop/internal/reader"
)

const usage = `Trace bind syscalls.

Socket options are reported as:
  SOL_IP     IP_FREEBIND              F....
  SOL_IP     IP_TRANSPARENT           .T...
  SOL_IP     IP_BIND_ADDRESS_NO_PORT  ..N..
  SOL_SOCKET SO_REUSEADDR             ...R.
  SOL_SOCKET SO_REUSEPORT             ....r

`

func main() {
	var objectPath, ports string
	var timestamp bool
	cfg := loader.Config{}
	flag.StringVar(&objectPath, "object", "build/bindsnoop.bpf.o", "Path to BPF object built by tinybpf.")
	flag.BoolVar(&timestamp, "timestamp", false, "Include a timestamp on each line.")
	flag.BoolVar(&cfg.IncludeFailed, "failed", false, "Include failed binds.")
	flag.IntVar(&cfg.PID, "pid", 0, "Only trace this process.")
	flag.StringVar(&ports, "ports", "", "Only trace binds to these ports, comma-separated.")
	flag.StringVar(&cfg.Cgroup, "cgroup", "", "Only trace tasks under this cgroup v2 directory.")
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
	}
	flag.Parse()

	var err error
	if cfg.Ports, err = parsePorts(ports); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := run(objectPath, cfg, timestamp); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// parsePorts returns the ports of s, a comma-separated list, or none if s is empty.
func parsePorts(s string) ([]uint16, error) {
	if s == "" {
		return nil, nil
	}
	var ports []uint16
	for field := range strings.SplitSeq(s, ",") {
		port, err := strconv.ParseUint(field, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("invalid ports: %s", s)
		}
		ports = append(ports, uint16(port))
	}
	return ports, nil
}

// run loads and attaches the programs and prints events until interrupted.
func run(objectPath string, cfg loader.Config, timestamp bool) error {
	loaded, err := loader.LoadAndAttach(objectPath, cfg)
	if err != nil {
		return fmt.Errorf("failed to load/attach: %w", err)
	}
	defer loaded.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := reader.Run(ctx, loaded.Objects.Events, os.Stdout, os.Stderr, timestamp); err != nil {
		return fmt.Errorf("reader error: %w", err)
	}
	return nil
}
