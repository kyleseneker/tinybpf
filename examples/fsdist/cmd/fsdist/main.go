// Command fsdist summarizes the latency of a file system's operations as histograms, like BCC's libbpf-tools fsdist.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kyleseneker/tinybpf/examples/fsdist/internal/hist"
	"github.com/kyleseneker/tinybpf/examples/fsdist/internal/loader"
)

const usage = `Summarize file system operations latency.

Usage: fsdist [flags] [interval] [count]

EXAMPLES:
    fsdist --type ext4                    # show ext4 operations latency as a histogram
    fsdist --type nfs --pid 1216          # trace nfs operations with PID 1216 only
    fsdist --type xfs 1 10                # trace xfs operations, 1s summaries, 10 times
    fsdist --type btrfs --milliseconds 5  # trace btrfs operation, 5s summaries, milliseconds

`

// forever is the interval and count with none given, as libbpf-tools' fsdist's.
const forever = 99999999

func main() {
	var objectPath, fsName string
	var timestamp bool
	cfg := loader.Config{}
	flag.StringVar(&objectPath, "object", "build/fsdist.bpf.o", "Path to BPF object built by tinybpf.")
	flag.StringVar(&fsName, "type", aliasFS(os.Args[0]), "Which file system to trace, ["+strings.Join(fsNames(), "/")+"].")
	flag.BoolVar(&timestamp, "timestamp", false, "Print a timestamp above each summary.")
	flag.BoolVar(&cfg.Millis, "milliseconds", false, "Bucket latencies in milliseconds.")
	flag.IntVar(&cfg.PID, "pid", 0, "Only trace this process.")
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
	}
	flag.Parse()

	fs, ok := loader.FileSystems[fsName]
	interval, count, err := parseArgs(flag.Args())
	switch {
	case fsName == "":
		err = errors.New("file system type must be specified")
	case !ok:
		err = fmt.Errorf("unknown file system type: %s", fsName)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cfg.FileSystem = fs
	if err := run(objectPath, fsName, cfg, interval, count, timestamp); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// aliasFS returns the file system a command named prog, such as ext4dist, traces, as libbpf-tools' fsdist's aliases
// do, or "" for another name.
func aliasFS(prog string) string {
	fs, ok := strings.CutSuffix(filepath.Base(prog), "dist")
	if _, known := loader.FileSystems[fs]; !ok || !known {
		return ""
	}
	return fs
}

// fsNames returns the names of the file systems fsdist traces, sorted.
func fsNames() []string {
	names := make([]string, 0, len(loader.FileSystems))
	for name := range loader.FileSystems {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// parseArgs returns the interval and count of args, the positional arguments, each forever if not given.
func parseArgs(args []string) (time.Duration, int, error) {
	vals := []int{forever, forever}
	if len(args) > len(vals) {
		return 0, 0, fmt.Errorf("unrecognized positional argument: %s", args[len(vals)])
	}
	for i, arg := range args {
		v, err := strconv.Atoi(arg)
		if err != nil || v <= 0 {
			return 0, 0, fmt.Errorf("invalid %s: %s", [...]string{"interval", "count"}[i], arg)
		}
		vals[i] = v
	}
	return time.Duration(vals[0]) * time.Second, vals[1], nil
}

// run loads and attaches the programs and prints the histograms every interval, count times or until interrupted.
func run(objectPath, fsName string, cfg loader.Config, interval time.Duration, count int, timestamp bool) error {
	loaded, err := loader.LoadAndAttach(objectPath, cfg)
	if err != nil {
		return fmt.Errorf("failed to load/attach: %w", err)
	}
	defer loaded.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	unit := "usecs"
	if cfg.Millis {
		unit = "msecs"
	}
	fmt.Printf("Tracing %s operation latency... Hit Ctrl-C to end.\n", fsName)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range count {
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
		fmt.Println()
		if timestamp {
			fmt.Printf("%-8s\n", time.Now().Format(time.TimeOnly))
		}
		hists, err := loaded.TakeHists()
		if err != nil {
			return err
		}
		printHists(os.Stdout, hists, unit)
		if ctx.Err() != nil {
			break
		}
	}
	return nil
}

// printHists writes each operation's histogram of unit to w, skipping those with no counts, as libbpf-tools' fsdist
// does.
func printHists(w io.Writer, hists [loader.NumOps][loader.Slots]uint32, unit string) {
	for op, h := range hists {
		if h == [loader.Slots]uint32{} {
			continue
		}
		fmt.Fprintf(w, "operation = '%s'\n", loader.Op(op))
		hist.PrintLog2(w, h[:], unit)
		fmt.Fprintln(w)
	}
}
