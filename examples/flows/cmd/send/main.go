//go:build linux

// Command send sends one UDP flow over loopback from several CPUs at once, as OBI's concurrent flow count test does,
// for the smoke test to compare with what flows counts. Each sender is pinned to a CPU and calls write itself, since
// writes through one net.Conn are serialized on the socket's lock and would never reach the programs on two CPUs at
// once.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// headerLen is the Ethernet, IPv4, and UDP headers of a packet on loopback.
const headerLen = 14 + 20 + 8

func main() {
	d := flag.Duration("for", 2*time.Second, "How long to send.")
	maxCPUs := flag.Int("cpus", 4, "How many CPUs to send from.")
	payload := flag.Int("payload", 64, "Bytes of UDP payload in each packet.")
	flag.Parse()

	if err := run(*d, *maxCPUs, *payload); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run sends from up to maxCPUs CPUs for d and prints the flow and the packets sent.
func run(d time.Duration, maxCPUs, payload int) error {
	cpus, err := allowedCPUs(maxCPUs)
	if err != nil {
		return err
	}
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()
	client, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	raw, err := client.SyscallConn()
	if err != nil {
		return err
	}

	var sent atomic.Uint64
	var wg sync.WaitGroup
	deadline := time.Now().Add(d)
	buf := make([]byte, payload)
	errs := make(chan error, len(cpus))
	for _, cpu := range cpus {
		wg.Go(func() {
			// The programs run on the sending CPU.
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			var set unix.CPUSet
			set.Set(cpu)
			if err := unix.SchedSetaffinity(0, &set); err != nil {
				errs <- fmt.Errorf("pin sender to CPU %d: %w", cpu, err)
				return
			}
			for time.Now().Before(deadline) {
				var werr error
				if err := raw.Control(func(fd uintptr) { _, werr = unix.Write(int(fd), buf) }); err == nil && werr == nil {
					sent.Add(1)
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return err
	}
	fmt.Printf("sent %d packets of %d bytes from %d CPUs: %s -> %s\n",
		sent.Load(), headerLen+payload, len(cpus), client.LocalAddr(), srv.LocalAddr())
	return nil
}

// allowedCPUs returns up to n of the CPUs this process may run on.
func allowedCPUs(n int) ([]int, error) {
	var allowed unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		return nil, err
	}
	var cpus []int
	for cpu := 0; cpu < 1024 && len(cpus) < n; cpu++ {
		if allowed.IsSet(cpu) {
			cpus = append(cpus, cpu)
		}
	}
	return cpus, nil
}
