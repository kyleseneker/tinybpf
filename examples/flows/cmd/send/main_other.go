//go:build !linux

// Command send needs Linux, to pin its senders to CPUs.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "send requires Linux")
	os.Exit(1)
}
