// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2023 Meta

// Command task_iter prints the pid, name, kernel stack depth, and state of each task, or of each task of the process
// whose pid it is given, from an iterator program, like task_iter from libbpf-bootstrap.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/kyleseneker/tinybpf/examples/task_iter/internal/event"
	"github.com/kyleseneker/tinybpf/examples/task_iter/internal/loader"
)

func main() {
	var objectPath string
	flag.StringVar(&objectPath, "object", "build/task_iter.bpf.o", "Path to BPF object built by tinybpf.")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: task_iter [-object path] [pid]")
		flag.PrintDefaults()
	}
	flag.Parse()

	if err := run(objectPath, flag.Arg(0), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run prints to out each task of the process pid names, or every task if it is "".
func run(objectPath, pid string, out io.Writer) error {
	var filter int64
	if pid != "" {
		var err error
		if filter, err = strconv.ParseInt(pid, 10, 32); err != nil || filter < 0 {
			return fmt.Errorf("failed to parse pid %q", pid)
		}
	}
	loaded, err := loader.LoadAndAttach(objectPath, int32(filter))
	if err != nil {
		return err
	}
	defer loaded.Close()

	tasks, err := loaded.Iter.Open()
	if err != nil {
		return fmt.Errorf("open the task iterator: %w", err)
	}
	defer func() { _ = tasks.Close() }()
	r := bufio.NewReader(tasks)
	for {
		task, err := event.Read(r)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(out, task)
	}
}
