// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2020 Facebook

// Package bootstrap is what bootstrap.h is to libbpf-bootstrap's bootstrap: the event the BPF program sends user space
// through its ring buffer, declared once, in Go, for both. The BPF program and the event decoder import it, so the
// compiler lays out the event the same for both. It holds only types and constants, as a package with initialization
// TinyGo leaves to run time fails the BPF program's build.
package bootstrap

import "structs"

const (
	// TaskCommLen is the length of a task's command name, as TASK_COMM_LEN is.
	TaskCommLen = 16
	// MaxFilenameLen is the length of the file name an exec event holds.
	MaxFilenameLen = 127
)

// Event is struct event of bootstrap.h: the exec of a process, or its exit, with how long it lived and its exit code.
// HostLayout lays it out as C lays out struct event.
type Event struct {
	_          structs.HostLayout
	Pid        int32
	Ppid       int32
	ExitCode   uint32
	DurationNs uint64
	Comm       [TaskCommLen]byte
	Filename   [MaxFilenameLen]byte
	ExitEvent  bool
}
