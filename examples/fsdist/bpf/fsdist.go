// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2021 Wenbo Zhang
// Copyright (c) 2021 Hengqi Chen

// Compiled by TinyGo; see fsdist_stub.go for the standard-Go IDE placeholder.
//
// A port of fsdist from BCC's libbpf-tools (see LICENSE in this directory): a
// pair of programs for each file system operation times it, from entry to
// return, into a log2 histogram per operation. Each pair is there twice, as
// fentry and fexit and as kprobe and kretprobe, on the VFS function the
// operation goes through, and the loader keeps the pairs the kernel can attach,
// retargeted at the file system's functions.

//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	maxEntries = 10240
	maxSlots   = 32
)

// The operations fsdist times, as enum fs_file_op numbers them.
const (
	opRead = iota
	opWrite
	opOpen
	opFsync
	opGetattr
	opMax
)

// targetPid and inMs are set by the loader before load, read-only once loaded, as C's const volatile options.
//
// targetPid, when not 0, is the only process timed.
//
//go:section .rodata
var targetPid int32

// inMs, when true, buckets the latencies in milliseconds, not microseconds.
//
//go:section .rodata
var inMs bool

// starts holds the time each thread entered the operation it is in.
var starts = bpf.Map[uint32, uint64]{Type: bpf.MapTypeHash, MaxEntries: maxEntries}

// hist mirrors struct hist in fsdist.h: the count of latencies in each power-of-two bucket.
type hist struct {
	Slots [maxSlots]uint32
}

// hists holds each operation's histogram, which userspace reads and clears.
var hists [opMax]hist

// log2 returns the floor of the base-2 logarithm of v, or 0 for 0, as bits.bpf.h computes it.
func log2(v uint32) uint64 {
	r := b2u(v > 0xFFFF) << 4
	v >>= r
	shift := b2u(v > 0xFF) << 3
	v >>= shift
	r |= shift
	shift = b2u(v > 0xF) << 2
	v >>= shift
	r |= shift
	shift = b2u(v > 0x3) << 1
	v >>= shift
	r |= shift
	r |= v >> 1
	return uint64(r)
}

// log2l is log2 of a 64-bit v.
func log2l(v uint64) uint64 {
	if hi := uint32(v >> 32); hi != 0 {
		return log2(hi) + 32
	}
	return log2(uint32(v))
}

// b2u returns 1 for true and 0 for false, as C converts a comparison.
func b2u(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

// probeEntry records when the current thread, of targetPid or of any process, entered an operation.
func probeEntry() int32 {
	pidTgid := bpf.GetCurrentPidTgid()
	pid := uint32(pidTgid >> 32)
	tid := uint32(pidTgid)
	if targetPid != 0 && uint32(targetPid) != pid {
		return 0
	}
	ts := bpf.KtimeGetNs()
	starts.Update(&tid, &ts, bpf.Any)
	return 0
}

// probeReturn counts the latency of the operation op the current thread returns from in op's histogram.
func probeReturn(op uint32) int32 {
	tid := uint32(bpf.GetCurrentPidTgid())
	ts := bpf.KtimeGetNs()
	tsp := starts.Lookup(&tid)
	if tsp == nil {
		return 0
	}
	if delta := int64(ts - *tsp); op < opMax && delta >= 0 {
		if inMs {
			delta /= 1000000
		} else {
			delta /= 1000
		}
		slot := log2l(uint64(delta))
		if slot >= maxSlots {
			slot = maxSlots - 1
		}
		atomic.AddUint32(&hists[op].Slots[slot], 1)
	}
	starts.Delete(&tid)
	return 0
}

// The kprobe and kretprobe on the file system's functions.

//export file_read_entry
func file_read_entry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export file_read_exit
func file_read_exit(unsafe.Pointer) int32 { return probeReturn(opRead) } //nolint:revive // C program name

//export file_write_entry
func file_write_entry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export file_write_exit
func file_write_exit(unsafe.Pointer) int32 { return probeReturn(opWrite) } //nolint:revive // C program name

//export file_open_entry
func file_open_entry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export file_open_exit
func file_open_exit(unsafe.Pointer) int32 { return probeReturn(opOpen) } //nolint:revive // C program name

//export file_sync_entry
func file_sync_entry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export file_sync_exit
func file_sync_exit(unsafe.Pointer) int32 { return probeReturn(opFsync) } //nolint:revive // C program name

//export getattr_entry
func getattr_entry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export getattr_exit
func getattr_exit(unsafe.Pointer) int32 { return probeReturn(opGetattr) } //nolint:revive // C program name

// The fentry and fexit programs on the file system's functions.

//export file_read_fentry
func file_read_fentry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export file_read_fexit
func file_read_fexit(unsafe.Pointer) int32 { return probeReturn(opRead) } //nolint:revive // C program name

//export file_write_fentry
func file_write_fentry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export file_write_fexit
func file_write_fexit(unsafe.Pointer) int32 { return probeReturn(opWrite) } //nolint:revive // C program name

//export file_open_fentry
func file_open_fentry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export file_open_fexit
func file_open_fexit(unsafe.Pointer) int32 { return probeReturn(opOpen) } //nolint:revive // C program name

//export file_sync_fentry
func file_sync_fentry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export file_sync_fexit
func file_sync_fexit(unsafe.Pointer) int32 { return probeReturn(opFsync) } //nolint:revive // C program name

//export getattr_fentry
func getattr_fentry(unsafe.Pointer) int32 { return probeEntry() } //nolint:revive // C program name

//export getattr_fexit
func getattr_fexit(unsafe.Pointer) int32 { return probeReturn(opGetattr) } //nolint:revive // C program name

func main() {}
