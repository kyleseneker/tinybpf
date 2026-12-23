// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2021 Sartura

// Compiled by TinyGo; see fentry_stub.go for the standard-Go IDE placeholder.
//
// A port of fentry from libbpf-bootstrap (see LICENSE in this directory): an
// fentry and an fexit program on the kernel's unlink function print each
// unlink and its result to the kernel trace pipe.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// Format strings for bpf.Printk must end in a NUL byte.
const (
	entryFormat = "fentry: pid = %d, filename = %s\n\x00"
	exitFormat  = "fexit: pid = %d, filename = %s, ret = %ld\n\x00"
)

const (
	filenameLen = 256
)

// names holds each thread's filename from fentry until fexit. Before Linux 7.0 the unlink function releases the
// struct filename before it returns, so fexit cannot read it there.
var names = bpf.Map[uint32, [filenameLen]byte]{
	Type:       bpf.MapTypeHash,
	MaxEntries: 10240,
}

// bpfCoreFilename names the struct filename field this program reads.
type bpfCoreFilename struct {
	Name *byte
}

// do_unlinkat prints the pid and filename of each unlink and saves the filename for do_unlinkat_exit.
//
//export do_unlinkat
func do_unlinkat(_ unsafe.Pointer, _ int32, name *bpfCoreFilename) int32 { //nolint:revive
	id := bpf.GetCurrentPidTgid()
	tid := uint32(id)
	bpf.Printk(entryFormat, id>>32, uint64(uintptr(unsafe.Pointer(name.Name))), 0)

	var filename [filenameLen]byte
	bpf.ProbeReadKernelStr(unsafe.Pointer(&filename), filenameLen, unsafe.Pointer(name.Name))
	names.Update(&tid, &filename, bpf.Any)
	return 0
}

// do_unlinkat_exit prints the pid, saved filename, and return value of each unlink.
//
//export do_unlinkat_exit
func do_unlinkat_exit(_ unsafe.Pointer, _ int32, _ *bpfCoreFilename, ret int32) int32 { //nolint:revive
	id := bpf.GetCurrentPidTgid()
	tid := uint32(id)
	filename := names.Lookup(&tid)
	if filename == nil {
		return 0
	}
	bpf.Printk(exitFormat, id>>32, uint64(uintptr(unsafe.Pointer(filename))), uint64(ret))
	names.Delete(&tid)
	return 0
}

func main() {}
