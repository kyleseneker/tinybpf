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

// unlinkatArgs is the fentry context for do_unlinkat(int dfd, struct filename *name): one 8-byte slot per argument.
type unlinkatArgs struct {
	Dfd  int64
	Name *bpfCoreFilename
}

// unlinkatExitArgs is the fexit context for do_unlinkat: the arguments, then the return value.
type unlinkatExitArgs struct {
	Dfd  int64
	Name *bpfCoreFilename
	Ret  int64
}

// do_unlinkat prints the pid and filename of each unlink and saves the filename for do_unlinkat_exit.
//
//export do_unlinkat
func do_unlinkat(ctx unsafe.Pointer) int32 { //nolint:revive
	args := (*unlinkatArgs)(ctx)
	id := bpf.GetCurrentPidTgid()
	tid := uint32(id)
	bpf.Printk(entryFormat, id>>32, uint64(uintptr(unsafe.Pointer(args.Name.Name))), 0)

	var name [filenameLen]byte
	bpf.ProbeReadKernelStr(unsafe.Pointer(&name), filenameLen, unsafe.Pointer(args.Name.Name))
	names.Update(&tid, &name, bpf.Any)
	return 0
}

// do_unlinkat_exit prints the pid, saved filename, and return value of each unlink.
//
//export do_unlinkat_exit
func do_unlinkat_exit(ctx unsafe.Pointer) int32 { //nolint:revive
	args := (*unlinkatExitArgs)(ctx)
	id := bpf.GetCurrentPidTgid()
	tid := uint32(id)
	name := names.Lookup(&tid)
	if name == nil {
		return 0
	}
	// The unlink function returns an int; the upper half of the 8-byte slot is not part of it.
	ret := int64(int32(args.Ret))
	bpf.Printk(exitFormat, id>>32, uint64(uintptr(unsafe.Pointer(name))), uint64(ret))
	names.Delete(&tid)
	return 0
}

func main() {}
