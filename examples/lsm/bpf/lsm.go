// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2020, Andrii Nakryiko

// Compiled by TinyGo; see lsm_stub.go for the standard-Go IDE placeholder.
//
// A port of lsm from libbpf-bootstrap (see LICENSE in this directory): a BPF
// LSM program on the bpf hook denies every bpf() system call while attached.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	ePerm    = 1    // EPERM
	maxErrno = 4095 // MAX_ERRNO
)

// lsm_bpf denies bpf() on kernels before 6.15. The hook's arguments are the call's command, attributes, and their
// size, then the verdict of the programs before this one on the hook.
//
//export lsm_bpf
func lsm_bpf(_ unsafe.Pointer, _ int32, _ unsafe.Pointer, _ uint32, ret int32) int32 { //nolint:revive
	return deny(ret)
}

// lsm_bpf_kernel denies bpf() on kernels since 6.15, where the hook also takes whether the kernel made the call.
//
//export lsm_bpf_kernel
func lsm_bpf_kernel(_ unsafe.Pointer, _ int32, _ unsafe.Pointer, _ uint32, _ bool, ret int32) int32 { //nolint:revive
	return deny(ret)
}

// deny denies the bpf() call, unless a program before this one on the hook already returned an error, which it
// keeps. The verifier requires an LSM program to return 0 or an errno, so the earlier verdict is kept only within
// that range.
func deny(ret int32) int32 {
	if ret < 0 && ret >= -maxErrno {
		return ret
	}
	bpf.Printk("LSM: block bpf() worked\x00", 0, 0, 0)
	return -ePerm
}

func main() {}
