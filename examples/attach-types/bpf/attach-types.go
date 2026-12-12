// SPDX-License-Identifier: Apache-2.0
// Ported to Go from chapter7/hello.bpf.c and hello.h in learning-ebpf by Liz Rice, with changes; see LICENSE.

// Compiled by TinyGo; see attach-types_stub.go for the standard-Go IDE placeholder.
//
// A port of chapter 7's hello from learning-ebpf (see LICENSE in this directory): every exec is reported by six
// programs, one of each attach type: a syscall kprobe, a kprobe, fentry, a tracepoint, a BTF-enabled tracepoint, and a
// raw tracepoint.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	taskCommLen = 16
	messageLen  = 12
	pathLen     = 16
)

// event is struct data_t in hello.h, which every program sends.
type event struct {
	Pid     int32
	Uid     int32
	Command [taskCommLen]byte
	Message [messageLen]byte
	Path    [pathLen]byte
}

// output is the perf event array the programs send events through.
var output = bpf.MapDef{
	Type:      bpf.MapTypePerfEventArray,
	KeySize:   4,
	ValueSize: 4,
}

// bpfCoreLinuxBinprm names the struct linux_binprm field this program reads.
type bpfCoreLinuxBinprm struct {
	Filename *byte
}

// bprmCheckArgs is the fentry context for security_bprm_check(struct linux_binprm *bprm): one 8-byte slot per
// argument.
type bprmCheckArgs struct {
	Bprm *bpfCoreLinuxBinprm
}

// sysEnterExecve is the record of the syscalls/sys_enter_execve tracepoint, struct my_syscalls_enter_execve.
type sysEnterExecve struct {
	CommonType         uint16
	CommonFlags        uint8
	CommonPreemptCount uint8
	CommonPid          int32
	SyscallNr          int64
	FilenamePtr        uint64
	ArgvPtr            uint64
	EnvpPtr            uint64
}

// schedProcessExecArgs is the BTF-enabled tracepoint context for sched_process_exec(struct task_struct *p, pid_t
// old_pid, struct linux_binprm *bprm): one 8-byte slot per argument.
type schedProcessExecArgs struct {
	P      unsafe.Pointer
	OldPid int64
	Bprm   *bpfCoreLinuxBinprm
}

// rawTracepointArgs is struct bpf_raw_tracepoint_args, the raw tracepoint context: the tracepoint's arguments,
// untyped.
type rawTracepointArgs struct {
	Args [3]uint64
}

// newEvent returns an event with the current process's pid, uid, and command, and message.
func newEvent(message string) event {
	var data event
	copy(data.Message[:], message)
	data.Pid = int32(bpf.GetCurrentPidTgid() >> 32)
	data.Uid = int32(bpf.GetCurrentUIDGID() & 0xFFFFFFFF)
	bpf.GetCurrentComm(unsafe.Pointer(&data.Command), taskCommLen)
	return data
}

// send sends data through the perf event array on the current CPU.
func send(ctx unsafe.Pointer, data *event) {
	bpf.PerfEventOutput(ctx, unsafe.Pointer(&output), bpf.FCurrentCPU, unsafe.Pointer(data), uint64(unsafe.Sizeof(*data)))
}

// pathAddr returns the address of data's path, to print it with bpf.Printk.
func pathAddr(data *event) uint64 {
	return uint64(uintptr(unsafe.Pointer(&data.Path)))
}

// kprobe_sys_execve reports each exec from a kprobe on the execve system call's function, with the pathname read
// from the system call's arguments.
//
//export kprobe_sys_execve
func kprobe_sys_execve(ctx unsafe.Pointer) int32 { //nolint:revive
	pathname := (*bpf.PtRegs)(ctx).SyscallParm1()
	data := newEvent("sys_execve")
	bpf.ProbeReadUserStr(unsafe.Pointer(&data.Path), pathLen, unsafe.Pointer(uintptr(pathname)))
	bpf.Printk("sys_execve: pathname: %s\x00", pathAddr(&data), 0, 0)
	send(ctx, &data)
	return 0
}

// kprobe_bprm_check reports each exec from a kprobe on security_bprm_check, with the filename read through its
// struct linux_binprm argument in pt_regs.
//
//export kprobe_bprm_check
func kprobe_bprm_check(ctx unsafe.Pointer) int32 { //nolint:revive
	bprm := (*bpfCoreLinuxBinprm)(unsafe.Pointer(uintptr((*bpf.PtRegs)(ctx).Parm1())))
	data := newEvent("kprobe_exec")
	var filename *byte
	bpf.ProbeReadKernel(unsafe.Pointer(&filename), 8, unsafe.Pointer(&bprm.Filename))
	bpf.ProbeReadKernelStr(unsafe.Pointer(&data.Path), pathLen, unsafe.Pointer(filename))
	bpf.Printk("kprobe_exec: bprm->filename: %s\x00", pathAddr(&data), 0, 0)
	send(ctx, &data)
	return 0
}

// fentry_bprm_check reports each exec from fentry on security_bprm_check, reading the filename directly through its
// typed struct linux_binprm argument.
//
//export fentry_bprm_check
func fentry_bprm_check(ctx unsafe.Pointer) int32 { //nolint:revive
	args := (*bprmCheckArgs)(ctx)
	data := newEvent("fentry_exec")
	bpf.ProbeReadKernelStr(unsafe.Pointer(&data.Path), pathLen, unsafe.Pointer(args.Bprm.Filename))
	bpf.Printk("fentry_exec: bprm->filename: %s\x00", pathAddr(&data), 0, 0)
	send(ctx, &data)
	return 0
}

// tp_sys_enter_execve reports each exec from the sys_enter_execve tracepoint, with the filename from its record.
//
//export tp_sys_enter_execve
func tp_sys_enter_execve(ctx unsafe.Pointer) int32 { //nolint:revive
	rec := (*sysEnterExecve)(ctx)
	data := newEvent("tp_execve")
	bpf.ProbeReadUserStr(unsafe.Pointer(&data.Path), pathLen, unsafe.Pointer(uintptr(rec.FilenamePtr)))
	bpf.Printk("tp_execve: filename: %s\x00", pathAddr(&data), 0, 0)
	send(ctx, &data)
	return 0
}

// tp_btf_exec reports each exec from the BTF-enabled sched_process_exec tracepoint, reading the filename directly
// through its typed struct linux_binprm argument.
//
//export tp_btf_exec
func tp_btf_exec(ctx unsafe.Pointer) int32 { //nolint:revive
	args := (*schedProcessExecArgs)(ctx)
	data := newEvent("tp_btf_exec")
	bpf.ProbeReadKernelStr(unsafe.Pointer(&data.Path), pathLen, unsafe.Pointer(args.Bprm.Filename))
	send(ctx, &data)
	return 0
}

// raw_tp_exec reports each exec from the raw sched_process_exec tracepoint, reading the filename through its untyped
// struct linux_binprm argument with bpf_probe_read_kernel.
//
//export raw_tp_exec
func raw_tp_exec(ctx unsafe.Pointer) int32 { //nolint:revive
	bprm := (*bpfCoreLinuxBinprm)(unsafe.Pointer(uintptr((*rawTracepointArgs)(ctx).Args[2])))
	data := newEvent("raw_tp_exec")
	var filename *byte
	bpf.ProbeReadKernel(unsafe.Pointer(&filename), 8, unsafe.Pointer(&bprm.Filename))
	bpf.ProbeReadKernelStr(unsafe.Pointer(&data.Path), pathLen, unsafe.Pointer(filename))
	send(ctx, &data)
	return 0
}

func main() {}
