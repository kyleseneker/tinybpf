// The programs in the sections that no example or other program here is in. The kernel only loads them.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// bpfCoreBpfIterMeta is struct bpf_iter_meta.
type bpfCoreBpfIterMeta struct {
	Seq unsafe.Pointer
}

// numbersIn is the context that a syscall program is given.
type numbersIn struct {
	A, B uint32
}

// see sets result to what a program sees, and returns 0.
func see(value int32) int32 {
	result = uint32(value)
	return 0
}

//export see_kprobe_multi
func see_kprobe_multi(_ unsafe.Pointer, a int32) int32 { return see(a) }

//export see_kretprobe_multi
func see_kretprobe_multi(_ unsafe.Pointer, ret int32) int32 { return see(ret) }

//export see_kprobe_session
func see_kprobe_session(_ unsafe.Pointer, a int32) int32 { return see(a) }

//export see_kretsyscall
func see_kretsyscall(_ unsafe.Pointer, ret int64) int32 { return see(int32(ret)) }

//export see_uretprobe
func see_uretprobe(_ unsafe.Pointer, ret int32) int32 { return see(ret) }

//export see_uprobe_s
func see_uprobe_s(_ unsafe.Pointer, a int32) int32 { return see(a) }

//export see_uretprobe_s
func see_uretprobe_s(_ unsafe.Pointer, ret int32) int32 { return see(ret) }

//export see_uprobe_multi
func see_uprobe_multi(_ unsafe.Pointer, a int32) int32 { return see(a) }

//export see_uretprobe_multi
func see_uretprobe_multi(_ unsafe.Pointer, ret int32) int32 { return see(ret) }

//export see_uprobe_multi_s
func see_uprobe_multi_s(_ unsafe.Pointer, a int32) int32 { return see(a) }

//export see_uretprobe_multi_s
func see_uretprobe_multi_s(_ unsafe.Pointer, ret int32) int32 { return see(ret) }

//export see_uprobe_session
func see_uprobe_session(_ unsafe.Pointer, a int32) int32 { return see(a) }

//export see_uprobe_session_s
func see_uprobe_session_s(_ unsafe.Pointer, a int32) int32 { return see(a) }

//export see_usdt
func see_usdt(ctx *bpf.PtRegs) int32 { return see(int32(ctx.Parm1())) }

//export see_usdt_s
func see_usdt_s(ctx *bpf.PtRegs) int32 { return see(int32(ctx.Parm1())) }

//export see_raw_tp_w
func see_raw_tp_w(_ unsafe.Pointer, _ *bpf.PtRegs, id int64) int32 { return see(int32(id)) }

//export see_raw_tracepoint_w
func see_raw_tracepoint_w(_ unsafe.Pointer, _ *bpf.PtRegs, id int64) int32 { return see(int32(id)) }

//export see_fmod_ret
func see_fmod_ret(_ unsafe.Pointer, a int32, _ *int32, ret int32) int32 { return see(a + ret) }

//export see_fmod_ret_s
func see_fmod_ret_s(_ unsafe.Pointer, a, ret int32) int32 { return see(a + ret) }

//export see_fentry_s
func see_fentry_s(_ unsafe.Pointer, a int32) int32 { return see(a) }

//export see_fexit_s
func see_fexit_s(_ unsafe.Pointer, a, ret int32) int32 { return see(a + ret) }

//export see_lsm_s
func see_lsm_s(_ unsafe.Pointer, command int32) int32 { return see(command) }

//export see_iter_s
func see_iter_s(_ unsafe.Pointer, _ *bpfCoreBpfIterMeta, task *bpfCoreTaskStruct) int32 {
	if task == nil {
		return 0
	}
	return see(task.Tgid)
}

//export see_syscall
func see_syscall(ctx *numbersIn) int32 { return see(int32(ctx.A + ctx.B)) }

//export see_action
func see_action(skb *bpf.SkBuff) int32 { return see(int32(skb.Len)) }

//export see_sk_skb
func see_sk_skb(skb *bpf.SkBuff) int32 {
	see(int32(skb.Len))
	return bpf.SkPass
}

//export see_xdp_frags_cpumap
func see_xdp_frags_cpumap(ctx *bpf.XDPMd) int32 {
	see(int32(ctx.RxQueueIndex))
	return bpf.XDPPass
}
