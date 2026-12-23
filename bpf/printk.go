package bpf

import "unsafe"

// Printk writes to the kernel trace pipe, /sys/kernel/tracing/trace_pipe, like libbpf's bpf_printk with up to
// three arguments. format must be a string constant that ends in the NUL byte the kernel requires:
//
//	bpf.Printk("pid %d, ret %d\n\x00", pid, uint64(ret), 0)
func Printk(format string, arg1, arg2, arg3 uint64) int64 {
	data := unsafe.Pointer(unsafe.StringData(format)) //nolint:gosec // the kernel reads the format at this address
	size := uint32(len(format))                       //nolint:gosec // a format string is far shorter than 4 GiB
	return TracePrintk(data, size, arg1, arg2, arg3)
}

// SeqPrint writes to seq, the struct seq_file of an iterator program's context, which user space reads, as libbpf's
// BPF_SEQ_PRINTF does. format must be a string constant that ends in the NUL byte the kernel requires, and takes up to
// 12 arguments, of which a %s takes the address of a string:
//
//	bpf.SeqPrint(ctx.Meta.Seq, "%8d %8d\n\x00", uint64(task.Tgid), uint64(task.Pid))
func SeqPrint(seq unsafe.Pointer, format string, args ...uint64) int64 {
	text, data := unsafe.Pointer(unsafe.StringData(format)), unsafe.Pointer(unsafe.SliceData(args)) //nolint:gosec // as Printk
	return SeqPrintf(seq, text, uint32(len(format)), data, uint32(8*len(args)))                     //nolint:gosec // as Printk
}
