// The source of tinygo_kitchensink.ll, real TinyGo output that uses every feature of the bpf package and the shapes
// that have broken builds: a panic path the transform keeps, a kfunc of five parameters, a program array, a map of
// maps, a map, a variable, and a kfunc in another package, CO-RE checks and a bit field read, kconfig variables, a
// kernel symbol and a kfunc checked with KsymExists, a spin lock, a timer, a work queue, a kernel pointer, callbacks
// that capture variables, struct_ops, with a sleepable operation that reads an enum field, packet bounds checks, an
// allocation of size zero, global functions, which are no programs, programs that take the arguments of the
// functions they run on, an iterator program with a loop over one of the kernel's iterators, whose body can panic, a
// loop that CanLoop bounds, with a length that min does, bytes compared with strings, a loop that clears bytes, and
// copies of an array and of what is left of one. make fixtures regenerates it, for linux/amd64 with a pinned TinyGo
// image, and the pipeline tests build it into an object and compare it with kitchensink.manifest.

//go:build tinygo

package main

import (
	"strings"
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
	"github.com/kyleseneker/tinybpf/testdata/kitchensink/shared"
)

// bpfCoreTaskStruct names the struct task_struct fields the programs read.
type bpfCoreTaskStruct struct {
	Pid        int32
	Tgid       int32
	RealParent *bpfCoreTaskStruct
	InIowait   uint32 // a bit field, unsigned in_iowait:1
}

// bpfCoreTaskStruct___start names a struct task_struct field a program reads through a conversion, in a struct of the
// layout of one of the runtime's, whose name LLVM gives both.
type bpfCoreTaskStruct___start struct { //nolint:revive // CO-RE flavor name
	StartTime uint64
}

// bpfCoreCgroupSubsysID is enum cgroup_subsys_id, whose values the kernel's configuration sets.
type bpfCoreCgroupSubsysID int32

// bpfCoreSchedExtOps is struct sched_ext_ops, with the members the scheduler sets.
type bpfCoreSchedExtOps struct {
	Running func(ctx unsafe.Pointer, task *bpfCoreTaskStruct) int32
	Exit    func(ctx unsafe.Pointer, info *bpfCoreScxExitInfo) int32
	Name    [128]byte
}

// bpfCoreScxExitKind is enum scx_exit_kind, why a scheduler exited.
type bpfCoreScxExitKind int32

// bpfCoreScxExitInfo is struct scx_exit_info, with a member of an enum type.
type bpfCoreScxExitInfo struct {
	Kind bpfCoreScxExitKind
}

// bpfCoreOpenHow is struct open_how, how a file is opened.
type bpfCoreOpenHow struct {
	Flags uint64
}

// bpfCoreXdpMd is struct xdp_md, the context of an XDP program.
type bpfCoreXdpMd struct {
	Data, DataEnd uint32
}

// bpfCoreBpfIter__task is struct bpf_iter__task, the context of an iterator program over tasks.
type bpfCoreBpfIter__task struct { //nolint:revive // the kernel's name has the underscores
	Meta *bpfCoreBpfIterMeta
	Task *bpfCoreTaskStruct
}

// bpfCoreBpfIterMeta is struct bpf_iter_meta, which has the file an iterator program writes to.
type bpfCoreBpfIterMeta struct {
	Seq unsafe.Pointer
}

// ctTuple is struct bpf_sock_tuple's IPv4 member, which a conntrack lookup takes with its size.
type ctTuple struct {
	Saddr, Daddr uint32
	Sport, Dport uint16
}

// ctOpts is struct bpf_ct_opts, the options a conntrack lookup takes with their size.
type ctOpts struct {
	NetnsID   int32
	Error     int32
	L4proto   uint8
	Dir       uint8
	CtZoneID  uint16
	CtZoneDir uint8
	_         [3]uint8
}

// bpfCoreNfConn is struct nf_conn, which the programs only point to.
type bpfCoreNfConn struct{}

// ethHdr is struct ethhdr.
type ethHdr struct {
	Dst, Src [6]byte
	Proto    uint16
}

// stat is the value in stats, guarded by its lock, with the padding after it named, as Go structs that mirror C's do.
type stat struct {
	Lock  bpf.BpfSpinLock
	_     uint32
	Count uint64
}

// tick is the value in ticks, whose timer calls onTick.
type tick struct {
	Timer bpf.BpfTimer
	Fired uint64
}

// job is the value in jobs, whose work queue calls onWork.
type job struct {
	Work bpf.BpfWq
	Runs uint64
	Task bpf.Kptr[bpfCoreTaskStruct]
}

// event is what the ring buffer carries.
type event struct {
	Pid, ParentTgid uint32
	Weight          uint32
	HasTgid         int32
	Layout          uint32
}

var stats = bpf.Map[uint32, stat]{Type: bpf.MapTypeHash, MaxEntries: 64}

var ticks = bpf.Map[uint32, tick]{Type: bpf.MapTypeArray, MaxEntries: 1}

var jobs = bpf.Map[uint32, job]{Type: bpf.MapTypeArray, MaxEntries: 1}

var events = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 1 << 16}

var perCPU = bpf.Map[uint32, uint64]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}

var counters = bpf.MapOfMaps[uint32, bpf.Map[uint32, uint64]]{
	Type: bpf.MapTypeArrayOfMaps, MaxEntries: 2, Values: []*bpf.Map[uint32, uint64]{0: &perCPU},
}

var jumps = bpf.ProgArray{MaxEntries: 1, Programs: []bpf.Program{0: tail_target}}

// threshold is a variable a loader sets, in .data.
var threshold uint32 = 10

// lastPid is a variable the programs set, in .bss.
var lastPid uint32

// marker is a variable a program sets to an allocation of size zero, in .bss.
var marker unsafe.Pointer

// weights are what an event's weight is looked up in, by a bounds-checked index whose panic path the transform keeps.
var weights = [5]uint32{1, 2, 3, 5, 8}

// kernelVersion is the kernel's version, which loaders set, as C's extern LINUX_KERNEL_VERSION __kconfig.
//
//go:extern LINUX_KERNEL_VERSION
var kernelVersion uint32

// hasJIT is whether the kernel has the BPF JIT, from its CONFIG_BPF_JIT option, which loaders set.
//
//go:extern CONFIG_BPF_JIT
var hasJIT bool

// progActive is a kernel variable, whose address loaders find, as C's extern bpf_prog_active __ksym.
//
//go:extern bpf_prog_active
var progActive byte

func bpfGetCurrentPidTgid() uint64

func bpfKfuncBpfTaskFromPid(pid int32) *bpfCoreTaskStruct

func bpfKfuncBpfXdpCtLookup(ctx *bpfCoreXdpMd, tuple *ctTuple, tupleSz uint32, opts *ctOpts, optsSz uint32) *bpfCoreNfConn

func bpfKfuncBpfCtRelease(ct *bpfCoreNfConn)

func bpfKfuncBpfWqInit(wq *bpf.BpfWq, m unsafe.Pointer, flags uint32) int32

func bpfKfuncBpfWqSetCallback(wq *bpf.BpfWq, callback func(m unsafe.Pointer, key *int32, value unsafe.Pointer) int32, flags uint32) int32

func bpfKfuncBpfWqStart(wq *bpf.BpfWq, flags uint32) int32

//export handle_exec
func handle_exec(ctx unsafe.Pointer) int32 {
	key := uint32(0)
	if v := shared.Hits.Lookup(&key); v != nil {
		atomic.AddUint64(v, 1)
	}
	pid := uint32(bpfGetCurrentPidTgid() >> 32)
	atomic.StoreUint32(&lastPid, pid)
	if s := stats.Lookup(&key); s != nil {
		s.Lock.Lock()
		s.Count++
		s.Lock.Unlock()
	} else {
		stats.Update(&key, &stat{Count: 1}, bpf.NoExist)
	}
	if inner := counters.Lookup(&key); inner != nil {
		if v := inner.Lookup(&key); v != nil {
			*v += uint64(threshold)
		}
	}
	if !bpf.KsymExists(bpfKfuncBpfTaskFromPid) {
		return 0
	}
	task := bpfKfuncBpfTaskFromPid(int32(pid))
	if task == nil {
		return 0
	}
	e := (*event)(bpf.RingbufReserve(unsafe.Pointer(&events), uint64(unsafe.Sizeof(event{})), 0))
	if e != nil {
		e.Pid = uint32(task.Pid)
		w := weights[pid%8]
		e.Weight = weigh((*[2]uint64)(ctx), task, &w, 2)
		if bpf.CoreTypeExists[bpfCoreTaskStruct]() != 0 && bpf.CoreFieldExists(unsafe.Pointer(&task.Tgid)) != 0 {
			e.ParentTgid = uint32(task.RealParent.Tgid)
			e.HasTgid = 1
		}
		e.Layout = bpf.CoreTypeSize[bpfCoreTaskStruct]() + bpf.CoreFieldOffset(unsafe.Pointer(&task.Tgid)) +
			bpf.CoreFieldSize(unsafe.Pointer(&task.Tgid))
		if bpf.CoreEnumValueExists[bpfCoreCgroupSubsysID]("memory_cgrp_id") != 0 {
			e.Layout += uint32(bpf.CoreEnumValue[bpfCoreCgroupSubsysID]("memory_cgrp_id"))
		}
		e.Layout += uint32(bpf.CoreReadBitfield(unsafe.Pointer(&task.InIowait)))
		e.Layout += uint32((*bpfCoreTaskStruct___start)(unsafe.Pointer(task)).StartTime)
		bpf.RingbufSubmit(unsafe.Pointer(e), 0)
	}
	shared.TaskRelease(unsafe.Pointer(task))
	jumps.TailCall(ctx, 0)
	return 0
}

// weigh is a global function, which //export makes it, as C's functions are without static. It takes each kind of
// parameter one can: a context whose program type names no struct for it, a pointer to kernel memory, one to its
// caller's, and an integer.
//
//export weigh
func weigh(ctx *[2]uint64, task *bpfCoreTaskStruct, w *uint32, n uint32) uint32 {
	if w == nil {
		return uint32(ctx[1])
	}
	return *w*n + uint32(task.Pid)
}

// packet_len is a global function that takes a context the kernel finds by its struct's name.
//
//export packet_len
func packet_len(md *bpfCoreXdpMd) uint32 {
	return md.DataEnd - md.Data
}

// tail_target is the program jumps holds.
func tail_target(ctx unsafe.Pointer) int32 {
	bpf.Printk("tail %d\x00", uint64(atomic.LoadUint32(&lastPid)), 0, 0)
	return 0
}

// kprobe_open takes the arguments of the function it is on, which its registers hold, beside the registers.
//
//export kprobe_open
func kprobe_open(regs *bpf.PtRegs, dfd int32, _ *byte, how *bpfCoreOpenHow) int32 {
	if regs.Parm2() > uint64(threshold) && dfd >= 0 {
		lastPid = uint32(bpf.CoreRead(&how.Flags))
	}
	marker = unsafe.Pointer(new(struct{}))
	if kernelVersion >= 6<<16 && hasJIT && bpf.KsymExists(&progActive) {
		lastPid++
	}
	return 0
}

// ksyscall_kill takes a system call's arguments, which are read from the registers it was made with.
//
//export ksyscall_kill
func ksyscall_kill(_ unsafe.Pointer, pid int32, sig int32) int32 {
	task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
	if sig == 9 && bpf.CoreRead(&bpf.CoreRead(&task.RealParent).Tgid) != pid {
		lastPid = uint32(pid)
	}
	return 0
}

// fexit_open takes a function's arguments and its result, which its context holds in slots.
//
//export fexit_open
func fexit_open(_ unsafe.Pointer, _ int32, _ *byte, how *bpfCoreOpenHow, ret int64) int32 {
	if ret < 0 {
		lastPid = uint32(how.Flags)
	}
	return 0
}

// replace_weigh replaces a global function, with its parameters.
//
//export replace_weigh
func replace_weigh(md *bpfCoreXdpMd, n uint32, ok bool) int32 {
	if !ok {
		return 0
	}
	return int32(packet_len(md) * n)
}

//export xdp_count
func xdp_count(ctx unsafe.Pointer) int32 {
	md := (*bpfCoreXdpMd)(ctx)
	data, dataEnd := uintptr(md.Data), uintptr(md.DataEnd)
	if data+unsafe.Sizeof(ethHdr{}) > dataEnd {
		return bpf.XDPPass
	}
	eth := (*ethHdr)(unsafe.Pointer(data))
	key := (uint32(bpf.Ntohs(eth.Proto)) + packet_len(md)) & 1
	if v := perCPU.Lookup(&key); v != nil {
		*v++
	}
	tuple := ctTuple{Dport: bpf.Htons(80)}
	opts := ctOpts{NetnsID: -1, L4proto: 6}
	if ct := bpfKfuncBpfXdpCtLookup(md, &tuple, uint32(unsafe.Sizeof(tuple)), &opts,
		uint32(unsafe.Sizeof(opts))); ct != nil {
		bpfKfuncBpfCtRelease(ct)
	}
	return bpf.XDPPass
}

// tally is what tc_callbacks sums in, by a method that is a callback.
type tally struct {
	Sum, N uint64
}

func (t *tally) add(i uint64) int64 {
	t.Sum += i
	t.N++
	return 0
}

// onTick is what a tick's timer calls, which starts the timer again.
func onTick(_ *bpf.Map[uint32, tick], _ *uint32, v *tick) int32 {
	v.Fired++
	v.Timer.Start(1_000_000, 0)
	return 0
}

// onWork is what a job's work queue calls.
func onWork(_ unsafe.Pointer, _ *int32, value unsafe.Pointer) int32 {
	(*job)(value).Runs++
	return 0
}

// tc_callbacks gives helpers a function literal, which captures sum, a method value, and, for a timer, a function, and
// gives a kfunc a function.
//
//export tc_callbacks
func tc_callbacks(ctx unsafe.Pointer) int32 {
	var sum uint64
	perCPU.ForEach(func(_ *bpf.Map[uint32, uint64], _ *uint32, value *uint64) int64 {
		sum += *value
		return 0
	})
	var t tally
	bpf.Loop(8, t.add, 0)
	key := uint32(0)
	if v := ticks.Lookup(&key); v != nil && ticks.TimerInit(&v.Timer, bpf.ClockMonotonic) == 0 {
		ticks.TimerSetCallback(&v.Timer, onTick)
		v.Timer.Start(sum+t.Sum+t.N, 0)
	}
	if v := jobs.Lookup(&key); v != nil && bpfKfuncBpfWqInit(&v.Work, unsafe.Pointer(&jobs), 0) == 0 {
		bpfKfuncBpfWqSetCallback(&v.Work, onWork, 0)
		bpfKfuncBpfWqStart(&v.Work, 0)
		if old := v.Task.Xchg(bpfKfuncBpfTaskFromPid(1)); old != nil {
			shared.TaskRelease(unsafe.Pointer(old))
		}
	}
	return bpf.TCActOK
}

// iter_task writes a line for each task, with the sum of the weights below threshold that are not above
// shared.MaxWeight.
//
//export iter_task
func iter_task(ctx *bpfCoreBpfIter__task) int32 {
	task := ctx.Task
	if task == nil {
		return 0
	}
	var sum uint32
	for i := range bpf.For(0, int32(threshold)) {
		if weights[i] <= shared.MaxWeight {
			sum += weights[i]
		}
	}
	bpf.SeqPrint(ctx.Meta.Seq, "%d %d\n\x00", uint64(task.Pid), uint64(sum))
	return 0
}

// raw_tp_walk counts the ancestors of the current task, unless it is init or a kernel thread by its name, in a loop that
// may not end otherwise, and for each, up to 16, copies a byte of its context and clears one of the name, but not of its
// copy, the start of which it writes after those. It then changes one more byte of the name and compares the two.
//
//export raw_tp_walk
func raw_tp_walk(ctx unsafe.Pointer) int32 {
	var comm [16]byte
	bpf.GetCurrentComm(unsafe.Pointer(&comm), uint32(len(comm)))
	if name := string(comm[:]); strings.HasPrefix(name, "kworker/") || name[:4] == "rcu_" {
		return 0
	}
	if comm == [16]byte{'i', 'n', 'i', 't'} {
		return 0
	}
	task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
	depth := uint32(0)
	for bpf.CoreRead(&task.Pid) != 0 && bpf.CanLoop() {
		task = bpf.CoreRead(&task.RealParent)
		depth++
	}
	var args [2]uint64
	n, name := min(bpf.BarrierVar(depth), 16), comm
	bpf.ProbeReadKernel(unsafe.Pointer(&args), n, ctx)
	for i := uint32(0); i < n; i++ {
		comm[i] = 0
	}
	copy(comm[n:], name[:])
	comm[n&7]++
	if comm != name {
		lastPid = uint32(args[1]) + uint32(name[n&15])
	}
	return 0
}

// countRunning is the scheduler's running operation.
func countRunning(_ unsafe.Pointer, task *bpfCoreTaskStruct) int32 {
	key := uint32(0)
	if v := shared.Hits.Lookup(&key); v != nil && task.Pid != 0 {
		atomic.AddUint64(v, 1)
	}
	return 0
}

// exitSched is the scheduler's exit operation, which is sleepable.
func exitSched(_ unsafe.Pointer, info *bpfCoreScxExitInfo) int32 {
	key := uint32(0)
	if v := shared.Hits.Lookup(&key); v != nil {
		*v = uint64(info.Kind)
	}
	return 0
}

var sched = bpfCoreSchedExtOps{
	Running: countRunning,
	Exit:    exitSched,
	Name:    [128]byte{'k', 's'},
}

func main() {
	bpf.StructOps(unsafe.Pointer(&sched))
}

//go:section license
var license = "Dual MIT/GPL"
