// The programs that internal/kerneltest loads and runs, on each kernel that CI boots. Those here use what the kernel and
// the bpf package give a program; those in language.go use Go, network hooks run those in hooks.go, and those in
// sections.go are only loaded.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// bpfCore__skBuff is struct __sk_buff, a tc program's context.
type bpfCore__skBuff struct {
	Len uint32
}

// bpfCoreTaskStruct is struct task_struct.
type bpfCoreTaskStruct struct {
	Tgid int32
}

// bpfCoreBpfMap is struct bpf_map, which a task work's callback is given.
type bpfCoreBpfMap struct {
	ID uint32
}

// bpfCoreSchedExtOps is struct sched_ext_ops.
type bpfCoreSchedExtOps struct {
	Init operation
	Name [128]byte
}

// operation is one of a scheduler's, a function of a type with a name.
type operation func(ctx unsafe.Pointer) int32

// pair is what scale's callers give it a pointer to.
type pair struct {
	A, B uint32
}

// alarm is the value in alarms, whose timer calls ring.
type alarm struct {
	Timer bpf.BpfTimer
	Count uint64
}

// job is the value in jobs, whose work queue calls work.
type job struct {
	Work  bpf.BpfWq
	Count uint64
}

// visit is the value in visits, whose task work calls arrive.
type visit struct {
	Work  bpf.BpfTaskWork
	Count uint64
}

// keeper is the value in keepers, which keeps a task between runs.
type keeper struct {
	Count uint64
	Task  bpf.Kptr[bpfCoreTaskStruct]
}

// couple is an array of a type with a name.
type couple [2]bpf.Kptr[bpfCoreTaskStruct]

// pairs is the value in paired, which keeps tasks in arrays and in a struct.
type pairs struct {
	Tasks  [2]bpf.Kptr[bpfCoreTaskStruct]
	Named  couple
	Nested keeper
}

// flow has the layout of a bpf.MapDef, so LLVM's linker may give the two one name.
type flow struct {
	Source, Destination uint32
	From, To            uint32
	Protocol, Interface uint32
}

// last is the flow that last_flow saw last.
var last flow

var totals = bpf.MapDef{Type: bpf.MapTypeArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}

var numbers = bpf.Map[uint32, uint32]{Type: bpf.MapTypeArray, MaxEntries: 16}

var alarms = bpf.Map[uint32, alarm]{Type: bpf.MapTypeArray, MaxEntries: 1}

var jobs = bpf.Map[uint32, job]{Type: bpf.MapTypeArray, MaxEntries: 1}

var visits = bpf.Map[uint32, visit]{Type: bpf.MapTypeArray, MaxEntries: 1}

var keepers = bpf.Map[uint32, keeper]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}

var kept = bpf.Map[uint32, bpf.Kptr[bpfCoreTaskStruct]]{Type: bpf.MapTypeArray, MaxEntries: 1}

var paired = bpf.Map[uint32, pairs]{Type: bpf.MapTypeArray, MaxEntries: 1}

var calls = bpf.ProgArray{MaxEntries: 4, Programs: []bpf.Program{call_first, call_second, 3: call_sum}}

// scale is a global function that takes a pointer to its caller's memory.
//
//export scale
func scale(p *pair, by uint32) uint32 {
	if p == nil {
		return 0
	}
	return p.A*by + p.B
}

// length is a global function that takes its program's context.
//
//export length
func length(ctx *bpfCore__skBuff) uint32 {
	return ctx.Len
}

// process is a global function that takes a pointer the verifier trusts.
//
//export process
func process(task *bpfCoreTaskStruct) uint32 {
	return uint32(task.Tgid)
}

//export global_functions
func global_functions(ctx unsafe.Pointer) int32 {
	p := pair{A: k, B: length((*bpfCore__skBuff)(ctx))}
	result = scale(&p, n)
	return 0
}

//export global_trusted
func global_trusted(unsafe.Pointer) int32 {
	result = process((*bpfCoreTaskStruct)(bpf.GetCurrentTaskBtf()))
	return 0
}

// replace_scale replaces scale in global_functions.
//
//export replace_scale
func replace_scale(p *pair, by uint32) int32 {
	if p == nil {
		return 0
	}
	return int32(p.A + p.B + by)
}

// replace_length replaces length in global_functions.
//
//export replace_length
func replace_length(skb *bpf.SkBuff) int32 {
	return int32(2 * skb.Len)
}

//export iterate_numbers
func iterate_numbers(unsafe.Pointer) int32 {
	sum := uint32(0)
	for i := range bpf.For(0, int32(n)) {
		if i == 9 {
			continue
		}
		sum += in.Words[i]
	}
	result = sum
	return 0
}

// iterTask is struct bpf_iter_task.
type iterTask struct {
	_ [3]uint64
}

func bpfKfuncBpfIterTaskNew(it *iterTask, task *bpfCoreTaskStruct, flags uint32) int32

func bpfKfuncBpfIterTaskNext(it *iterTask) *bpfCoreTaskStruct

func bpfKfuncBpfIterTaskDestroy(it *iterTask)

// tasks gives a range loop each process.
func tasks(yield func(task *bpfCoreTaskStruct) bool) {
	var it iterTask
	bpfKfuncBpfIterTaskNew(&it, nil, 0)
	for t := bpfKfuncBpfIterTaskNext(&it); t != nil && yield(t); t = bpfKfuncBpfIterTaskNext(&it) {
	}
	bpfKfuncBpfIterTaskDestroy(&it)
}

// iterate_tasks finds the process that k is the pid of.
//
//export iterate_tasks
func iterate_tasks(unsafe.Pointer) int32 {
	for task := range tasks {
		if uint32(task.Tgid) == k {
			result = k
			break
		}
	}
	return 0
}

// can_loop counts the steps that take n to 1, of which the verifier knows no bound.
//
//export can_loop
func can_loop(unsafe.Pointer) int32 {
	steps := result
	for x := uint64(n); x > 1 && bpf.CanLoop(); steps++ {
		if x&1 == 0 {
			x >>= 1
		} else {
			x = 3*x + 1
		}
	}
	result = steps
	return 0
}

// barrier_var keeps both comparisons of a value that opt would make one of.
//
//export barrier_var
func barrier_var(unsafe.Pointer) int32 {
	size := n
	if size < 8 {
		return 0
	}
	size = bpf.BarrierVar(size)
	if size > 64 {
		return 0
	}
	bpf.ProbeReadKernel(unsafe.Pointer(&out.Data), size, unsafe.Pointer(&in.Data))
	result = size
	return 0
}

// tally is what callbacks sums in, by a method that is a callback.
type tally struct {
	sum uint32
}

func (t *tally) add(i uint64) int64 {
	t.sum += uint32(i)
	return 0
}

// callbacks gives a helper a function literal, which writes the program's local variables, and a method value, and checks
// the error for more passes than the helper takes, -E2BIG.
//
//export callbacks
func callbacks(unsafe.Pointer) int32 {
	var line [64]byte
	at := uint32(0)
	bpf.Loop(40, func(i uint64) int64 {
		if at < 64 {
			line[at] = byte(i)
			at += 2
		}
		return 0
	}, 0)
	var t tally
	bpf.Loop(n, t.add, 0)
	out.Line = line
	if bpf.Loop(1<<23+n, t.add, 0) == -7 {
		result = t.sum
	}
	return 0
}

// last_flow keeps a flow in a variable and adds to a total in a map of its layout.
//
//export last_flow
func last_flow(unsafe.Pointer) int32 {
	last = flow{Source: k, Protocol: n}
	key := uint32(0)
	if total := (*uint32)(bpf.MapLookupElem(unsafe.Pointer(&totals), unsafe.Pointer(&key))); total != nil {
		*total += last.Source + last.Protocol
		result = *total
	}
	return 0
}

// each_element sums the elements of a map.
//
//export each_element
func each_element(unsafe.Pointer) int32 {
	for i := range uint32(16) {
		numbers.Update(&i, &in.Words[i], bpf.Any)
	}
	sum := uint32(0)
	numbers.ForEach(func(_ *bpf.Map[uint32, uint32], key, value *uint32) int64 {
		sum += *key * *value
		return 0
	})
	result = sum
	return 0
}

func ring(_ *bpf.Map[uint32, alarm], _ *uint32, v *alarm) int32 {
	v.Count++
	if v.Count < 3 {
		v.Timer.Start(1000, 0)
	} else {
		result = uint32(v.Count)
	}
	return 0
}

// timer starts a timer that starts itself twice more.
//
//export timer
func timer(unsafe.Pointer) int32 {
	key := uint32(0)
	v := alarms.Lookup(&key)
	if v == nil || alarms.TimerInit(&v.Timer, bpf.ClockMonotonic) != 0 {
		return -1
	}
	alarms.TimerSetCallback(&v.Timer, ring)
	v.Timer.Start(1000, 0)
	return 0
}

func bpfKfuncBpfWqInit(wq *bpf.BpfWq, m unsafe.Pointer, flags uint32) int32

func bpfKfuncBpfWqSetCallback(wq *bpf.BpfWq, callback func(m unsafe.Pointer, key *int32, value unsafe.Pointer) int32, flags uint32) int32

func bpfKfuncBpfWqSetCallbackImpl(wq *bpf.BpfWq, callback func(m unsafe.Pointer, key *int32, value unsafe.Pointer) int32, flags uint32, aux unsafe.Pointer) int32

func bpfKfuncBpfWqStart(wq *bpf.BpfWq, flags uint32) int32

func work(_ unsafe.Pointer, key *int32, value unsafe.Pointer) int32 {
	j := (*job)(value)
	j.Count++
	result = uint32(j.Count) + uint32(*key) + 40
	return 0
}

//export work_queue
func work_queue(unsafe.Pointer) int32 {
	key := uint32(0)
	j := jobs.Lookup(&key)
	if j == nil || bpfKfuncBpfWqInit(&j.Work, unsafe.Pointer(&jobs), 0) != 0 {
		return -1
	}
	if bpfKfuncBpfWqSetCallback(&j.Work, work, 0) != 0 {
		return -1
	}
	return bpfKfuncBpfWqStart(&j.Work, 0)
}

// work_queue_impl is work_queue before Linux 7.0.
//
//export work_queue_impl
func work_queue_impl(unsafe.Pointer) int32 {
	key := uint32(0)
	j := jobs.Lookup(&key)
	if j == nil || bpfKfuncBpfWqInit(&j.Work, unsafe.Pointer(&jobs), 0) != 0 {
		return -1
	}
	if bpfKfuncBpfWqSetCallbackImpl(&j.Work, work, 0, nil) != 0 {
		return -1
	}
	return bpfKfuncBpfWqStart(&j.Work, 0)
}

func bpfKfuncBpfTaskWorkScheduleSignal(task *bpfCoreTaskStruct, tw *bpf.BpfTaskWork, m unsafe.Pointer, callback func(m *bpfCoreBpfMap, key, value unsafe.Pointer) int32) int32

func bpfKfuncBpfTaskWorkScheduleSignalImpl(task *bpfCoreTaskStruct, tw *bpf.BpfTaskWork, m unsafe.Pointer, callback func(m *bpfCoreBpfMap, key, value unsafe.Pointer) int32, aux unsafe.Pointer) int32

// arrive runs in the task that a program scheduled it for.
func arrive(_ *bpfCoreBpfMap, _, value unsafe.Pointer) int32 {
	(*visit)(value).Count++
	result = uint32(bpf.GetCurrentPidTgid() >> 32)
	return 0
}

//export task_work
func task_work(unsafe.Pointer) int32 {
	key := uint32(0)
	v := visits.Lookup(&key)
	if v == nil {
		return -1
	}
	task := (*bpfCoreTaskStruct)(bpf.GetCurrentTaskBtf())
	return bpfKfuncBpfTaskWorkScheduleSignal(task, &v.Work, unsafe.Pointer(&visits), arrive)
}

// task_work_impl is task_work before Linux 7.0.
//
//export task_work_impl
func task_work_impl(unsafe.Pointer) int32 {
	key := uint32(0)
	v := visits.Lookup(&key)
	if v == nil {
		return -1
	}
	task := (*bpfCoreTaskStruct)(bpf.GetCurrentTaskBtf())
	return bpfKfuncBpfTaskWorkScheduleSignalImpl(task, &v.Work, unsafe.Pointer(&visits), arrive, nil)
}

func bpfKfuncBpfTaskFromPid(pid int32) *bpfCoreTaskStruct

func bpfKfuncBpfTaskRelease(task *bpfCoreTaskStruct)

func bpfKfuncBpfRcuReadLock()

func bpfKfuncBpfRcuReadUnlock()

// keep puts process k in slot, and releases the one there.
func keep(slot *bpf.Kptr[bpfCoreTaskStruct]) {
	if task := bpfKfuncBpfTaskFromPid(int32(k)); task != nil {
		if old := slot.Xchg(task); old != nil {
			bpfKfuncBpfTaskRelease(old)
		}
	}
}

// held returns the process that slot holds, or 0.
func held(slot *bpf.Kptr[bpfCoreTaskStruct]) uint32 {
	id := uint32(0)
	bpfKfuncBpfRcuReadLock()
	if task := slot.Load(); task != nil {
		id = uint32(task.Tgid)
	}
	bpfKfuncBpfRcuReadUnlock()
	return id
}

// kptr_field keeps a task in a field of a per-CPU map's value.
//
//export kptr_field
func kptr_field(unsafe.Pointer) int32 {
	key := uint32(0)
	v := keepers.Lookup(&key)
	if v == nil {
		return -1
	}
	keep(&v.Task)
	result = held(&v.Task)
	return 0
}

// kptr_keep keeps a task in a map's value, and kptr_take takes it out again.
//
//export kptr_keep
func kptr_keep(unsafe.Pointer) int32 {
	key := uint32(0)
	v := kept.Lookup(&key)
	if v == nil {
		return -1
	}
	keep(v)
	result = held(v)
	return 0
}

//export kptr_take
func kptr_take(unsafe.Pointer) int32 {
	key := uint32(0)
	v := kept.Lookup(&key)
	if v == nil {
		return -1
	}
	task := v.Xchg(nil)
	if task == nil {
		return -1
	}
	result = uint32(task.Tgid) + held(v)
	bpfKfuncBpfTaskRelease(task)
	return 0
}

// kptr_nested keeps a task in an element of each array and in a struct's field.
//
//export kptr_nested
func kptr_nested(unsafe.Pointer) int32 {
	key := uint32(0)
	v := paired.Lookup(&key)
	if v == nil {
		return -1
	}
	keep(&v.Tasks[1])
	keep(&v.Named[1])
	keep(&v.Nested.Task)
	result = held(&v.Tasks[0]) + held(&v.Tasks[1]) + held(&v.Named[0]) + held(&v.Named[1]) + held(&v.Nested.Task)
	return 0
}

func call_first(unsafe.Pointer) int32 {
	result = 1
	return 0
}

func call_second(unsafe.Pointer) int32 {
	result = 2
	return 0
}

// tail_calls calls programs at constant indices in branches that opt could merge, one of which holds none.
//
//export tail_calls
func tail_calls(ctx unsafe.Pointer) int32 {
	switch n {
	case 6:
		calls.TailCall(ctx, 0)
	case 17:
		calls.TailCall(ctx, 1)
	default:
		calls.TailCall(ctx, 2)
	}
	result = 3
	return 0
}

// call_sum adds words in an order n gives, and then 100/k, which ends the program if k is 0.
func call_sum(unsafe.Pointer) int32 {
	for i := uint32(0); i < 16; i++ {
		result += in.Words[(i*n+3)&15] ^ i
	}
	result += 100 / k
	return 1
}

// program_calls calls a program it can also jump to, twice, so that opt would leave a call.
//
//export program_calls
func program_calls(ctx unsafe.Pointer) int32 {
	result = 0
	calls.TailCall(ctx, 2)
	ret := call_sum(ctx)
	result += uint32(ret)
	return ret + call_sum(ctx)
}

// context_fields writes n to one of two fields of its context, and reads one of the two, in branches that opt could merge.
//
//export context_fields
func context_fields(skb *bpf.SkBuff) int32 {
	if k&1 == 0 {
		skb.Mark = n
	} else {
		skb.Priority = n
	}
	if k&2 == 0 {
		result = skb.Mark
	} else {
		result = skb.Priority
	}
	return 0
}

// panics ends where Go finds that n is out of range, or that k is 0.
//
//export panics
func panics(unsafe.Pointer) int32 {
	result = 1
	result = in.Words[n] / k
	return 1
}

func bpfKfuncScxBpfCreateDsq(id uint64, node int32) int32

// start is the scheduler's init operation, which makes a queue, as only one that is sleepable may.
func start(unsafe.Pointer) int32 {
	err := bpfKfuncScxBpfCreateDsq(7, -1)
	result = uint32(err) + 1
	return err
}

// scheduler is a sched_ext scheduler that leaves the scheduling to the kernel.
var scheduler = bpfCoreSchedExtOps{Init: start, Name: [128]byte{'t', 'e', 's', 't'}}

func main() {
	bpf.StructOps(unsafe.Pointer(&scheduler))
}

// syscall_arguments reads the arguments of the call of setsockopt that process n makes for its file k. The fourth points
// to a number.
//
//export syscall_arguments
func syscall_arguments(ctx *bpf.PtRegs) int32 {
	if uint32(bpf.GetCurrentPidTgid()>>32) == n && uint32(ctx.SyscallParm1()) == k {
		var value byte
		bpf.ProbeReadUser(unsafe.Pointer(&value), 1, unsafe.Pointer(uintptr(ctx.SyscallParm4())))
		result = uint32(ctx.SyscallParm2())<<24 | uint32(ctx.SyscallParm3())<<16 | uint32(value)<<8 | uint32(ctx.SyscallParm5())
	}
	return 0
}
