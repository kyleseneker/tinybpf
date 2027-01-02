# Writing Go for eBPF

The kernel runs your entry point once per event. Keep temporary data on the BPF stack and state that survives
a call in maps or globals. The [`bpf` package](https://github.com/kyleseneker/tinybpf/tree/main/bpf) supplies
the helpers, types, and constants. Your userspace command can use ordinary Go.

Start with the [tutorial](tutorial.md) for a complete program. This guide follows [main](getting-started.md#choosing-a-version).
Typed program arguments, Go callbacks, `bpf.For`, and `bpf.CoreRead` require `v0.13.0` or later. The
[context structs](#context-structs), such as `bpf.XDPMd`, require `v0.14.0` or later.
After the first program, snippets show individual declarations or parts of a function.

| Task | Start Here |
|------|------------|
| Port a libbpf program | [C to Go](#c-to-go), [programs](#programs), [helpers](#helpers) |
| Decide whether a Go construct works | [Language subset](#the-go-a-program-can-use), [unsupported constructs](#unsupported), [bounds](#bounds) |
| Count events or send records | [Maps](#maps), [shared types](#types-shared-with-user-space), [atomics](#atomics), [spin locks](#spin-locks) |
| Process many items | [Callbacks](#callbacks), [kernel iterators](#kernel-iterators), [tail calls](#tail-calls) |
| Configure a program at load time | [Global variables](#global-variables), [generated loaders](cli-reference.md#using-the-loader) |
| Read hook arguments, packets, or kernel fields | [Program context](#program-context), [CO-RE](#co-re), [kernel checks](#kernel-checks) |
| Test a program | [Testing Programs](testing.md) |
| Use a kernel interface | [struct_ops](#struct_ops), [kfuncs](#kfuncs), [configuration and symbols](#kernel-configuration-and-symbols), [limitations](#not-supported) |

## C to Go

| C | Go | See |
|---|----|-----|
| `SEC("kprobe/do_unlinkat") int prog(struct pt_regs *ctx)` | `//export prog` on `func prog(ctx unsafe.Pointer) int32`, with the section in `tinybpf.json` | [Programs](#programs) |
| `SEC("xdp") int prog(struct xdp_md *ctx)`, `SEC("tc") int prog(struct __sk_buff *skb)` | `func prog(ctx *bpf.XDPMd) int32`, `func prog(skb *bpf.SkBuff) int32` | [Context structs](#context-structs) |
| `bpf_redirect_map(&uplinks, 0, XDP_PASS)`, `struct bpf_devmap_val` | `bpf.RedirectMap(unsafe.Pointer(&uplinks), 0, bpf.XDPPass)`, `bpf.BpfDevmapVal` | [XDP redirects](#xdp-redirects) |
| `return TCX_NEXT;`, `return NETKIT_DROP;` | `return bpf.TCXNext`, `return bpf.NetkitDrop` | [tcx and netkit](#tcx-and-netkit) |
| `skops->op == BPF_SOCK_OPS_STATE_CB`, `skops->reply = 1` | `ctx.Op == bpf.SockOpsStateCb`, `*ctx.Reply() = 1` | [TCP connections](#tcp-connections) |
| `bpf_msg_redirect_hash(msg, &sockets, &key, BPF_F_INGRESS)`, `return SK_PASS;` | `bpf.MsgRedirectHash(unsafe.Pointer(ctx), unsafe.Pointer(&sockets), unsafe.Pointer(&key), bpf.FIngress)`, `return bpf.SkPass` | [Data between sockets](#data-between-sockets) |
| `bpf_sk_assign(ctx, sk, 0)`, `bpf_sk_release(sk)` | `bpf.SkAssign(unsafe.Pointer(ctx), sk, 0)`, `bpf.SkRelease(sk)` | [The socket that receives](#the-socket-that-receives) |
| `bpf_sk_select_reuseport(ctx, &workers, &key, 0)` | `bpf.SkSelectReuseport(unsafe.Pointer(ctx), unsafe.Pointer(&workers), unsafe.Pointer(&key), 0)` | [The socket that receives](#the-socket-that-receives) |
| `struct bpf_dynptr packet;`, `return NF_DROP;` | `var packet bpf.BpfDynptr`, `return bpf.NfDrop` | [Netfilter hooks](#netfilter-hooks) |
| `return BPF_DROP;`, `return BPF_LWT_REROUTE;` | `return bpf.LwtDrop`, `return bpf.LwtReroute` | [Routes](#routes) |
| `(ctx->access_type >> 16) & BPF_DEVCG_ACC_WRITE`, `bpf_set_retval(-EACCES)` | `ctx.AccessType>>16&bpf.DevcgAccWrite`, `bpf.SetRetval(-13)` | [Cgroup hooks](#cgroup-hooks) |
| A map with `__type(key, u32)` and `__type(value, struct stats)` | `var counts = bpf.Map[uint32, stats]{...}` | [Maps](#maps) |
| `bpf_map_lookup_elem(&counts, &key)` | `counts.Lookup(&key)` | [Maps](#maps) |
| `__sync_add_and_fetch(&v->count, 1)` | `atomic.AddUint64(&v.Count, 1)` | [Atomics](#atomics) |
| `struct bpf_spin_lock lock;`, `bpf_spin_lock(&v->lock)` | `Lock bpf.BpfSpinLock`, `v.Lock.Lock()` | [Spin locks](#spin-locks) |
| `bpf_loop(n, callback, &ctx, 0)` with a struct of what the callback uses | `bpf.Loop(n, func(i uint64) int64 { sum += i; return 0 }, 0)` | [Callbacks](#callbacks) |
| `bpf_for_each_map_elem(&counts, callback, &ctx, 0)` | `counts.ForEach(func(m *bpf.Map[K, V], key *K, value *V) int64 { ... })` | [Callbacks](#callbacks) |
| `bpf_for(i, 0, n)`, `bpf_repeat(n)` | `for i := range bpf.For(0, n)`, `for range bpf.For(0, n)` | [Kernel iterators](#kernel-iterators) |
| `bpf_for_each(task, t, NULL, 0)` | `for t := range tasks`, with a `tasks` function you write | [Kernel iterators](#kernel-iterators) |
| `while (cond && can_loop)`, `cond_break` | `for cond && bpf.CanLoop()` | [Loops on a condition](#loops-on-a-condition) |
| `barrier_var(n)` | `n = bpf.BarrierVar(n)` | [Bounds](#bounds) |
| `__builtin_memcmp(p, "GET ", 4) == 0` | `string(p[:4]) == "GET "` | [Strings](#strings) |
| `__weak int parse(struct xdp_md *ctx, struct stats *s)`, `__arg_ctx`, `__arg_trusted` | `//export parse` on a function your programs call | [Global functions](#global-functions) |
| `struct bpf_timer timer;`, `bpf_timer_set_callback(&v->timer, callback)` | `Timer bpf.BpfTimer`, `timers.TimerSetCallback(&v.Timer, callback)` | [Timers](#timers) |
| `struct task_struct __kptr *task;`, `bpf_kptr_xchg(&v->task, task)` | `Task bpf.Kptr[bpfCoreTaskStruct]`, `v.Task.Xchg(task)` | [Kernel pointers](#kernel-pointers) |
| `struct bpf_wq work;`, `bpf_wq_set_callback(&v->work, callback, 0)` | `Work bpf.BpfWq`, `bpfKfuncBpfWqSetCallback(&v.Work, callback, 0)` | [kfuncs that take a function](#kfuncs-that-take-a-function) |
| A `BPF_MAP_TYPE_PROG_ARRAY` with `__array(values, int(void *))`, `bpf_tail_call`, `bpf_tail_call_static` | `bpf.ProgArray`, `jumpTable.TailCall(ctx, i)` | [Tail calls](#tail-calls) |
| A map of maps with `__array(values, struct inner)` | `bpf.MapOfMaps[K, I]` | [Maps of maps](#maps-of-maps) |
| `const volatile u32 targ_uid;` | `//go:section .rodata` above `var targUID uint32` | [Global variables](#global-variables) |
| `bpf_get_current_pid_tgid()` | `bpf.GetCurrentPidTgid()` | [Helpers](#helpers) |
| `bpf_printk("ret = %d", ret)` | `bpf.Printk("ret = %d\x00", uint64(ret), 0, 0)` | [Printing](#printing-to-the-trace-pipe) |
| `BPF_PROG(prog, int dfd, struct filename *name)`, `BPF_KPROBE(prog, int dfd, struct filename *name)` | `func prog(ctx unsafe.Pointer, dfd int32, name *bpfCoreFilename) int32` | [Program arguments](#program-arguments) |
| `BPF_KRETPROBE(prog, long ret)` | `func prog(ctx unsafe.Pointer, ret int64) int32` | [Program arguments](#program-arguments) |
| `BPF_KSYSCALL(prog, const char *pathname)` | `func prog(ctx unsafe.Pointer, pathname *byte) int32`, in section `ksyscall/<call>` | [Program arguments](#program-arguments) |
| `SEC("iter/task") int dump_tasks(struct bpf_iter__task *ctx)` | `func dump_tasks(ctx *bpfCoreBpfIter__task) int32`, in section `iter/task` | [Iterator programs](#iterator-programs) |
| `BPF_SEQ_PRINTF(seq, "%d\n", pid)` | `bpf.SeqPrint(seq, "%d\n\x00", uint64(pid))` | [Iterator programs](#iterator-programs) |
| `PT_REGS_PARM2(ctx)`, `PT_REGS_RC(ctx)` | `(*bpf.PtRegs)(ctx).Parm2()`, `(*bpf.PtRegs)(ctx).Ret()` | [Kprobes](#kprobes-and-system-calls) |
| `vmlinux.h` and `BPF_CORE_READ(task, real_parent, tgid)` | A `bpfCoreTaskStruct` with the fields you read, and `bpf.CoreRead(&bpf.CoreRead(&task.RealParent).Tgid)` | [CO-RE](#co-re) |
| `BPF_CORE_READ_BITFIELD_PROBED(sk, __sk_common.skc_reuse)` | `bpf.CoreReadBitfield(unsafe.Pointer(&sk.__skCommon.SkcReuse))` | [CO-RE](#co-re) |
| `bpf_core_field_exists(t->f)`, `bpf_core_field_size`, `bpf_core_field_offset` | `bpf.CoreFieldExists(unsafe.Pointer(&t.F))`, `bpf.CoreFieldSize`, `bpf.CoreFieldOffset` | [Kernel checks](#kernel-checks) |
| `bpf_core_type_exists(T)`, `bpf_core_type_size(T)` | `bpf.CoreTypeExists[T]()`, `bpf.CoreTypeSize[T]()` | [Kernel checks](#kernel-checks) |
| `bpf_core_enum_value(enum cgroup_subsys_id, memory_cgrp_id)`, `bpf_core_enum_value_exists` | `bpf.CoreEnumValue[bpfCoreCgroupSubsysID]("memory_cgrp_id")`, `bpf.CoreEnumValueExists` | [Kernel checks](#kernel-checks) |
| `struct task_struct___old` | `bpfCoreTaskStruct___old` | [Flavors](#fields-that-differ-between-kernels) |
| `SEC(".struct_ops.link") struct sched_ext_ops ops` | `bpf.StructOps(unsafe.Pointer(&ops))` in `main` | [struct_ops](#struct_ops) |
| `extern struct task_struct *bpf_task_from_pid(s32) __ksym;` | `func bpfKfuncBpfTaskFromPid(pid int32) *bpfCoreTaskStruct` | [kfuncs](#kfuncs) |
| `extern u32 LINUX_KERNEL_VERSION __kconfig;` | `//go:extern LINUX_KERNEL_VERSION` on `var kernelVersion uint32` | [Kernel configuration and symbols](#kernel-configuration-and-symbols) |
| `extern const void bpf_prog_active __ksym;` | `//go:extern bpf_prog_active` on `var progActive byte` | [Kernel configuration and symbols](#kernel-configuration-and-symbols) |
| `bpf_ksym_exists(bpf_task_from_pid)` | `bpf.KsymExists(bpfKfuncBpfTaskFromPid)` | [Checking for a symbol](#checking-for-a-symbol) |
| `char LICENSE[] SEC("license") = "GPL";` | tinybpf supplies `GPL` by default | [Program License](#program-license) |

## Programs

This complete `bpf/count.go` counts successful execs in a one-element array map. An array gives every valid
index an initial zero value, so CPUs can share the counter without racing to insert a hash key.

```go
//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

var counts = bpf.Map[uint32, uint64]{Type: bpf.MapTypeArray, MaxEntries: 1}

//export count_execs
func count_execs(ctx unsafe.Pointer) int32 {
	key := uint32(0)
	if n := counts.Lookup(&key); n != nil {
		atomic.AddUint64(n, 1)
	}
	return 0
}

func main() {}
```

In a module with the tinybpf tool, compile the package and assign its entry point to a tracepoint.

```bash
go tool tinybpf build --section count_execs=tracepoint/sched/sched_process_exec -o build/count.bpf.o ./bpf
```

- `//export count_execs` names the entry point. Put its [section](config-reference.md#programs) in
  `build.programs` for repeated builds. The loader must also attach it to the event.
  [Program Sections](support-matrix.md#program-sections) lists every section and how far it is tested.
- Most programs take the context first and return `int32`. The hook determines what the return value means.
  Some sections allow [typed arguments](#program-arguments) after the context.
- TinyGo needs `func main()`. tinybpf removes it from the object. For regular Go tooling, add a
  `//go:build !tinygo` file with an empty `main` as `tinybpf init` does. See [Editor Setup](getting-started.md#editor-setup).

### Program License

The kernel uses the ELF `license` section to decide whether the program can call GPL-only helpers.
tinybpf emits `GPL` by default. To declare your program's license explicitly, put one declaration in the
BPF package and leave the variable unused. For example, a program offered under both MIT and GPL can use this.

```go
//go:section license
var license = "Dual MIT/GPL"
```

The license section describes the BPF program. The [tinybpf tooling](https://github.com/kyleseneker/tinybpf/blob/main/LICENSE)
has its own MIT license. When upgrading from `v0.12.0`, check the [license fix](https://github.com/kyleseneker/tinybpf/blob/main/CHANGELOG.md#0130---2026-12-24)
and inspect custom declarations with `llvm-objdump -s -j license build/count.bpf.o`.

## The Go a Program Can Use

TinyGo compiles the package without a garbage collector or scheduler. Every reachable call must reduce to
BPF instructions, a helper, or a kernel function. The verifier then checks each path through the resulting
program. These restrictions apply to imported code too.

| Construct | Limits and Examples |
|-----------|---------------------|
| Values | Integers, `bool`, fixed arrays, structs, pointers, and `unsafe.Pointer`. Use `unsafe.Add`, `Sizeof`, and `Offsetof` for memory you control. |
| Allocation | `new(T)`, `&T{...}`, and `make([]T, n)` with constant `n` use stack space. Allow for copies, inlined code, and a 512-byte BPF stack limit. |
| Control flow | `if`, `switch`, bounded `for`, and `range` over arrays, integers, and functions such as [`bpf.For`](#kernel-iterators) |
| Calls | Functions, methods, multiple results, generics, closures, and method values called directly or passed as [callbacks](#callbacks) |
| Bytes and strings | [String comparisons](#strings), array and struct equality, assignment, and [`copy` and `clear`](#copies) with bounded lengths |
| Arithmetic | `min`, `max`, unsigned division and remainder. Signed division and remainder require [`--cpu v4`](verifier-debugging.md#bpf-cpu-version) when emitted as instructions. |
| Standard library | Examples include `binary.BigEndian.Uint32`, `strings.HasPrefix`, `math/bits`, and [`sync/atomic`](#atomics). Check the operations reached by the specific call. |

If a function returns a local address or a closure that uses its locals, tinybpf can inline it into the caller
to keep the storage alive. A loop that saves a different address each iteration, such as `ps[i] = &T{}`,
needs a constant bound of at most 512 iterations for unrolling. The stack limit still applies.

### Unsupported

A runtime dependency in a BPF program can cause a build error such as `Go maps are not supported in BPF programs (probe.go:20)`. A use inside a library function is reported at your call to it.

| Construct | Use instead |
|-----------|-------------|
| Go maps | A `bpf.Map` |
| `append`, and `make` or `new` of a size known only at run time | A fixed-size array, or a per-CPU array map for a large buffer |
| Concatenating strings, or `range` over a string | A `[N]byte`, or an index loop |
| Keeping a string of a number of bytes known only at run time | A string of a [constant number of bytes](#strings), or a `[N]byte` |
| `defer` | The cleanup on each return path |
| Calling a function value that may be one function or another at run time | A `switch` that calls each function by its name |
| A helper as a function value, such as `f(bpf.KtimeGetNs)` | A function literal that calls it |
| Interfaces, type assertions, and type switches | Concrete types, or generics |
| `print`, `println`, and `fmt` | [`bpf.Printk`](#printing-to-the-trace-pipe) |
| Goroutines, channels, and `select` | Move concurrent work to the userspace command |
| Floating point | Integers, such as values scaled by a power of ten |
| Signed division and remainder at `--cpu v3` | Unsigned values, or `--cpu v4` (Linux 6.6) |
| Reading through a pointer, or a string, kept in a package-level variable, a map, or an array indexed at run time | The value itself there, or a `switch` that picks one of several |
| Large stack buffers | A per-CPU array map |
| A loop whose bound the verifier can't prove | A constant bound, a variable one capped by a constant (`i < n && i < 64`), [`bpf.For`](#kernel-iterators), or [`bpf.CanLoop`](#loops-on-a-condition) |

Most unsupported constructs fail in TinyGo or tinybpf. LLVM can reject unsupported instructions or excessive
stack use during code generation. An unbounded loop can reach the [Linux verifier](verifier-debugging.md).

### Panics and Runtime Checks

A panic ends the BPF program and returns zero. This includes failed Go bounds checks and integer division by
zero. Go's index checks remain in the generated instructions.

```go
var counts [16]uint64
cpu := bpf.GetSmpProcessorID()
counts[cpu]++ // if cpu >= 16, the program returns 0
```

Check explicitly when zero would be the wrong verdict. For XDP it means `XDP_ABORTED`, for TC `TC_ACT_OK`,
for a socket filter it drops the packet, and for an LSM hook it allows the operation. Check bounds before
acquiring resources. An early exit with a reserved ring buffer record causes an `Unreleased reference` rejection.
A [kernel iterator](#kernel-iterators) is destroyed on panic.

tinybpf removes implicit nil checks. Test a nullable pointer yourself, especially a map lookup result.
A function that can panic must be inlined. `//go:noinline` conflicts with that requirement.
[Callbacks](#callbacks) and [global functions](#global-functions) cannot be inlined, so guard each operation
that could panic in those functions.

### Strings

Convert bytes to a string to compare them, as C does with `__builtin_memcmp`:

```go
switch string(p[:4]) {
case "GET ", "PUT ":
    requests++
}
if strings.HasPrefix(string(buf[:n]), "HTTP/1.") {
    responses++
}
```

For a comparison before any memory write or helper call, the compiler can read the original bytes directly.
In that case `n` can vary at runtime if the verifier knows its [bounds](#bounds). If the string has to survive
a write or call, it needs a stack copy with a constant length, such as `string(p[:16])`. Converting a string
to `[]byte` also needs a constant length.

Read-only operations such as `bytes.Equal`, `strings.HasSuffix`, `strings.Contains`, and `strings.Cut` work
when their inputs satisfy these constraints.

### Copies

`copy` and `clear` take slices of any length, one known only at run time included:

```go
n := copy(line[:], "comm=")
n += copy(line[n:], name[:min(size, 16)])
clear(line[n:])
```

As in Go, `copy` stops at the end of the shorter slice, so a slice of an array needs no check of what fits. Any other length needs [bounds](#bounds) the verifier knows.

A constant length compiles to loads and stores, and any other to a loop over words of up to 8 bytes, as wide as the alignment of both sides allows. The verifier follows that loop word by word, so a low limit on the length keeps a program quick to load.

A copy between places that may overlap, such as two parts of one array, compares their addresses if the length is more than 128 bytes or not a constant. The verifier allows that only for a program loaded with `CAP_PERFMON`.

### Bounds

Give the verifier both a lower and an upper bound before using an offset or length. In the examples below, `n` and `ns` are unsigned. A signed value also needs a check for negative numbers.

```go
size := min(n, 64)     // at most 64, and max(n, 1) is at least 1
index := n & 63        // at most 63
digit := n % 10        // at most 9
slot := bits.Len64(ns) // at most 64, as every count of math/bits

if n < 8 || n > 64 { // from 8 to 64 after this
    return 0
}
```

The compiler drops a check it can tell always passes, even where the verifier can't tell. `bpf.BarrierVar`, libbpf's `barrier_var`, makes it forget what it knows of a value, so a check of the result stays: `n = bpf.BarrierVar(n)`.

## Maps

Choose the map by how the data will be read.

| Need | Map Type | Example |
|------|----------|---------|
| A fixed set of counters | `MapTypeArray` | [cgroup_skb](https://github.com/kyleseneker/tinybpf/tree/main/examples/cgroup_skb) |
| State keyed by a name or ID | `MapTypeHash` | [Tutorial](tutorial.md) |
| Bounded state that can evict older entries | `MapTypeLRUHash` | [xdp](https://github.com/kyleseneker/tinybpf/tree/main/examples/xdp) |
| A scratch buffer for each CPU | `MapTypePerCPUArray` | [rdns](https://github.com/kyleseneker/tinybpf/tree/main/examples/rdns) |
| State that follows a task | `MapTypeTaskStorage` | [off_cpu](https://github.com/kyleseneker/tinybpf/tree/main/examples/off_cpu) |
| A stream of records to userspace | `MapTypeRingbuf` | [bootstrap](https://github.com/kyleseneker/tinybpf/tree/main/examples/bootstrap) |

Declare maps as individual package variables in `main` or an imported package. Each name must be unique in the
object. Use a [map of maps](#maps-of-maps) to choose a map at runtime. A `bpf.Map[K, V]` records the key
and value types in BTF and derives their sizes. Its methods take pointers of those types.

```go
type stats struct {
	Count uint64
	Bytes uint64
}

var counts = bpf.Map[uint32, stats]{Type: bpf.MapTypeHash, MaxEntries: 1024}

func record(pid uint32, size uint64) {
	v := counts.Lookup(&pid)
	if v == nil {
		initial := stats{Count: 1, Bytes: size}
		if counts.Update(&pid, &initial, bpf.NoExist) == 0 {
			return
		}
		v = counts.Lookup(&pid)
		if v == nil {
			return // no space or the entry disappeared
		}
	}
	atomic.AddUint64(&v.Count, 1)
	atomic.AddUint64(&v.Bytes, size)
}
```

`Lookup` returns a pointer to the live value or nil. `Update` and `Delete` return zero on success or a
negative error. Use `bpf.NoExist` to insert, `bpf.Exist` to replace, and `bpf.Any` for either. The retry
above handles another CPU inserting the same key. The two atomic increments are independent. To read both
fields as a consistent pair, see [Spin Locks](#spin-locks).

For a ring buffer, use `bpf.MapDef`. `MaxEntries` here is the capacity in bytes. Choose a power of two
that is a multiple of the page size.

```go
var events = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 1 << 24}
```

Pass the map variable itself by address, for example `bpf.RingbufReserve(unsafe.Pointer(&events), size, 0)`.
Check for nil when the buffer is full. Every successful reservation must end with `RingbufSubmit` or
`RingbufDiscard` on every path. `RingbufOutput` copies an existing record in one call and returns a negative
error on failure.

- `MapDef` also accepts explicit `KeySize` and `ValueSize`. Use `bpf.Map` when the kernel needs value BTF,
  such as for a spin lock or timer.
- Set flags such as `bpf.FNoPrealloc` in `MapFlags`. [Change `MaxEntries` before loading](cli-reference.md#using-the-loader)
  if the command chooses the capacity.
- `TaskStorageGet` looks up task-local state. Pass `bpf.LocalStorageGetFCreate` to create it on demand.

### Pinning a Map

`Pinning: bpf.PinByName` requests a persistent map. With a generated loader, supply the pin directory in
`ebpf.MapOptions`. For an embedded object, the call looks like this.

```go
objs, err := LoadWithOptions(nil, &ebpf.CollectionOptions{
	Maps: ebpf.MapOptions{PinPath: "/sys/fs/bpf/my_probe"},
})
if err != nil {
	return err
}
defer objs.Close()
```

Create the directory on the mounted BPF filesystem first. A map named `counts` is pinned as
`/sys/fs/bpf/my_probe/counts`. Later loads can reuse a compatible pinned map. Closing the loader leaves
the pin in place. Remove it only when the map should stop persisting.

### Types Shared with User Space

For a ring buffer event, put the record in a package both sides import. Keep it to types and constants so
TinyGo needs no runtime initialization. Use fixed-width fields, avoid Go pointers, and mark the struct with
`structs.HostLayout` for C layout.

```go
package event

import "structs"

type Exec struct {
	_    structs.HostLayout
	Pid  int32
	Comm [16]byte
}
```

In the reader, check the size before copying. `encoding/binary` skips implicit padding, which can shift
subsequent fields if the struct contains alignment gaps.

```go
var e event.Exec
size := unsafe.Sizeof(e)
if uintptr(len(record.RawSample)) != size {
	return fmt.Errorf("exec record has %d bytes, want %d", len(record.RawSample), size)
}
copy(unsafe.Slice((*byte)(unsafe.Pointer(&e)), size), record.RawSample)
```

See [bootstrap](https://github.com/kyleseneker/tinybpf/tree/main/examples/bootstrap). For map keys, values,
and globals, [`generate`](cli-reference.md#generated-names-and-types) can declare types directly from BTF.

### Atomics

Different CPUs can run the same program concurrently. Use `sync/atomic` to update shared counters. A plain `n++` can lose updates.

| Go | Compiles to | Kernel |
|----|-------------|--------|
| `atomic.AddUint64`, `atomic.Uint64.Add`, ... with the result unused | BPF's atomic add | Every supported kernel |
| The same with the result used | BPF's fetching atomic add | 5.12 |
| `atomic.LoadUint32`, `atomic.StoreUint64`, `atomic.Uint64.Load`, ... | A volatile load or store, like `READ_ONCE` and `WRITE_ONCE` | Every supported kernel |
| `atomic.CompareAndSwapUint32`, `atomic.SwapUint64`, ... | BPF's `cmpxchg` and `xchg` | 5.12 |

tinybpf lowers atomic loads and stores to volatile accesses on every target. They do **not** order accesses
to other fields. Use a lock where the program type permits it if several fields must change together.

### Spin Locks

To update several fields of a value together, put a `bpf.BpfSpinLock` in the value, as C puts a `struct bpf_spin_lock`, and hold it with `Lock` and `Unlock`:

```go
type flowMetrics struct {
    Bytes   uint64
    Packets uint32
    Lock    bpf.BpfSpinLock
}

var flows = bpf.Map[flowID, flowMetrics]{Type: bpf.MapTypeHash, MaxEntries: 5000}

if f := flows.Lookup(&id); f != nil {
    f.Lock.Lock()
    f.Packets++
    f.Bytes += uint64(size)
    f.Lock.Unlock()
}
```

- The map must be a `bpf.Map`, and a value holds at most one lock.
- While the lock is held, the verifier rejects any call but `Unlock`, and a function that returns holding it.
- XDP, TC, cgroup, LSM, struct_ops, and fentry and fexit programs can use spin locks; kprobe, tracepoint, perf event, and socket filter programs can't.
- Userspace reads a value under its lock with cilium/ebpf's `ebpf.LookupLock` flag. See [`examples/flows`](https://github.com/kyleseneker/tinybpf/tree/main/examples/flows).

### Timers

A `bpf.BpfTimer` in a map value calls a function of the program later, as C's `struct bpf_timer` does. Set it up with the map's `TimerInit` and `TimerSetCallback`, then `Start` it:

```go
type session struct {
    Timer bpf.BpfTimer
    Bytes uint64
}

var sessions = bpf.Map[uint32, session]{Type: bpf.MapTypeHash, MaxEntries: 1024}

func expire(m *bpf.Map[uint32, session], key *uint32, _ *session) int32 {
    m.Delete(key)
    return 0
}

if s := sessions.Lookup(&id); s != nil && sessions.TimerInit(&s.Timer, bpf.ClockMonotonic) == 0 {
    if sessions.TimerSetCallback(&s.Timer, expire) == 0 {
        s.Timer.Start(30_000_000_000, 0) // 30 seconds from now
    }
}
```

- The map must be a `bpf.Map` of type hash, LRU hash, or array, and a value holds at most one timer. It needs Linux 5.15.
- The callback gets the map, and the key and value the timer is in, and must return 0. It can start the timer again.
- It runs after the program returns, so one that captures the program's local variables fails the build. Keep what it needs in the value.
- The kernel cancels a map's timers when userspace closes the map without pinning it.
- Kprobe, tracepoint, raw tracepoint, and perf event programs can't use timers before Linux 7.0.

### Kernel Pointers

A `bpf.Kptr` in a map value keeps an object of the kernel's, such as a task or a cpumask, after the program returns, as C's `__kptr` does. Give it the object's `bpfCore` type. This program keeps a task and releases the one it kept before:

```go
type watch struct {
    Since uint64
    Task  bpf.Kptr[bpfCoreTaskStruct]
}

var watches = bpf.Map[uint32, watch]{Type: bpf.MapTypeArray, MaxEntries: 1}

if task := bpfKfuncBpfTaskFromPid(pid); task != nil {
    if old := w.Task.Xchg(task); old != nil {
        bpfKfuncBpfTaskRelease(old)
    }
}
```

`Load` reads the pointer and leaves it in the map. Another program can release the object meanwhile, so use it between `bpf_rcu_read_lock` and `bpf_rcu_read_unlock`:

```go
bpfKfuncBpfRcuReadLock()
if task := w.Task.Load(); task != nil {
    tgid = task.Tgid
}
bpfKfuncBpfRcuReadUnlock()
```

- The map must be a `bpf.Map`. It needs Linux 6.4, and 6.11 for a `bpf.Kptr` in an array or in a struct within the value.
- `Xchg` gives the map the program's reference to the object, and the program the one it returns, which it must release or keep elsewhere. `Xchg(nil)` takes the object out.
- The kernel releases what a value holds when the value is deleted or the map is freed.
- [kfuncs](#kfuncs) acquire and release each type of object, and the kernel sets which program types can call them.

### Tail Calls

A `bpf.ProgArray` is a program array. Give it its programs in `Programs`, by index, as C initializes `values`, and jump to one with `TailCall`:

```go
const parseDNS = 0

var jumpTable = bpf.ProgArray{MaxEntries: 1, Programs: []bpf.Program{parseDNS: parse_dns}}

//export xdp_main
func xdp_main(ctx unsafe.Pointer) int32 {
    jumpTable.TailCall(ctx, parseDNS)
    return bpf.XDPPass // the jump failed
}

func parse_dns(ctx unsafe.Pointer) int32 {
    return bpf.XDPPass
}
```

- Each function in `Programs` becomes a program, named after it, with its section in `build.programs` like any other, of the same type as the programs that jump to it.
- Leave `//export` off a target you put in `Programs`. TinyGo needs to use it as a function value.
- The loader puts each program in the array when it loads the object, as libbpf and cilium/ebpf do for C. Userspace can replace them through the map.
- A `TailCall` with a constant index keeps it, as `bpf_tail_call_static` does, and the kernel compiles it to a direct jump.
- `TailCall` returns only when it can't jump, such as to an index without a program. The program can then call the target, as in `return parse_dns(ctx)`, which compiles a copy of it in. See [`examples/rdns`](https://github.com/kyleseneker/tinybpf/tree/main/examples/rdns).

### Maps of Maps

A `bpf.MapOfMaps[K, I]` holds maps of type `I`, a `bpf.Map` or a `bpf.MapDef`, by keys of type `K`. Give it its maps in `Values`, by index:

```go
var perCPU = bpf.Map[uint32, uint64]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}

var counters = bpf.MapOfMaps[uint32, bpf.Map[uint32, uint64]]{
    Type: bpf.MapTypeArrayOfMaps, MaxEntries: 4,
    Values: []*bpf.Map[uint32, uint64]{0: &perCPU},
}

if m := counters.Lookup(&index); m != nil {
    if v := m.Lookup(&zero); v != nil {
        *v++
    }
}
```

- `Type` is `bpf.MapTypeArrayOfMaps` or `bpf.MapTypeHashOfMaps`. A hash of maps with `Values` needs a 4-byte key, as loaders put each map at its index.
- The kernel creates it with a template of the maps it holds: `Inner`, or the definition of the first map in `Values`. Userspace can put in any map with the same type, key and value sizes, and flags.
- A program can only look maps up; userspace adds and deletes them.

## Callbacks

Use a Go function, a closure, or a method of a local variable as a helper callback. For synchronous callbacks,
the compiler passes captured state on the stack, much like a C `callback_ctx`. Timers and work queues can
outlive the caller. Keep their state in a map value.

For example, add the contents of a local array and a `bpf.Map[uint32, uint64]` to the same local sum.

```go
var sum uint64
bpf.Loop(uint32(len(weights)), func(i uint64) int64 {
    if i >= uint64(len(weights)) {
        return 1
    }
    sum += weights[i]
    return 0
}, 0)

counts.ForEach(func(_ *bpf.Map[uint32, uint64], pid *uint32, n *uint64) int64 {
    sum += *n
    return 0
})
```

| Helper | Callback | Linux |
|--------|----------|-------|
| `Map.ForEach` | `func(m *bpf.Map[K, V], key *K, value *V) int64` | 5.13 |
| `bpf.ForEachMapElem` for a `bpf.MapDef` | `func(m, key, value unsafe.Pointer) int64` | 5.13 |
| [`Map.TimerSetCallback`](#timers) | `func(m *bpf.Map[K, V], key *K, value *V) int32` | 5.15 |
| `bpf.Loop` | `func(index uint64) int64` | 5.17 |
| `bpf.FindVma` | `func(task, vma unsafe.Pointer) int64` | 5.17 |
| `bpf.UserRingbufDrain` | `func(dynptr unsafe.Pointer) int64` | 6.1 |

- Return 0 to continue iteration or 1 to stop for `Loop`, map iteration, and `UserRingbufDrain`. Return 0 from the timer and `FindVma` callbacks.
- The verifier doesn't take `bpf.Loop`'s index to be below the count, so check it before you index with it, as above. A callback that can panic fails the build.
- The kernel takes only a pointer to the stack as a callback's context, so a method of a package-level variable or a map's value fails the build. Call it from a function literal: `func(i uint64) int64 { return v.step(i) }`.

See [`examples/traceparent`](https://github.com/kyleseneker/tinybpf/tree/main/examples/traceparent).

## Kernel Iterators

Use `bpf.For(start, end)` on Linux 6.4+ to iterate over an integer range. The kernel manages the iterator and
the verifier can reuse its analysis of the loop body. The end is exclusive. The bounds can be variables.
This loop runs inside one BPF invocation. An [iterator program](#iterator-programs) instead produces data when
userspace reads a file.

```go
var sum uint64
for i := range bpf.For(0, int32(n)) {
    sum += weights[i]
}
```

- `break`, `continue`, `return`, labels, and nested loops work as in any other loop. However the program leaves the loop, a [panic](#panics-and-runtime-checks) included, it destroys the iterator first, which the verifier requires.
- The verifier doesn't take the number to be in the range. Go's own check covers an array's index, as above; check the number yourself before you use it with `unsafe.Add`.
- A range of more than 8,388,608 numbers gives none.

For other kernel iterators, such as `task`, `css`, `task_vma`, and `bits`, wrap three
[kfuncs](#kfuncs) in a Go iterator. Initialize the kernel state with `bpf_iter_<type>_new`, call
`_next` until it returns nil or `yield` returns false, and always call `_destroy`. For example, this
iterator visits processes on Linux 6.7+.

```go
// iterTask is struct bpf_iter_task.
type iterTask struct {
    _ [3]uint64
}

func bpfKfuncBpfIterTaskNew(it *iterTask, task *bpfCoreTaskStruct, flags uint32) int32
func bpfKfuncBpfIterTaskNext(it *iterTask) *bpfCoreTaskStruct
func bpfKfuncBpfIterTaskDestroy(it *iterTask)

// tasks gives a range loop each process. It needs Linux 6.7.
func tasks(yield func(task *bpfCoreTaskStruct) bool) {
    var it iterTask
    bpfKfuncBpfIterTaskNew(&it, nil, 0)
    for t := bpfKfuncBpfIterTaskNext(&it); t != nil && yield(t); t = bpfKfuncBpfIterTaskNext(&it) {
    }
    bpfKfuncBpfIterTaskDestroy(&it)
}

for task := range tasks {
    // ...
}
```

### Loops on a Condition

When a loop ends on a condition such as reaching the end of a list, add `bpf.CanLoop()` to the condition.
It requires Linux 6.9+. The kernel limits the loop to 8,388,608 iterations or, on newer kernels, a quarter
of a second. Treat the result as potentially partial if the limit is reached.

```go
task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
depth := uint32(0)
for bpf.CoreRead(&task.Pid) != 0 && bpf.CanLoop() {
    task = bpf.CoreRead(&task.RealParent)
    depth++
}
```

A counter starting at a constant can produce a new verifier state on every iteration. If you see
`The sequence of 8193 jumps is too complex` or `BPF program is too large`, try starting the counter from
a writable, zero-initialized package variable. Its initial value is unknown to the verifier.

```go
var zero uint32

for i := zero; i < n && bpf.CanLoop(); i++ {
    for j := zero; j < i && bpf.CanLoop(); j++ {
        pairs++
    }
}
```

To index an array, use [`bpf.For`](#kernel-iterators). The compiler can turn the index of a loop such as these into a pointer that steps through the array, and the verifier can't bound a pointer that starts from an unknown index.

## Global Functions

The verifier analyzes a local function in the context of each call. It checks a global function once
using its declared parameter types. Moving repeated work into a global function can reduce verifier
complexity, but the function has to handle every value allowed by its signature.

Use `//export` on the called function and list only entry points in `build.programs`. Here the only
entry point is `xdp_main`. It passes its context and a per-CPU map value to `count_packet`.

```go
type counters struct {
    Packets uint64
    Bytes   uint64
}

var stats = bpf.Map[uint32, counters]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}

//export count_packet
func count_packet(ctx *bpf.XDPMd, c *counters) int32 {
    if c == nil {
        return -1
    }
    c.Packets++ // the map has a separate value for each CPU
    c.Bytes += uint64(ctx.DataEnd - ctx.Data)
    return 0
}

//export xdp_main
func xdp_main(ctx *bpf.XDPMd) int32 {
    key := uint32(0)
    if count_packet(ctx, stats.Lookup(&key)) != 0 {
        return bpf.XDPAborted
    }
    return bpf.XDPPass
}
```

Name the programs in `build.programs` or `--section`, since a build that names none takes every `//export` function to be a program.

The verifier knows nothing of a global function's callers, only the types of its parameters:

| Parameter | What the verifier takes it to be |
|-----------|----------------------------------|
| An integer or a `bool` | Any value of its type |
| The program's context, as an `unsafe.Pointer` or a pointer to its [struct](#context-structs) | The context. Needs Linux 6.8 if programs with different contexts call the function, or if the kernel has no struct for theirs, as for tracepoints, fentry, fexit, `tp_btf`, LSM, and struct_ops |
| A pointer to a `bpfCore` struct | A kernel pointer the verifier trusts, such as a `tp_btf` program's argument, and never nil. Needs Linux 6.9 |
| Any other pointer | Nil, or memory of the size of what it points to, so check it for nil first, whatever the callers pass |

- It takes at most five parameters and returns an integer or a `bool`, which its callers take to be any value. A struct, slice, string, function, or map parameter fails the build. Use a map variable directly instead.
- It's never inlined, so one that can panic fails the build.
- A kprobe's arguments aren't pointers the verifier trusts. Pass one as a `uint64` and convert it in the function.

### Replacing a Global Function

Use `freplace/<function>` to replace a global function while its caller runs. The replacement takes
the original parameters. A context is a pointer to its [struct](#context-structs), such as `*bpf.XDPMd` or
`*bpf.SkBuff`. Other pointers must also point to named structs because the kernel matches those types by
name.

Set the replacement program's `AttachTarget` to the loaded program that calls the function. Make sure the
original call survives compilation. For a hook that does nothing by default, use its return value, for
example `return hook(ctx)`. TinyGo can eliminate an unused call without side effects.

## Global Variables

Use a package variable in `main` for a value the command should configure. Pick its section according to
when you need to change it.

| Declaration | Section | When the Command Can Set It |
|-------------|---------|-----------------------------|
| Zero-initialized `var enabled uint32` | `.bss` | Before and after loading |
| `var enabled uint32 = 1` | `.data` | Before and after loading |
| `//go:section .rodata` on its own declaration | `.rodata` | Before loading. The verifier can use the chosen value as a constant. |
| `//go:section .data.options` | `.data.options` | Before and after loading, in a separate data map |

For example, let the loader select a UID once and turn recording on after attachment.

```go
const invalidUID = 0xFFFFFFFF

//go:section .rodata
var targUID uint32 = invalidUID

var enabled uint32

//export execve_enter
func execve_enter(ctx unsafe.Pointer) int32 {
	if enabled == 0 || (targUID != invalidUID && targUID != uint32(bpf.GetCurrentUIDGID())) {
		return 0
	}
	bpf.Printk("exec by uid %d\n\x00", uint64(uint32(bpf.GetCurrentUIDGID())), 0, 0)
	return 0
}
```

For a [generated loader](cli-reference.md#using-the-loader) in a separate package with an external object,
use `VariableSpec.Set` in the callback and `Variable.Set` on the loaded handle.

```go
objs, err := loader.LoadWith(objectPath, func(specs *loader.Specs) error {
	return specs.TargUID.Set(uint32(uid))
})
if err != nil {
	return err
}
defer objs.Close()

tp, err := link.Tracepoint("syscalls", "sys_enter_execve", objs.ExecveEnter, nil)
if err != nil {
	return err
}
defer tp.Close()
if err := objs.Enabled.Set(uint32(1)); err != nil {
	return err
}
```

Without generated code, use cilium/ebpf's `CollectionSpec.Variables` before loading and `Collection.Variables`
afterwards. Only variables in package `main` are exported. The verifier checks both paths of a branch that
depends on a writable variable.

- Use fixed-size arrays for configurable bytes. A pointer, slice, or string variable stores an address that
  the loader cannot relocate. For a fixed string, use a Go `const`.
- Keep initializers computable at compile time. One initializer that calls a helper or computes an address
  can force the entire package to need startup code, which BPF programs lack.
- From a package you import, use constants, such as `time.Second`. Using a variable that needs startup code,
  such as `os.Args`, fails the build.
- Put `//go:section` or `//go:extern` immediately above a standalone `var` declaration. TinyGo ignores
  directives inside `var (...)` blocks and tinybpf reports them. See also [Program License](#program-license).

## Helpers

Look up the signature in [`bpf/helpers.go`](https://github.com/kyleseneker/tinybpf/blob/main/bpf/helpers.go).
Names follow the kernel helper names, for example `bpf_map_lookup_elem` becomes `bpf.MapLookupElem`.
Whether a helper is available depends on the kernel, program type, and license. See also [kfuncs](#kfuncs).

| Purpose | Helpers |
|---------|---------|
| Maps | `MapLookupElem`, `MapUpdateElem`, `MapDeleteElem` |
| Events to userspace | `RingbufReserve`, `RingbufSubmit`, `RingbufOutput`, `PerfEventOutput` |
| Current task | `GetCurrentPidTgid`, `GetCurrentUIDGID`, `GetCurrentComm`, `GetCurrentTask` |
| Memory | `ProbeReadKernel`, `ProbeReadKernelStr`, `ProbeReadUser`, `ProbeReadUserStr` |
| Time and stacks | `KtimeGetNs`, `GetStack`, `GetStackid` |
| Networking | `SkbLoadBytes`, `SkbStoreBytes`, `L3CsumReplace`, `L4CsumReplace`, `Redirect` |
| Control flow | `TailCall`, `Loop` |

A helper may return an address as an integer. Convert it through `uintptr` and `unsafe.Pointer` as
shown in the [CO-RE example](#co-re). Use `bpf.Htons`, `bpf.Ntohs`, `bpf.Htonl`, and `bpf.Ntohl` to
convert network byte order. The package also declares flags such as `bpf.FUserStack` and return codes
such as `bpf.XDPPass` and `bpf.TCActShot`.

A bodyless declaration like `func bpfGetCurrentPidTgid() uint64` also names a helper.
tinybpf suggests an alternative for a misspelled helper. Other bodyless calls must resolve to a
[kfunc](#kfuncs) or a supported intrinsic. Under the standard Go compiler, helper stubs panic when called.

### Printing to the Trace Pipe

`bpf.Printk` is `bpf_printk` with up to three arguments. The format is a string constant that ends in the NUL byte the kernel requires:

```go
bpf.Printk("pid = %d, ret = %d\n\x00", pid, uint64(ret), 0)
```

The output appears in `/sys/kernel/tracing/trace_pipe`. Without the trailing `\x00`, the call fails at run time.

## Program Context

### Context Structs

The `bpf` package declares the contexts of network and cgroup programs. Take a pointer to the one for the
program's section:

```go
//export tc_ingress
func tc_ingress(skb *bpf.SkBuff) int32 {
    if skb.Protocol != uint32(bpf.Htons(0x0800)) { // ETH_P_IP
        return bpf.TCActOK
    }
    skb.Mark = 1
    return bpf.TCActOK
}
```

| Section | Context |
|---------|---------|
| `xdp` | `*bpf.XDPMd` |
| `tc`, `tcx/ingress`, `tcx/egress`, `netkit/primary`, `netkit/peer`, `socket`, `sk_skb`, `cgroup_skb/ingress`, `cgroup_skb/egress`, `flow_dissector`, `lwt_in` and the other `lwt` hooks | `*bpf.SkBuff` |
| `sockops` | `*bpf.BpfSockOps` |
| `sk_msg` | `*bpf.SkMsgMd` |
| `sk_lookup` | `*bpf.BpfSkLookup` |
| `sk_reuseport` | `*bpf.SkReuseportMd` |
| `cgroup/connect4`, `cgroup/bind4`, `cgroup/sendmsg4`, and the other hooks on a socket address | `*bpf.BpfSockAddr` |
| `cgroup/sock_create`, `cgroup/sock_release`, `cgroup/post_bind4`, `cgroup/post_bind6` | `*bpf.BpfSock` |
| `cgroup/getsockopt`, `cgroup/setsockopt` | `*bpf.BpfSockopt` |
| `cgroup/sysctl` | `*bpf.BpfSysctl` |
| `cgroup/dev` | `*bpf.BpfCgroupDevCtx` |
| `netfilter` | A `bpfCore` struct that you declare, as in [netfilter hooks](#netfilter-hooks) |

- A program that takes the context of another section's programs fails the build.
- The kernel lets each program type read and write only some of the fields, and refuses a program that uses another with `invalid bpf_context access`.
- To use a field that some of your kernels lack, read it through a `bpfCore` struct after [checking for it](#kernel-checks), as [`examples/flows`](https://github.com/kyleseneker/tinybpf/tree/main/examples/flows) does.
- The members of a C union share a field, and the others are methods that return a pointer: `*ctx.Reply() = 1` sets `reply` of `struct bpf_sock_ops`.
- Pass a helper the context as `unsafe.Pointer(skb)`.
- Convert the pointer that a helper returns to the struct it points to: `(*bpf.BpfTCPSock)(bpf.TCPSock(unsafe.Pointer(sk)))`. Check it for `nil` before reading a field.

### Program Arguments

For hooks with typed arguments, list the parameters you need after the context. These declarations
illustrate a kprobe and a kretprobe on `do_unlinkat`. Their C counterparts use `BPF_KPROBE` and `BPF_KRETPROBE`.

```go
//export do_unlinkat
func do_unlinkat(ctx unsafe.Pointer, dfd int32, name *bpfCoreFilename) int32 {
    bpf.Printk("unlink dfd=%d\n\x00", uint64(dfd), 0, 0)
    return 0
}

//export do_unlinkat_exit
func do_unlinkat_exit(ctx unsafe.Pointer, ret int32) int32 {
    bpf.Printk("unlink ret=%d\n\x00", uint64(ret), 0, 0)
    return 0
}
```

Use the ELF section to choose the signature.

| Section | Arguments after the context |
|---------|-----------------------------|
| `kprobe`, `uprobe`, and their `.multi` and `.session` forms | The function's, up to 6 on amd64 and 8 on arm64 |
| `kretprobe`, `uretprobe`, `kretsyscall` | One, the return value |
| `ksyscall` | The system call's, up to 6 |
| `fentry`, `fmod_ret`, `lsm` | The function's or the hook's, then, for `fmod_ret` and `lsm`, the result of the programs before this one |
| `fexit`, `fsession` | The function's, then its return value |
| `tp_btf`, `raw_tp` | The tracepoint's |
| [`iter`](#iterator-programs) | The members of its context's struct |
| [`struct_ops`](#struct_ops) | The operation's |

- Give each one the type of the kernel's prototype: a Go integer or `bool` of the same size, or a pointer, such as one to a `bpfCore` struct. A struct, string, or float fails the build.
- Leave out those after the last you use, and name any other you don't use `_`.
- The first parameter is always the context, as an `unsafe.Pointer` or a pointer to its struct, such as `*bpf.PtRegs`. A program that starts with an argument instead fails the build.
- An `freplace` program's parameters are those of the [function it replaces](#global-functions), whether or not one is a context.
- Programs of other types take only the context, as does a program in a `bpf.ProgArray`.
- Only the kernel can call a program that takes arguments, so move code it shares with others into a function.

### Tracepoints

Check the target's tracefs record before copying a layout. For example, to locate the `filename` and `argv`
fields of `sys_enter_execve`, inspect their offsets and widths.

```bash
sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_execve/format
```

A tracepoint's context is the event's record, laid out as `/sys/kernel/tracing/events/<category>/<event>/format` lists it. Declare a struct with the same layout:

```go
type execveArgs struct {
    _        [16]byte // the common fields and syscall number
    Filename uint64
    Argv     uint64
}

args := (*execveArgs)(ctx)
```

### Kprobes and System Calls

A kprobe takes the probed function's [arguments](#program-arguments), and a kretprobe can take its
return value. The verifier cannot infer the kernel type of a pointer loaded from a register. Use
[`bpf.CoreRead`](#co-re) or `bpf.ProbeReadKernel` to read through it.

```go
type bpfCoreFilename struct {
    Name *byte
}

//export do_unlinkat
func do_unlinkat(ctx unsafe.Pointer, dfd int32, name *bpfCoreFilename) int32 {
    filename := bpf.CoreRead(&name.Name)
    bpf.Printk("unlink %s\n\x00", uint64(uintptr(unsafe.Pointer(filename))), 0, 0)
    return 0
}
```

A syscall wrapper may take a single pointer to saved registers. With `ksyscall/execve` you can declare
the syscall arguments directly. For dynamic argument selection, read the `*bpf.PtRegs` context yourself.

| What You Need | Accessors |
|---------------|-----------|
| Function arguments | `Parm1` through `Parm5` |
| Return value | `Ret` |
| Syscall arguments | `SyscallParm1` through `SyscallParm5` |

[`--arch`](cli-reference.md#build) selects the target register layout. For complete probes, see
[kprobe](https://github.com/kyleseneker/tinybpf/tree/main/examples/kprobe) and
[attach-types](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types).

### Uprobes on Go Functions

Go's register ABI differs from the C convention used for typed uprobe arguments. Take only a `*bpf.PtRegs`
context. Use `GoArg1` through `GoArg5` for integer arguments and `GoResult` for the first result.

A uretprobe replaces the return address on the goroutine stack, which can break Go stack unwinding.
The [uprobe example](https://github.com/kyleseneker/tinybpf/tree/main/examples/uprobe) places a uprobe
on each return instruction, where the result is already in its register.

### fentry, fexit, and BTF Tracepoints

For fentry, fexit, `tp_btf`, LSM, and struct_ops hooks, the verifier can know a pointer's kernel type from
BTF. In that case, read the field directly. This version of the unlink probe uses the same `bpfCoreFilename`
declaration as the kprobe above.

```go
//export do_unlinkat
func do_unlinkat(ctx unsafe.Pointer, dfd int32, name *bpfCoreFilename) int32 {
    var buf [128]byte
    if bpf.ProbeReadKernelStr(unsafe.Pointer(&buf), uint32(len(buf)), unsafe.Pointer(name.Name)) > 0 {
        bpf.Printk("unlink %s\n\x00", uint64(uintptr(unsafe.Pointer(&buf))), 0, 0)
    }
    return 0
}
```

The context holds arguments in 8-byte slots. Declared arguments are read at entry. When a slot exists
only on some kernels, guard access before reading it, as in
[off_cpu](https://github.com/kyleseneker/tinybpf/tree/main/examples/off_cpu). A load past the last slot
fails verification.

For a kernel that lacks a particular fentry target, compile a fallback kprobe into the same object.
[fsdist](https://github.com/kyleseneker/tinybpf/tree/main/examples/fsdist) uses `LoadWith` to set the
unused program's spec to nil and select the target for the active program. See also
[fentry](https://github.com/kyleseneker/tinybpf/tree/main/examples/fentry).

### Iterator Programs

An iterator program writes records as userspace reads a file. The section selects the kernel objects
to visit, for example `iter/task` for tasks. Use `iter.s/` for a sleepable iterator where supported.
The last invocation may have no object. Test the pointer before accessing it.

```go
type bpfCoreBpfIter__task struct {
    Meta *bpfCoreBpfIterMeta
    Task *bpfCoreTaskStruct
}

type bpfCoreBpfIterMeta struct {
    Seq unsafe.Pointer // the file
}

//export dump_tasks
func dump_tasks(ctx *bpfCoreBpfIter__task) int32 {
    task := ctx.Task
    if task == nil { // the last call, after every task
        return 0
    }
    bpf.SeqPrint(ctx.Meta.Seq, "%d %d\n\x00", uint64(task.Tgid), uint64(task.Pid))
    return 0
}
```

- `bpf.SeqPrint` is `BPF_SEQ_PRINTF`, whose format ends in a NUL byte, as [`bpf.Printk`](#printing-to-the-trace-pipe)'s does. `bpf.SeqWrite` writes bytes, such as a struct's.
- Every pointer in the context but `Meta` can be nil. Copy one to a variable to check it, as above: the verifier takes each read of the context for another pointer.
- A program can take the struct's members as [arguments](#program-arguments) instead: `func dump_tasks(_ unsafe.Pointer, meta *bpfCoreBpfIterMeta, task *bpfCoreTaskStruct) int32`.
- Attach it with cilium/ebpf's `link.AttachIter`, which takes the map for `iter/bpf_map_elem`, and read the file its `Open` returns.

See [`examples/task_iter`](https://github.com/kyleseneker/tinybpf/tree/main/examples/task_iter).

### Packets

Check the end of each header against `data_end` before reading it. This XDP fragment handles an Ethernet
frame with a directly encapsulated IPv4 header. It skips other protocols, including VLAN-tagged frames.

```go
data, end := uintptr(ctx.Data), uintptr(ctx.DataEnd) // ctx is a *bpf.XDPMd
l3 := data + unsafe.Sizeof(ethHdr{})
if l3 > end {
	return bpf.XDPPass
}
eth := (*ethHdr)(unsafe.Pointer(data))
if eth.Proto != bpf.Htons(0x0800) || l3+unsafe.Sizeof(ipHdr{}) > end {
	return bpf.XDPPass
}
ip := (*ipHdr)(unsafe.Pointer(l3))
```

tinybpf preserves packet pointer arithmetic through `uintptr` so the verifier can relate the check to
the read. After a helper that can move the packet buffer, reload the pointers and check again. See
[xdp](https://github.com/kyleseneker/tinybpf/tree/main/examples/xdp) and
[tc](https://github.com/kyleseneker/tinybpf/tree/main/examples/tc) for complete programs with the header types.

An interface can receive a packet in several buffers, such as a jumbo frame. Put an XDP program that accepts these in the
section `xdp.frags`, which needs Linux 5.18. `ctx.DataEnd` is then the end of the first buffer. `bpf.XDPGetBuffLen`
returns the length of the whole packet, and `bpf.XDPLoadBytes` and `bpf.XDPStoreBytes` reach all of it.

A `flow_dissector` program finds the addresses and ports that the kernel hashes packets by. It fills in `skb.FlowKeys` from
the header at `skb.Data` plus `skb.FlowKeys.Nhoff`, and returns `bpf.FlowDissectorOK`, or, from Linux 6.1,
`bpf.FlowDissectorContinue` to leave the packet to the kernel. The verifier needs a limit on `Nhoff`, such as 1000, before
you add it. Attach the program to a network namespace with cilium/ebpf's `link.AttachNetNs`.

### XDP Redirects

An XDP program can redirect a packet to an interface in a `bpf.MapTypeDevmap` map, or to a CPU in a `bpf.MapTypeCPUMap`
map. The map's value can name a second program to run there, in the section `xdp/devmap` or `xdp/cpumap`:

```go
var uplinks = bpf.Map[uint32, bpf.BpfDevmapVal]{Type: bpf.MapTypeDevmap, MaxEntries: 8}

//export forward
func forward(*bpf.XDPMd) int32 { // in the section xdp
    return int32(bpf.RedirectMap(unsafe.Pointer(&uplinks), 0, bpf.XDPPass)) // or pass it if the map has no key 0
}

//export limit_size
func limit_size(ctx *bpf.XDPMd) int32 { // in the section xdp/devmap
    if ctx.DataEnd-ctx.Data > 1514 {
        return bpf.XDPDrop
    }
    return bpf.XDPPass // to ctx.EgressIfindex
}
```

The loader fills the map, here with cilium/ebpf:

```go
err := uplinks.Put(uint32(0), bpf.BpfDevmapVal{Ifindex: uint32(uplink.Index), BpfProg: uint32(limitSize.FD())})
```

- The flag `bpf.FBroadcast` sends the packet to every interface in the map, and `bpf.FBroadcast|bpf.FExcludeIngress` to
  all but the one that received it.
- A `bpf.MapTypeCPUMap` map's keys are CPUs, and its values `bpf.BpfCpumapVal`.
- Don't attach the second program to an interface. Leave `BpfProg` at 0 to run none.

### tcx and netkit

A `tcx/ingress` or `tcx/egress` program runs for each packet that an interface receives or sends, as a `tc` program
does, but needs no qdisc. A `netkit/primary` or `netkit/peer` program runs for each packet that one end of a netkit
device sends to the other: a pair of interfaces, like veth's, that can connect a container to its host. This
`netkit/peer` program drops the IPv6 packets that the container sends:

```go
//export from_container
func from_container(skb *bpf.SkBuff) int32 {
    if skb.Protocol == uint32(bpf.Htons(0x86dd)) { // ETH_P_IPV6
        return bpf.NetkitDrop
    }
    return bpf.NetkitNext
}
```

- Several programs can share a hook. `bpf.TCXNext` and `bpf.NetkitNext` leave the packet to the next program. Any other
  result is final.
- Return what `bpf.Redirect` returns to have another interface send the packet or, with `bpf.FIngress`, receive it.
- Attach the program with cilium/ebpf's `link.AttachTCX` or `link.AttachNetkit`, whose `Anchor` places it before or after
  another. Both netkit hooks take the primary interface.
- tcx needs Linux 6.6, and netkit 6.7.

### TCP Connections

The kernel calls a `sockops` program when a socket in its cgroup opens a TCP connection, accepts one, and does the
other things that `bpf.SockOpsTCPConnectCb` and the constants beside it name. It makes some of those calls only for a
socket that the program asks them for. This program prints the state changes of each connection that a process opens:

```go
//export tcp_states
func tcp_states(ctx *bpf.BpfSockOps) int32 {
    switch ctx.Op {
    case bpf.SockOpsTCPConnectCb:
        bpf.SockOpsCbFlagsSet(unsafe.Pointer(ctx), bpf.SockOpsStateCbFlag)
    case bpf.SockOpsStateCb: // from Args[0] to Args[1], such as bpf.TCPEstablished
        bpf.Printk("port %d: %d to %d\n\x00", uint64(bpf.Ntohl(ctx.RemotePort)), uint64(ctx.Args[0]), uint64(ctx.Args[1]))
    }
    return 1
}
```

- `RemotePort` is in network byte order, for `bpf.Ntohl`, and `LocalPort` in the host's.
- To answer an operation, such as `bpf.SockOpsNeedsEcn`, set `*ctx.Reply()` and return 1.
- Attach it with cilium/ebpf's `link.AttachCgroup`.

### Data Between Sockets

An `sk_msg` program decides what becomes of the data that the sockets in a `bpf.MapTypeSockmap` or
`bpf.MapTypeSockhash` map send, and an `sk_skb` program of the data that they receive: `bpf.SkPass`, `bpf.SkDrop`, or
another socket in such a map. These two programs hand what a process sends over IPv4 straight to the process at the other
end of its connection, if that is in the same network namespace:

```go
// connection is what one end of a connection knows it by, which no other connection of the host shares.
type connection struct {
    Namespace             uint64
    LocalIP, RemoteIP     uint32
    LocalPort, RemotePort uint32
}

var sockets = bpf.Map[connection, uint32]{Type: bpf.MapTypeSockhash, MaxEntries: 65535}

//export add_socket
func add_socket(ctx *bpf.BpfSockOps) int32 {
    const ipv4 = 2 // AF_INET
    isNew := ctx.Op == bpf.SockOpsActiveEstablishedCb || ctx.Op == bpf.SockOpsPassiveEstablishedCb
    if isNew && ctx.Family == ipv4 {
        key := connection{bpf.GetNetnsCookie(unsafe.Pointer(ctx)), ctx.LocalIP4, ctx.RemoteIP4, ctx.LocalPort, bpf.Ntohl(ctx.RemotePort)}
        bpf.SockHashUpdate(unsafe.Pointer(ctx), unsafe.Pointer(&sockets), unsafe.Pointer(&key), bpf.Any)
    }
    return 1
}

//export send_to_peer
func send_to_peer(ctx *bpf.SkMsgMd) int32 {
    peer := connection{bpf.GetNetnsCookie(unsafe.Pointer(ctx)), ctx.RemoteIP4, ctx.LocalIP4, bpf.Ntohl(ctx.RemotePort), ctx.LocalPort}
    bpf.MsgRedirectHash(unsafe.Pointer(ctx), unsafe.Pointer(&sockets), unsafe.Pointer(&peer), bpf.FIngress)
    return bpf.SkPass // to the peer, or through the network if the map doesn't have it
}
```

- With `bpf.FIngress` the other socket receives the data. Without it, the other socket sends the data.
- A socket enters the map from a `sockops` program, as here, or when a loader puts its file descriptor there.
- Attach `sk_msg` and `sk_skb` programs to the map, with cilium/ebpf's `link.RawAttachProgram` and the map's file
  descriptor as its `Target`, before the sockets enter it.

### The Socket That Receives

An `sk_lookup` program chooses the socket that a new TCP connection or a UDP packet goes to, whatever address and port
the socket is bound to. This one gives a single server every TCP connection to ports 7000 through 7999:

```go
var servers = bpf.Map[uint32, uint32]{Type: bpf.MapTypeSockmap, MaxEntries: 1}

//export choose_server
func choose_server(ctx *bpf.BpfSkLookup) int32 {
    const tcp = 6 // IPPROTO_TCP
    if ctx.Protocol != tcp || ctx.LocalPort < 7000 || ctx.LocalPort > 7999 {
        return bpf.SkPass // to the socket that the kernel finds
    }
    key := uint32(0)
    server := bpf.MapLookupElem(unsafe.Pointer(&servers), unsafe.Pointer(&key))
    if server == nil {
        return bpf.SkDrop
    }
    err := bpf.SkAssign(unsafe.Pointer(ctx), server, 0)
    bpf.SkRelease(server)
    if err != 0 {
        return bpf.SkDrop
    }
    return bpf.SkPass // to the server
}
```

- `bpf.SkDrop` refuses the connection or packet, as if no socket had its port.
- Release each socket that a lookup returns, on every path.
- With `bpf.SkLookupFReplace`, `bpf.SkAssign` replaces a socket that was chosen before. With `bpf.SkLookupFNoReuseport`,
  the chosen socket receives, rather than any of those that share its port through `SO_REUSEPORT`.
- Attach the program to a network namespace with cilium/ebpf's `link.AttachNetNs`, and have the loader put the server's
  file descriptor in the map.
- A sockmap refuses the multipath TCP sockets that Go's `net.Listen` makes. Listen with a `net.ListenConfig` after its
  `SetMultipathTCP(false)`.

An `sk_reuseport` program chooses among the sockets that share a port through `SO_REUSEPORT`:

```go
var workers = bpf.Map[uint32, uint32]{Type: bpf.MapTypeReuseportSockarray, MaxEntries: 4}

//export choose_worker
func choose_worker(ctx *bpf.SkReuseportMd) int32 {
    key := ctx.Hash % 4
    if bpf.SkSelectReuseport(unsafe.Pointer(ctx), unsafe.Pointer(&workers), unsafe.Pointer(&key), 0) != 0 {
        return bpf.SkDrop
    }
    return bpf.SkPass
}
```

- Put the sockets' file descriptors in the map once they are bound, then set the socket option `SO_ATTACH_REUSEPORT_EBPF`
  of one of them to the program's.
- If the program returns `bpf.SkPass` without choosing a socket, the kernel chooses one.
- In the section `sk_reuseport/migrate`, from Linux 5.14, the program also chooses a new socket for each connection that
  waits in one that closes. `ctx.MigratingSk` is then not `nil`.

### Cgroup Hooks

A program in a `cgroup` section runs when a process in its cgroup, or in one below that, does what the section names. It
returns 1 to allow it, or 0 to refuse it with `EPERM`. This one connects a socket to a proxy on the same host in place of
10.0.0.1:80:

```go
//export use_proxy
func use_proxy(ctx *bpf.BpfSockAddr) int32 { // in the section cgroup/connect4
    if ctx.UserIP4 == bpf.Htonl(0x0a000001) && ctx.UserPort == uint32(bpf.Htons(80)) {
        ctx.UserIP4 = bpf.Htonl(0x7f000001)
        ctx.UserPort = uint32(bpf.Htons(8080))
    }
    return 1
}
```

This one refuses to open a disk for writing:

```go
//export protect_disks
func protect_disks(ctx *bpf.BpfCgroupDevCtx) int32 { // in the section cgroup/dev
    access, kind := ctx.AccessType>>16, ctx.AccessType&0xffff
    if kind == bpf.DevcgDevBlock && access&bpf.DevcgAccWrite != 0 {
        return 0
    }
    return 1
}
```

- Attach the program to a cgroup with cilium/ebpf's `link.AttachCgroup`.
- To refuse with another error, such as `EACCES`, call `bpf.SetRetval(-13)` before returning 0. This needs Linux 5.18, and
  doesn't work in `cgroup_skb` programs.
- A program that changes the address that `recvmsg`, `getpeername`, or `getsockname` gives can't refuse, and returns 1.
- A `cgroup_skb` program drops a packet by returning 0. Its `skb.Data` starts at the IP header.
- A `cgroup/setsockopt` program can handle an option itself: set `ctx.Optlen` to -1 to keep it from the kernel.
- A `cgroup/getsockopt` program runs after the kernel. Set `ctx.Retval` to 0 to give a value where the kernel gave an
  error.
- In a `cgroup/sysctl` program, `bpf.SysctlGetName` gives a name such as `net/ipv4/ip_forward`, or `ip_forward` with
  `bpf.FSysctlBaseName`.

### Netfilter Hooks

A `netfilter` program accepts or drops a packet where an iptables or nftables rule would, from Linux 6.4. Its context holds
the kernel's own packet, which it reads through a `bpf.BpfDynptr`. This one drops IPv4 TCP packets to port 23:

```go
// bpfCoreBpfNfCtx is struct bpf_nf_ctx.
type bpfCoreBpfNfCtx struct {
    Skb *bpfCoreSkBuff
}

// bpfCoreSkBuff is struct sk_buff.
type bpfCoreSkBuff struct {
    Len uint32
}

func bpfKfuncBpfDynptrFromSkb(skb *bpfCoreSkBuff, flags uint64, packet *bpf.BpfDynptr) int32

//export block_telnet
func block_telnet(ctx *bpfCoreBpfNfCtx) int32 {
    var packet bpf.BpfDynptr
    var ip [20]byte // an IPv4 header, up to its options
    if bpfKfuncBpfDynptrFromSkb(ctx.Skb, 0, &packet) != 0 ||
        bpf.DynptrRead(unsafe.Pointer(&ip), uint32(len(ip)), unsafe.Pointer(&packet), 0, 0) != 0 {
        return bpf.NfAccept
    }
    const tcp = 6
    if ip[9] != tcp || ip[6]&0x1f != 0 || ip[7] != 0 { // only the first fragment of a packet has the ports
        return bpf.NfAccept
    }
    var port [2]byte
    tcpHeader := uint32(ip[0]&0xf) * 4 // after the options
    if bpf.DynptrRead(unsafe.Pointer(&port), uint32(len(port)), unsafe.Pointer(&packet), tcpHeader+2, 0) != 0 {
        return bpf.NfAccept
    }
    if port[0] == 0 && port[1] == 23 {
        return bpf.NfDrop
    }
    return bpf.NfAccept
}
```

Attach it with cilium/ebpf's `link.AttachNetfilter`, which takes the protocol family, the hook, and the priority.

### Routes

An `lwt_in`, `lwt_out`, or `lwt_xmit` program runs for the packets that a route receives or sends. Only `lwt_xmit` can
change them. This one sends them inside others, through an IPIP tunnel to 192.0.2.1:

```go
type ipv4 struct {
    VersionLength, TOS uint8
    Length             uint16
    ID, Fragment       uint16
    TTL, Protocol      uint8
    Checksum           uint16 // which the kernel fills in
    Source, Dest       uint32
}

//export tunnel
func tunnel(skb *bpf.SkBuff) int32 {
    outer := ipv4{VersionLength: 0x45, TTL: 64, Protocol: 4} // IPPROTO_IPIP
    outer.Length = bpf.Htons(uint16(skb.Len + 20))
    outer.Source = bpf.Htonl(0xc6336401) // 198.51.100.1
    outer.Dest = bpf.Htonl(0xc0000201)   // 192.0.2.1
    if bpf.LwtPushEncap(unsafe.Pointer(skb), bpf.LwtEncapIP, unsafe.Pointer(&outer), 20) != 0 {
        return bpf.LwtDrop
    }
    return bpf.LwtReroute
}
```

- Attach it with a route: `ip route add 10.1.0.0/16 encap bpf xmit obj tunnel.o section lwt_xmit dev eth0`.
- `bpf.LwtReroute` has the kernel route the packet by its new header. `bpf.LwtOK` sends it on as the route says.
- `skb.Data` starts at the IP header.
- An `lwt_seg6local` program runs for packets with an IPv6 segment routing header. After `bpf.LwtSeg6Action` chooses where
  the packet goes, return `bpf.LwtRedirect`.

### User Memory

A user pointer in a syscall record cannot be dereferenced directly. Use `ProbeReadUser` for a fixed-size
value or `ProbeReadUserStr` for a string. For example, after reading the [execve tracepoint](#tracepoints)
arguments, copy the filename while the calling task is still in context.

```go
var name [128]byte
n := bpf.ProbeReadUserStr(unsafe.Pointer(&name), uint32(len(name)), unsafe.Pointer(uintptr(args.Filename)))
if n <= 0 {
	return 0
}
```

The positive return value includes the terminating zero. Long paths can be truncated to fit.

## CO-RE

Compile Once – Run Everywhere (CO-RE) lets a loader adjust field offsets to the target kernel using
BPF Type Format (BTF) metadata. The build machine needs no running Linux kernel. The target needs matching
BTF and the fields you use, or an explicit [fallback](#fields-that-differ-between-kernels). CO-RE does
not change the architecture selected by [`--arch`](cli-reference.md#build).

Declare only the fields you read. Prefix the kernel type name with `bpfCore`.

```go
type bpfCoreTaskStruct struct {
    Pid        int32
    Tgid       int32
    RealParent *bpfCoreTaskStruct
}
```

Names are converted to the kernel's snake case, with a run of capitals as one word and underscores kept:

| Go | Kernel |
|----|--------|
| `bpfCoreTaskStruct` | `task_struct` |
| `Pid`, `PID` | `pid` |
| `LoginUid`, `LoginUID` | `login_uid` |
| `SkcV6Daddr` | `skc_v6_daddr` |
| `__data_loc_filename` | `__data_loc_filename` |
| `bpfCore__SkBuff` | `__sk_buff` |

Hold the kernel pointer in a variable of the struct's pointer type and read each field through it. In a kprobe or tracepoint, read the field with `bpf.CoreRead`, as C does with `BPF_CORE_READ`; where the pointer carries its kernel type, as in fentry, read it directly:

```go
task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
ppid := bpf.CoreRead(&bpf.CoreRead(&task.RealParent).Tgid) // BPF_CORE_READ(task, real_parent, tgid)
```

`bpf.CoreRead` returns a zero value if it can't read the field. To tell that from a field that is zero, or to read a field straight into a map value or an event, use `bpf.ProbeReadKernel(unsafe.Pointer(&ev.Ppid), 4, unsafe.Pointer(&parent.Tgid))`, which returns an error.

Access `bpfCore` fields through kernel pointers. A local value, composite literal, or element of a Go array
or slice uses Go's layout, so tinybpf rejects those field reads. Omit the prefix for structs you lay out
yourself, such as kfunc options.

The compiler knows the address of a kernel symbol or a map, and folds a field access on it before tinybpf can
relocate it, which fails the build. Pass the address through `bpf.BarrierVar`, as in
`task := bpf.BarrierVar((*bpfCoreTaskStruct)(unsafe.Pointer(&initTask)))`.

For an embedded kernel struct, declare a nested `bpfCore` or anonymous struct and follow the fields,
for example `&sk.__skCommon.SkcDport` for a member of `struct sock`. An array of kernel structs works the same
way, as in `task.Signal.Rlim[7].RlimMax`; to index it with a variable, declare the elements as a `bpfCore` struct.
An array of arrays, such as `samples.Ts[i][2]`, needs that at any index. Declare its inner dimensions as the kernel
does: many kernels' type information doesn't have them.

Go checks an index against the length you declare. Where a kernel's array may be shorter, check that the element ends
within `bpf.CoreFieldSize` of the array first.

For an enum field, declare a `bpfCore` integer type with the kernel enum's name and width. A plain
integer can cause a type mismatch at load time.

```go
type bpfCoreScxExitKind int32 // enum scx_exit_kind

type bpfCoreScxExitInfo struct {
    Kind bpfCoreScxExitKind
}
```

For a bit field such as `skc_reuse:4` in `struct sock_common`, declare an integer field and use
`bpf.CoreReadBitfield`. It reads at the relocated offset and sign-extends signed fields.

```go
reuse := bpf.CoreReadBitfield(unsafe.Pointer(&sk.__skCommon.SkcReuse))
```

It reads a field that is a bit field on some kernels and not on others, such as `sk_protocol`, either way. See [`examples/bindsnoop`](https://github.com/kyleseneker/tinybpf/tree/main/examples/bindsnoop).

Read fields individually. Copying an entire kernel struct into a Go struct can read the wrong offsets.
tinybpf rejects field reads for which it cannot identify a relocation type.

### Kernel Checks

The `bpf` package asks about the kernel's types as libbpf's `bpf_core_*` macros do. The loader resolves each answer from the kernel's BTF, so the verifier sees a constant and skips the branch the kernel can't take.

| Go | Returns |
|----|---------|
| `bpf.CoreTypeExists[T]()` | 1 if the kernel has T's type, or 0 |
| `bpf.CoreTypeSize[T]()` | the size in bytes of the kernel's type |
| `bpf.CoreFieldExists(field)` | 1 if the kernel's struct has the field, or 0 |
| `bpf.CoreFieldSize(field)` | the size in bytes of the kernel's field |
| `bpf.CoreFieldOffset(field)` | the offset in bytes of the field in the outermost of the kernel's structs around it |
| `bpf.CoreEnumValue[E](name)` | the kernel's value of the enumerator `name` of E's enum |
| `bpf.CoreEnumValueExists[E](name)` | 1 if E's enum in the kernel has the enumerator `name`, or 0 |

T is a `bpfCore` struct the program also uses, such as through a typed pointer, since TinyGo describes only the types a program uses. A field is the address of a `bpfCore` struct's field, as `bpf_core_field_exists` takes the field. E is a `bpfCore` integer type named for the kernel's enum, as `bpfCoreCgroupSubsysID` is for `enum cgroup_subsys_id`, and `name` a constant string:

```go
if bpf.CoreTypeExists[bpfCoreSchedExtEntity]() != 0 {
    // read through a *bpfCoreSchedExtEntity
}
if bpf.CoreFieldExists(unsafe.Pointer(&task.Tgid)) != 0 {
    bpf.ProbeReadKernel(unsafe.Pointer(&ev.Tgid), 4, unsafe.Pointer(&task.Tgid))
}

type bpfCoreCgroupSubsysID int32

memory := bpf.CoreEnumValue[bpfCoreCgroupSubsysID]("memory_cgrp_id") // an index into css_set's subsys
```

### Fields That Differ Between Kernels

When a kernel renames a field, declare a struct for each version with a `___` suffix, as C does with flavors such as `task_struct___old`; the loader ignores the suffix. Check which field the kernel has, and read each version through a pointer of its own type:

```go
type bpfCoreTaskStruct___new struct {
    __state uint32
}

type bpfCoreTaskStruct___old struct {
    State int64
}

n := (*bpfCoreTaskStruct___new)(task)
if bpf.CoreFieldExists(unsafe.Pointer(&n.__state)) != 0 {
    bpf.ProbeReadKernel(unsafe.Pointer(&state32), 4, unsafe.Pointer(&n.__state))
} else {
    o := (*bpfCoreTaskStruct___old)(task)
    bpf.ProbeReadKernel(unsafe.Pointer(&state64), 8, unsafe.Pointer(&o.State))
}
```

With `tinybpf build` you can access the field through an inline conversion such as
`(*bpfCoreTaskStruct___old)(task).State`. When [linking IR](cli-reference.md#link), keep a typed local
variable so the field can be relocated. See [off_cpu](https://github.com/kyleseneker/tinybpf/tree/main/examples/off_cpu).

## struct_ops

A struct_ops map sets the operations of a kernel struct, such as a sched_ext scheduler's `struct sched_ext_ops`, and registers it with the kernel. Declare the struct with the `bpfCore` prefix, listing only the members you set, and pass the variable's address to `bpf.StructOps` in `main`:

```go
type bpfCoreSchedExtOps struct {
    Running func(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32
    Name    [128]byte
}

func countRunning(ctx unsafe.Pointer, p *bpfCoreTaskStruct) int32 {
    // ...
    return 0
}

var countingSched = bpfCoreSchedExtOps{Running: countRunning, Name: [128]byte{'c', 'o', 'u', 'n', 't', 'i', 'n', 'g'}}

func main() {
    bpf.StructOps(unsafe.Pointer(&countingSched))
}
```

Each function member becomes a program in `struct_ops/<name>`. Declare the operation's
[arguments](#program-arguments) after its context. Return the operation's result, or zero for a void
operation. Pass the generated map handle to `link.AttachStructOps`. See the
[default scheduler](https://github.com/kyleseneker/tinybpf/tree/main/examples/sched_ext) and the
[scheduler with a counter](https://github.com/kyleseneker/tinybpf/tree/main/examples/sched_ext_counter).

An operation that sleeps, as a scheduler's `init` does to create a dispatch queue with `scx_bpf_create_dsq`, needs its function in a `struct_ops.s` section, which [`programs`](config-reference.md#programs) in `tinybpf.json` gives it:

```json
{
  "build": {
    "programs": {
      "initSched": "struct_ops.s/init"
    }
  }
}
```

The kernel rejects a sleepable program for an operation that can't sleep, such as `running`.

## kfuncs

Kernel features newer than the helper list are kfuncs, kernel functions the loader resolves by name against the kernel's BTF. Declare one without a body, named `bpfKfunc` plus the kfunc's name in camel case, with the types of the kernel's prototype:

```go
// bpfCoreTaskStruct is struct task_struct, with the fields the program reads.
type bpfCoreTaskStruct struct {
    Pid int32
}

func bpfKfuncBpfTaskFromPid(pid int32) *bpfCoreTaskStruct
func bpfKfuncBpfTaskRelease(task *bpfCoreTaskStruct)
```

A run of capitals is one word, so `bpfKfuncBpfTaskFromPID` also names `bpf_task_from_pid`; underscores are kept, for names camel case can't express (`bpfKfuncBpf_x_y` names `bpf_x_y`).

Imported packages can declare kfuncs and expose wrappers that call them. If multiple packages declare
the same kernel symbol, the declarations must agree, including the types behind pointers.

The build gives each kfunc its declaration's prototype, as clang gives a kfunc its C prototype, and the loader matches it to the kernel's, so build on any machine. The types it matches are:

- An integer of the kernel's width, such as `int32` for `s32` and `uint64` for `u64`, and `bool` for `bool`.
- `*T` for a pointer to a struct, where `T` is a `bpfCore` struct whose fields the program reads, as above, or a Go struct the program lays out itself, such as the options it passes `bpf_xdp_ct_lookup` with their size.
- `unsafe.Pointer` for `void *`.
- A `func` of these types for a function; see [kfuncs that take a function](#kfuncs-that-take-a-function).

A string has no matching kernel ABI type, so the build rejects it. A valid Go declaration with the
wrong kernel prototype fails later. For example, using `unsafe.Pointer` for `struct task_struct *`
can produce a `type mismatch between Void and Struct` diagnostic. See
[kfunc-task](https://github.com/kyleseneker/tinybpf/tree/main/examples/kfunc-task) and
[troubleshooting](troubleshooting.md#a-kfunc-fails-to-load).

### kfuncs That Take a Function

Declare the parameter as a `func` with the types of the kernel's callback, and pass a Go function. This one runs later, from a work queue in a map value, C's `struct bpf_wq`, where it can use helpers that sleep:

```go
type job struct {
    Work bpf.BpfWq
    Runs uint64
}

var jobs = bpf.Map[uint32, job]{Type: bpf.MapTypeHash, MaxEntries: 1024}

func bpfKfuncBpfWqInit(wq *bpf.BpfWq, m unsafe.Pointer, flags uint32) int32
func bpfKfuncBpfWqSetCallback(wq *bpf.BpfWq, callback func(m unsafe.Pointer, key *int32, value unsafe.Pointer) int32, flags uint32) int32
func bpfKfuncBpfWqStart(wq *bpf.BpfWq, flags uint32) int32

func run(_ unsafe.Pointer, _ *int32, value unsafe.Pointer) int32 {
    atomic.AddUint64(&(*job)(value).Runs, 1)
    return 0
}

if j := jobs.Lookup(&id); j != nil && bpfKfuncBpfWqInit(&j.Work, unsafe.Pointer(&jobs), 0) == 0 {
    if bpfKfuncBpfWqSetCallback(&j.Work, run, 0) == 0 {
        bpfKfuncBpfWqStart(&j.Work, 0)
    }
}
```

- A kfunc passes its callback no context, so one that captures the program's local variables fails the build. Keep what it needs in the value.
- `bpf.BpfTaskWork` is `struct bpf_task_work`, for `bpf_task_work_schedule_signal` and `bpf_task_work_schedule_resume`, whose callback runs in a task. Its callback's first parameter is a `struct bpf_map *`: declare a `bpfCoreBpfMap` struct for it.
- Both need a `bpf.Map` of type hash, LRU hash, or array, and a value holds at most one of each. Work queues need Linux 6.10, and task work needs 6.18. As with timers, kprobe, tracepoint, raw tracepoint, and perf event programs can't use work queues before Linux 7.0.
- Before Linux 7.0, `bpf_wq_set_callback` and the `bpf_task_work_schedule` kfuncs have the suffix `_impl` and a last parameter, `aux unsafe.Pointer`, to pass nil. On 7.0 and later, cilium/ebpf refuses a program that calls the `_impl` one, even behind `bpf.KsymExists`. To run on both, write a program for each and load the one the kernel has. Ubuntu 24.04's 7.0 kernel can't run either, since its BTF lacks part of what the verifier looks up: cilium/ebpf reports a `function param mismatch`.

## Kernel Configuration and Symbols

C's `__kconfig` and `__ksym` variables are Go variables declared with `//go:extern` and the kernel's name. The loader sets them when it loads the object:

```go
//go:extern LINUX_KERNEL_VERSION
var kernelVersion uint32 // as KERNEL_VERSION(6, 1, 0) gives it: 6<<16 + 1<<8 + 0

//go:extern CONFIG_HZ
var hz uint32

//go:extern bpf_prog_active
var progActive byte
```

Names beginning with `CONFIG_` or `LINUX_` refer to kernel configuration or version values.
The loader can read settings from `/boot/config-$(uname -r)` or `/proc/config.gz`. Use `bool` for
a boolean option, an integer for a number, and `[N]byte` for a string. A required option missing from
the target configuration can prevent loading.

Any other variable is a kernel symbol, which C declares as `extern const void name __ksym`: the loader finds its address in `/proc/kallsyms`. The variable's address is the symbol's, which the program reads with a helper, such as `bpf.ProbeReadKernel(unsafe.Pointer(&v), 4, unsafe.Pointer(&progActive))`.

### Checking for a Symbol

`bpf.KsymExists` reports whether the kernel has a kernel symbol or a kfunc, as libbpf's `bpf_ksym_exists` does. Give it the symbol's address or the kfunc:

```go
if bpf.KsymExists(bpfKfuncBpfTaskFromPid) && bpf.KsymExists(bpfKfuncBpfTaskRelease) {
    if task := bpfKfuncBpfTaskFromPid(pid); task != nil {
        // Read the task here.
        bpfKfuncBpfTaskRelease(task)
    }
}
```

`KsymExists` marks a symbol weak. When it is absent, the loader resolves the check to false and the
verifier drops the guarded code. Check both acquisition and release functions if either can be missing.
Release each acquired task reference on every path. A kfunc existence check requires Linux 6.4 or later.

## Not Supported

- kconfig options that can be `m`, which C reads into libbpf's `enum libbpf_tristate`.
- Typed `__ksym` variables, such as `runqueues` for `bpf_per_cpu_ptr`: a `//go:extern` kernel symbol has no type.
- Objects a program allocates and the lists and trees that hold them, such as `bpf_obj_new` and `bpf_rbtree_add`: Go has no `__contains` tag.

Load on Linux. macOS supports building objects and cross-compiling commands. See the [Support matrix](support-matrix.md) for toolchain versions.
