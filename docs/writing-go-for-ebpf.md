# Writing Go for eBPF

A BPF program in Go is a `main` package that `tinybpf build` compiles to a BPF object. The `bpf` package, `github.com/kyleseneker/tinybpf/bpf`, has what `bpf_helpers.h`, `bpf_tracing.h`, and `bpf_core_read.h` give a C program. This guide covers each part of a program, with the C it replaces. For a first program, start with the [tutorial](tutorial.md); each construct here is used in one of the [examples](https://github.com/kyleseneker/tinybpf/tree/main/examples).

## C to Go

| C | Go | See |
|---|----|-----|
| `SEC("kprobe/do_unlinkat") int prog(struct pt_regs *ctx)` | `//export prog` on `func prog(ctx unsafe.Pointer) int32`, with the section in `tinybpf.json` | [Programs](#programs) |
| A map with `__type(key, u32)` and `__type(value, struct stats)` | `var counts = bpf.Map[uint32, stats]{...}` | [Maps](#maps) |
| `bpf_map_lookup_elem(&counts, &key)` | `counts.Lookup(&key)` | [Maps](#maps) |
| `__sync_fetch_and_add(&v->count, 1)` | `atomic.AddUint64(&v.Count, 1)` | [Atomics](#atomics) |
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
| `struct bpf_wq work;`, `bpf_wq_set_callback(&v->work, callback, 0)` | `Work bpf.BpfWq`, `bpfKfuncBpfWqSetCallback(&v.Work, callback, 0)` | [kfuncs that take a function](#kfuncs-that-take-a-function) |
| A `BPF_MAP_TYPE_PROG_ARRAY` with `__array(values, int(void *))`, `bpf_tail_call`, `bpf_tail_call_static` | `bpf.ProgArray`, `jumpTable.TailCall(ctx, i)` | [Tail calls](#tail-calls) |
| A map of maps with `__array(values, struct inner)` | `bpf.MapOfMaps[K, I]` | [Maps of maps](#maps-of-maps) |
| `const volatile u32 targ_uid;` | `var targUID uint32` | [Global variables](#global-variables) |
| `bpf_get_current_pid_tgid()` | `bpf.GetCurrentPidTgid()` | [Helpers](#helpers) |
| `bpf_printk("ret = %d", ret)` | `bpf.Printk("ret = %d\x00", ret, 0, 0)` | [Printing](#printing-to-the-trace-pipe) |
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
| `char LICENSE[] SEC("license") = "GPL";` | Nothing: `tinybpf` adds it. For another license, `//go:section license` on `var license = "Dual MIT/GPL"` | |

## Programs

```go
//go:build tinygo

package main

import (
    "unsafe"

    "github.com/kyleseneker/tinybpf/bpf"
)

var counts = bpf.Map[uint32, uint64]{Type: bpf.MapTypeHash, MaxEntries: 1024}

//export count_execs
func count_execs(ctx unsafe.Pointer) int32 {
    pid := uint32(bpf.GetCurrentPidTgid() >> 32)
    if v := counts.Lookup(&pid); v != nil {
        *v++
    } else {
        one := uint64(1)
        counts.Update(&pid, &one, bpf.NoExist)
    }
    return 0
}

func main() {}
```

- A program is a function marked `//export name` that takes the context as an `unsafe.Pointer` and returns an `int32`. Programs of some types can take [arguments](#program-arguments) after the context.
- Its section, which gives its type and where it attaches, comes from `build.programs` in `tinybpf.json` (`"count_execs": "tracepoint/syscalls/sys_enter_execve"`) or `--section`; see [Programs](config-reference.md#programs). A program without a section, or with a misspelled one, fails the build.
- The package needs a `func main() {}`, which `tinybpf` drops.
- The files start with `//go:build tinygo`. Add a file with `//go:build !tinygo` and an empty `main` so the standard Go tools can load the package, and set the tag for gopls as [Getting started](getting-started.md) shows.

## The Go a Program Can Use

A BPF program has no Go runtime and runs under the verifier, which proves every path safe before the program loads. That leaves this subset of Go:

- Integers, `bool`, fixed-size arrays, structs, pointers, and `unsafe.Pointer`, `unsafe.Add`, `unsafe.Sizeof`, and `unsafe.Offsetof`
- `new(T)`, `&T{...}`, and `make([]T, n)` with a constant `n`, which go on the stack. A function that returns or stores their address, or a function literal that uses its variables, is inlined into its callers, whose stack they go on. A loop that keeps the address from one pass to a later one, as `ps[i] = &T{...}` does, is unrolled, so it needs a constant bound, of at most 512 passes
- `if`, `switch`, and `for`, with loop bounds the verifier can prove, and `range` over arrays, integers, and functions, such as [`bpf.For`](#kernel-iterators)
- `min` and `max`, which [bound](#bounds) a length or an offset for the verifier
- Functions and methods with any number of results, generics, and closures and method values called directly or given to a helper as its [callback](#callbacks)
- `copy` and `clear`, also of a length known only at run time, such as `n += copy(buf[n:], name[:size])`; see [Copies](#copies)
- Assignment of structs and arrays, whose copies take their size of the 512 bytes of stack
- `==` and `!=` of arrays and structs, such as two `[6]byte` MAC addresses, which compare in place, as C's `__builtin_memcmp` does
- Strings: constants, read by index and `len` or copied into a byte array (`copy(buf[:], "tinybpf")`), and [bytes compared with them](#strings)
- Unsigned division and remainder, and signed with `--cpu v4`
- `sync/atomic`; see [Atomics](#atomics)
- Standard library functions that use none of the constructs below, such as `encoding/binary`'s `BigEndian.Uint32`, `strings.HasPrefix`, and `math/bits`

### Unsupported

Go that needs the runtime fails the build with the construct and its line, as in `Go maps are not supported in BPF programs (probe.go:20)`. A use inside a library function is reported at your call to it.

| Construct | Use instead |
|-----------|-------------|
| Go maps | A `bpf.Map` |
| `append`, and `make` or `new` of a size known only at run time | A fixed-size array, or a per-CPU array map for a large buffer |
| Concatenating strings, or `range` over a string | A `[N]byte`, or an index loop |
| Keeping a string of a number of bytes known only at run time | A string of a [constant number of bytes](#strings), or a `[N]byte` |
| `defer` | The cleanup on each return path |
| Interfaces, type assertions, and type switches | Concrete types, or generics |
| `print`, `println`, and `fmt` | [`bpf.Printk`](#printing-to-the-trace-pipe) |
| Goroutines, channels, and `select` | Nothing: a program runs to completion on one CPU |
| Floating point | Integers, such as values scaled by a power of ten |
| Signed division and remainder at `--cpu v3` | Unsigned values, or `--cpu v4` (Linux 6.6) |
| More than 512 bytes of stack | A per-CPU array map |
| A loop whose bound the verifier can't prove | A constant bound, a variable one capped by a constant (`i < n && i < 64`), [`bpf.For`](#kernel-iterators), or [`bpf.CanLoop`](#loops-on-a-condition) |

Most fail in `tinybpf` or TinyGo; floating point, signed division, and deep stacks fail in llc, which reports the line; an unbounded loop fails in the verifier (see [Debugging verifier rejections](verifier-debugging.md)).

### Panics and Runtime Checks

A panic ends the program, which returns 0. That covers `panic` and the checks Go adds for an index out of range and a division by zero. The checks stay in the program, so an index Go checks is in bounds on every path the verifier explores, where C would need the check by hand:

```go
var counts [16]uint64

cpu := bpf.GetSmpProcessorID()
counts[cpu]++ // a CPU above 15 ends the program, returning 0
```

What 0 means depends on the program type: `XDP_ABORTED` for XDP, `TC_ACT_OK` for TC, dropping the packet for a socket filter, allowing the operation for an LSM hook. Where that's the wrong answer, check the condition yourself. Do the same while the program holds a reference, such as a reserved ring buffer record: a panic before the record is submitted fails the verifier with "Unreleased reference". A [kernel iterator](#kernel-iterators) needs no such care: a panic destroys it.

Go's nil checks are dropped, as C has none. The verifier still rejects a dereference of a pointer that may be nil, such as a lookup's result, so check those as in C.

A function that can panic is inlined into the programs that call it, so marking one `//go:noinline` fails the build. A helper's [callback](#callbacks) and a [global function](#global-functions) can't be inlined, so one that can panic fails the build too: check an index yourself first, as C does.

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

The string is `buf`'s own bytes, not a copy, if the program only reads it, and does so before it writes any memory or calls a helper. `n` can then be a variable, with [bounds](#bounds) the verifier knows. Any other string is a copy on the stack, so its length must be a constant, as that of `string(p[:16])` is; so is every `[]byte(s)`. Another conversion fails the build.

`bytes.Equal`, `strings.HasSuffix`, `strings.Contains`, `strings.Cut`, and other functions of those packages that only read their arguments work too.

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

The verifier takes a length or an offset only once the program has bounded it, and learns the bounds from its instructions. Each of these gives them, on every kernel:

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

Declare each map as a package-level variable of its own, in package main or a package it imports. The object names a map after its variable, as C does, so two maps can't share a name. An array or struct of maps fails the build, as C has no such maps; for maps a program picks among at run time, use a [map of maps](#maps-of-maps). A map with keys and values is a `bpf.Map[K, V]`: its sizes come from the types, its BTF carries them, as `__type` does in C, and `Lookup`, `Update`, and `Delete` take typed pointers:

```go
type stats struct {
    Count uint64
    Bytes uint64
}

var counts = bpf.Map[uint32, stats]{Type: bpf.MapTypeHash, MaxEntries: 1024}

if v := counts.Lookup(&pid); v != nil {
    v.Count++
} else {
    counts.Update(&pid, &stats{Count: 1}, bpf.NoExist)
}
```

A map without keys and values, such as a ring buffer, is a `bpf.MapDef`, as a C map with only `__uint` fields:

```go
var events = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 1 << 24}
```

Pass a `bpf.MapDef` to helpers by address: `bpf.RingbufReserve(unsafe.Pointer(&events), size, 0)`. A helper given anything but a map variable itself, such as a copy, `m := counts`, fails the build. It can also give sizes in place of types (`KeySize: 4, ValueSize: 8`), but the kernel needs a `bpf.Map`'s types for some features, such as a spin lock in the value.

- `Type` is a `bpf.MapType` constant from `enum bpf_map_type`: `bpf.MapTypeHash`, `bpf.MapTypeArray`, `bpf.MapTypePerCPUArray`, `bpf.MapTypeLRUHash`, `bpf.MapTypeRingbuf`, and so on.
- `MapFlags` takes flags such as `bpf.FNoPrealloc`. A loader can change `MaxEntries` before loading, through the generated `Specs`.
- `Pinning: bpf.PinByName` pins the map at `/sys/fs/bpf/<name>`.
- `TaskStorageGet` gets a task's value in a `bpf.MapTypeTaskStorage` map, creating it with `bpf.LocalStorageGetFCreate`; see [`examples/off_cpu`](https://github.com/kyleseneker/tinybpf/tree/main/examples/off_cpu).

### Types Shared with User Space

Declare a type that the program and its user space both read, such as the event a ring buffer carries, once, in a package both import, as a C program and its user space include one header. The compiler then lays it out the same for both. A package with initialization TinyGo leaves to run time fails the program's build, so keep the shared package to types and constants. Give a struct a `structs.HostLayout` field, which lays it out as C does, and copy a record into it in user space instead of decoding it with `encoding/binary`, which ignores the padding between fields:

```go
// Package event is imported by the BPF program and its loader.
package event

type Exec struct {
    _    structs.HostLayout
    Pid  int32
    Comm [16]byte
}
```

```go
var e event.Exec
copy(unsafe.Slice((*byte)(unsafe.Pointer(&e)), unsafe.Sizeof(e)), record.RawSample)
```

See [`examples/bootstrap`](https://github.com/kyleseneker/tinybpf/tree/main/examples/bootstrap). The generated loader declares the types of map keys and values and of global variables itself; see [`generate`](cli-reference.md#generate).

### Atomics

A program runs on every CPU at once, so update shared values with `sync/atomic`, as C uses `__sync_fetch_and_add`, `READ_ONCE`, and `WRITE_ONCE`:

| Go | Compiles to | Kernel |
|----|-------------|--------|
| `atomic.AddUint64`, `atomic.Uint64.Add`, ... with the result unused | BPF's atomic add | Every supported kernel |
| The same with the result used | BPF's fetching atomic add | 5.12 |
| `atomic.LoadUint32`, `atomic.StoreUint64`, `atomic.Uint64.Load`, ... | A volatile load or store, like `READ_ONCE` and `WRITE_ONCE` | Every supported kernel |
| `atomic.CompareAndSwapUint32`, `atomic.SwapUint64`, ... | BPF's `cmpxchg` and `xchg` | 5.12 |

Go's atomics are sequentially consistent, but BPF before Linux 6.15 has no instructions that order other memory accesses, so atomic loads and stores don't order them either, as `READ_ONCE` and `WRITE_ONCE` don't in C.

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
    sessions.TimerSetCallback(&s.Timer, expire)
    s.Timer.Start(30_000_000_000, 0) // 30 seconds from now
}
```

- The map must be a `bpf.Map` of type hash, LRU hash, or array, and a value holds at most one timer. It needs Linux 5.15.
- The callback gets the map, and the key and value the timer is in, and must return 0. It can start the timer again.
- It runs after the program returns, so one that captures the program's local variables fails the build. Keep what it needs in the value.
- The kernel cancels a map's timers when userspace closes the map without pinning it.
- Kprobe, tracepoint, raw tracepoint, and perf event programs can't use timers before Linux 7.0.

### Tail Calls

A `bpf.ProgArray` is a program array. Give it its programs in `Programs`, by index, as C initializes `values`, and jump to one with `TailCall`:

```go
const parseDNS = 0

var jumpTable = bpf.ProgArray{MaxEntries: 1, Programs: []bpf.Program{parseDNS: parse_dns}}

//export xdp_main
func xdp_main(ctx unsafe.Pointer) int32 {
    jumpTable.TailCall(ctx, parseDNS)
    return xdpPass // the jump failed
}

func parse_dns(ctx unsafe.Pointer) int32 {
    // ...
}
```

- Each function in `Programs` becomes a program, named after it, with its section in `build.programs` like any other, of the same type as the programs that jump to it.
- It isn't marked `//export`: Go can't use an exported function as a value.
- The loader puts each program in the array when it loads the object, as libbpf and cilium/ebpf do for C. Userspace can replace them through the map.
- A `TailCall` with a constant index keeps it, as `bpf_tail_call_static` does, and the kernel compiles it to a direct jump.
- `TailCall` returns only when it can't jump, such as to an index without a program. See [`examples/rdns`](https://github.com/kyleseneker/tinybpf/tree/main/examples/rdns).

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

A helper that calls a function of the program takes a Go function: a function, a function literal, or a method of a local variable. The local variables a function literal uses are what a C program would pass in a struct as `callback_ctx`:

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
| `Map.ForEach`, or `bpf.ForEachMapElem` for a `bpf.MapDef` | `func(m *bpf.Map[K, V], key *K, value *V) int64` | 5.13 |
| `Map.TimerSetCallback`; see [Timers](#timers) | `func(m *bpf.Map[K, V], key *K, value *V) int32` | 5.15 |
| `bpf.Loop` | `func(index uint64) int64` | 5.17 |
| `bpf.FindVma` | `func(task, vma unsafe.Pointer) int64` | 5.17 |
| `bpf.UserRingbufDrain` | `func(dynptr unsafe.Pointer) int64` | 6.1 |

- All but a timer's return 0 to go on, or 1 to stop. The verifier rejects any other value.
- The verifier doesn't take `bpf.Loop`'s index to be below the count, so check it before you index with it, as above. A callback that can panic fails the build.
- The kernel takes only a pointer to the stack as a callback's context, so a method of a package-level variable or a map's value fails the build. Call it from a function literal: `func(i uint64) int64 { return v.step(i) }`.

See [`examples/traceparent`](https://github.com/kyleseneker/tinybpf/tree/main/examples/traceparent).

## Kernel Iterators

`bpf.For` gives a `range` loop the numbers from its first argument up to its second, as libbpf's `bpf_for` does. The kernel counts, so the verifier checks the loop's body once for any number of passes instead of following each one, and the bound can be any variable. It needs Linux 6.4:

```go
var sum uint64
for i := range bpf.For(0, int32(n)) {
    sum += weights[i]
}
```

- `break`, `continue`, `return`, labels, and nested loops work as in any other loop. However the program leaves the loop, a [panic](#panics-and-runtime-checks) included, it destroys the iterator first, which the verifier requires.
- The verifier doesn't take the number to be in the range. Go's own check covers an array's index, as above; check the number yourself before you use it with `unsafe.Add`.
- A range of more than 8,388,608 numbers gives none.

The kernel has other iterators, which libbpf's `bpf_for_each` loops over: `task`, `css`, `task_vma`, `bits`, and more. Each is three [kfuncs](#kfuncs), `bpf_iter_<type>_new`, `_next`, and `_destroy`, and a struct for its state. Write a function that a `range` loop takes, and use it as you would `bpf.For`:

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

A loop that ends on a condition, such as at the end of a list, has no range for `bpf.For`. Put `bpf.CanLoop()` in its condition, as C programs do libbpf's `can_loop`. The kernel makes it false after 8,388,608 passes, or on newer kernels a quarter of a second, so the verifier knows that the loop ends. It needs Linux 6.9:

```go
task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
depth := uint32(0)
for bpf.CoreRead(&task.Pid) != 0 && bpf.CanLoop() {
    task = bpf.CoreRead(&task.RealParent)
    depth++
}
```

The verifier follows the passes until one starts as an earlier one did, which none does while a counter that a condition depends on goes 0, 1, 2. The load then fails with `The sequence of 8193 jumps is too complex` or `BPF program is too large`. Start such a counter from a package variable that is 0, whose value the verifier doesn't know, as C programs do:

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

The verifier checks an ordinary function again at each call, on every path that reaches it. It checks a global function once, by itself, so moving work into one can bring a large program back under the verifier's limits. A function your programs call is global when it's marked `//export`, as a C function is without `static`:

```go
//export count_packet
func count_packet(ctx *xdpMd, c *counters) int32 {
    if c == nil {
        return -1
    }
    c.Packets++
    c.Bytes += uint64(ctx.DataEnd - ctx.Data)
    return 0
}

//export xdp_main
func xdp_main(ctx unsafe.Pointer) int32 {
    key := uint32(0)
    if count_packet((*xdpMd)(ctx), stats.Lookup(&key)) != 0 {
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
| The program's context, as an `unsafe.Pointer` or a pointer to your struct for it | The context. Needs Linux 6.8 if programs with different contexts call the function, or if the kernel has no struct for theirs, as for tracepoints, fentry, fexit, `tp_btf`, LSM, and struct_ops |
| A pointer to a `bpfCore` struct | A kernel pointer the verifier trusts, such as a `tp_btf` program's argument, and never nil. Needs Linux 6.9 |
| Any other pointer | Nil, or memory of the size of what it points to, so check it for nil first, whatever the callers pass |

- It takes at most five parameters and returns an integer or a `bool`, which its callers take to be any value. A struct, slice, string, function, or map parameter fails the build. Use a map variable directly instead.
- It's never inlined, so one that can panic fails the build.
- A kprobe's arguments aren't pointers the verifier trusts. Pass one as a `uint64` and convert it in the function.

An `freplace` program can replace a global function while the programs that call it run. Written in Go, it takes the function's parameters, with the context as a pointer to a `bpfCore` struct named for the kernel's, such as `*bpfCoreXdpMd` or, for `struct __sk_buff`, `*bpfCore__skBuff`. The kernel matches its other pointers to the function's by the name of the struct they point to, so a pointer to anything else fails the build. Its section is `freplace/<function>`, and its loader sets the spec's `AttachTarget` to the program that calls the function. Use the result of a function you mean to be replaced, as in `return hook(ctx)`: TinyGo drops a call to a function that does nothing if nothing uses its result.

## Global Variables

Package-level variables are global variables the loader can set, as C programs use `const volatile` options. They go in `.data`, or `.bss` when zero, and every read is a real load, so the program sees the value the loader set:

```go
const invalidUID = 0xFFFFFFFF

var targUID uint32 = invalidUID // set by the loader

//export execve_enter
func execve_enter(ctx unsafe.Pointer) int32 {
    if targUID != invalidUID && targUID != uint32(bpf.GetCurrentUIDGID()) {
        return 0
    }
    // ...
}
```

Set them before loading with the `LoadWith` function `tinybpf generate` emits, and read or write them after through the loaded objects, as C does through a skeleton's `bss`:

```go
objs, err := loader.LoadWith(objectPath, func(specs *loader.Specs) error {
    return specs.TargUID.Set(uint32(uid))
})
// ...
err = objs.Enabled.Set(int32(1)) // turn recording on once the programs are attached
```

Without the generated loader, use cilium/ebpf's `CollectionSpec.Variables` before loading and `Collection.Variables` after. Only variables in package `main` are exported.

A variable can't hold an address, as a string, a slice, or a pointer does: a loader sets a variable's bytes but doesn't relocate the addresses in them, so the build fails, naming the variable. Use a const for a string you compare against, and a fixed-size array, such as `[4]byte` or `[2]uint16`, for a string or slice the loader sets.

A variable's initial value has to be one TinyGo computes at build time, because a BPF program has no start-up code to set it. TinyGo computes a package's variables at build time only if it can compute all of them: one initializer that calls a BPF helper or computes with an address, such as `uintptr(unsafe.Pointer(&buf[0]))`, leaves the whole package's to run at start-up, and the build fails, naming each variable and its line.

These variables stay writable, so unlike libbpf's `const volatile` options the verifier doesn't treat their values as constants: it checks both sides of a branch on one, and a loop bound or array size must be a Go `const`. `//go:section .rodata` makes a variable read-only once loaded, and a constant to the verifier; `//go:section .data.<name>` gives it a map of its own. Any other section fails the build, except `license`, which declares the program's license.

```go
//go:section .rodata
var targUID uint32 = invalidUID
```

A directive goes in the comment above a `var` declaration of its own, as here: TinyGo ignores `//go:section` and `//go:extern` in a `var ( ... )` block, so the build fails on one there.

## Helpers

The `bpf` package declares every helper of kernel v6.18, 211 of them, as a Go function named after it in camel case: `bpf.MapLookupElem` for `bpf_map_lookup_elem`, `bpf.GetCurrentUIDGID` for `bpf_get_current_uid_gid`. Each has the C prototype's types, with every pointer an `unsafe.Pointer`. The helper list is frozen; newer kernel features are [kfuncs](#kfuncs).

| Purpose | Helpers |
|---------|---------|
| Maps | `MapLookupElem`, `MapUpdateElem`, `MapDeleteElem` |
| Events to userspace | `RingbufReserve`, `RingbufSubmit`, `RingbufOutput`, `PerfEventOutput` |
| Current task | `GetCurrentPidTgid`, `GetCurrentUIDGID`, `GetCurrentComm`, `GetCurrentTask` |
| Memory | `ProbeReadKernel`, `ProbeReadKernelStr`, `ProbeReadUser`, `ProbeReadUserStr` |
| Time and stacks | `KtimeGetNs`, `GetStack`, `GetStackid` |
| Networking | `SkbLoadBytes`, `SkbStoreBytes`, `L3CsumReplace`, `L4CsumReplace`, `Redirect` |
| Control flow | `TailCall`, `Loop` |

Convert an address a helper returns as an integer, as C casts it: `(*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))`. The package also has `bpf.Htons`, `bpf.Ntohs`, `bpf.Htonl`, and `bpf.Ntohl`, the flags helpers take (`bpf.Any`, `bpf.NoExist`, `bpf.FUserStack`, ...), and XDP and TC results (`bpf.XDPPass`, `bpf.TCActShot`, ...). Under the standard Go toolchain the helpers panic, so `go vet` and gopls can load the package.

A function without a body named `bpf` plus a helper's name, such as `func bpfGetCurrentPidTgid() uint64`, also calls the helper. An unknown helper name fails the build with a suggestion. Any other function without a body, other than a [kfunc](#kfuncs), fails the build at its call.

### Printing to the Trace Pipe

`bpf.Printk` is `bpf_printk` with up to three arguments. The format is a string constant that ends in the NUL byte the kernel requires:

```go
bpf.Printk("pid = %d, ret = %d\n\x00", pid, uint64(ret), 0)
```

The output appears in `/sys/kernel/tracing/trace_pipe`. Without the trailing `\x00`, the call fails at run time.

## Program Context

### Program Arguments

A program on a function, or on anything else that has arguments, declares them as parameters after its context, as C programs do with `BPF_PROG` and `BPF_KPROBE`:

```go
//export do_unlinkat
func do_unlinkat(ctx unsafe.Pointer, dfd int32, name *bpfCoreFilename) int32 {
    // ...
}

//export do_unlinkat_exit
func do_unlinkat_exit(ctx unsafe.Pointer, ret int32) int32 {
    // ...
}
```

The program's section says what its arguments are:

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

A kprobe takes the probed function's [arguments](#program-arguments), and a kretprobe its return value. The verifier doesn't know the types of a kprobe's pointers, so read through them with [`bpf.CoreRead`](#co-re) or `bpf.ProbeReadKernel`:

```go
//export do_unlinkat
func do_unlinkat(ctx unsafe.Pointer, dfd int32, name *bpfCoreFilename) int32 {
    filename := bpf.CoreRead(&name.Name)
    // ...
}
```

A program on a system call, in section `ksyscall/execve`, takes the call's arguments, though the kernel's function for the call has only a pointer to the registers the call was made with.

The context itself is the probed function's registers, `struct pt_regs`. `bpf.PtRegs` has their layout for the architecture being built for, amd64 or arm64 (`--arch`, or `GOARCH`, or the host's), and accessors in place of libbpf's macros: `Parm1` through `Parm5` for the arguments, `Ret` for the return value, and `SyscallParm1` through `SyscallParm5` for a system call's arguments. Use them where one function serves several programs, or a program finds out as it runs which argument it needs. See [`examples/kprobe`](https://github.com/kyleseneker/tinybpf/tree/main/examples/kprobe) and [`examples/attach-types`](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types).

### Uprobes on Go Functions

A Go function takes its arguments in other registers than the C functions whose [arguments](#program-arguments) a uprobe declares, so take only the context, as a `*bpf.PtRegs`: `GoArg1` through `GoArg5` return the integer arguments and `GoResult` the first result. Don't put uretprobes on Go functions, since the kernel replaces the return address on the goroutine stack and Go's stack unwinding fails on it. Attach a uprobe at each of the function's return instructions instead, where `GoResult` holds the result. See [`examples/uprobe`](https://github.com/kyleseneker/tinybpf/tree/main/examples/uprobe).

### fentry, fexit, and BTF Tracepoints

Pointers to structs among the [arguments](#program-arguments) of an fentry, fexit, `tp_btf`, LSM, or struct_ops program carry their kernel types, so read through them directly, as C does:

```go
//export do_unlinkat
func do_unlinkat(ctx unsafe.Pointer, dfd int32, name *bpfCoreFilename) int32 {
    bpf.ProbeReadKernelStr(unsafe.Pointer(&buf), uint32(len(buf)), unsafe.Pointer(name.Name))
    // ...
}
```

The context holds the arguments in 8-byte slots. Read one from there if only some kernels have it, since a program reads the ones it declares as it starts, and the verifier rejects one that reads past the last slot: `*(*uint64)(unsafe.Add(ctx, 24))` is the fourth.

See [`examples/fentry`](https://github.com/kyleseneker/tinybpf/tree/main/examples/fentry), and [`examples/off_cpu`](https://github.com/kyleseneker/tinybpf/tree/main/examples/off_cpu) for an argument only some kernels have.

To use fentry where the kernel can attach it and a kprobe where it can't, as libbpf-tools do, build both into one object and, in `LoadWith`, set the spec of the one the kernel can't attach to `nil`, which skips loading it, and the other's `AttachTo` to the function. See [`examples/fsdist`](https://github.com/kyleseneker/tinybpf/tree/main/examples/fsdist).

### Iterator Programs

An iterator program runs once for each of something the kernel has as user space reads a file, whose contents it writes. The section says what it iterates over, such as `iter/task`, `iter/bpf_map_elem`, or `iter/tcp`, with `iter.s/` for a program that sleeps. Its context is the kernel's `struct bpf_iter__<name>`:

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

An XDP or TC program reads the packet between the context's `data` and `data_end`, and must check each header lies within it before reading it:

```go
md := (*xdpMd)(ctx) // struct xdp_md
l3 := uintptr(md.Data) + unsafe.Sizeof(ethHdr{})
if l3+unsafe.Sizeof(ipHdr{}) > uintptr(md.DataEnd) {
    return bpf.XDPPass
}
ip := (*ipHdr)(unsafe.Pointer(l3))
```

Go compares addresses as `uintptr`s, where C compares pointers. tinybpf compiles arithmetic and comparisons of addresses as clang compiles C's pointers, so each check reaches the verifier as written.

See [`examples/xdp`](https://github.com/kyleseneker/tinybpf/tree/main/examples/xdp) and [`examples/tc`](https://github.com/kyleseneker/tinybpf/tree/main/examples/tc).

### User Memory

The verifier rejects dereferencing a user pointer. Copy from it with `bpf.ProbeReadUser`:

```go
var sa sockaddrIn
bpf.ProbeReadUser(unsafe.Pointer(&sa), uint32(unsafe.Sizeof(sa)), unsafe.Pointer(uintptr(args.Addr)))
```

## CO-RE

CO-RE lets one object read kernel structs on any kernel: each field access is relocated at load time against the running kernel's BTF. Declare a struct named `bpfCore` plus the kernel struct's name, with the fields you read. Only their names and types matter; the order and the struct's size don't need to match the kernel's:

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

A `bpfCore` struct is kernel memory: the program reads it only through a pointer. A `bpfCore` struct the program holds, a variable or a composite literal, has the Go struct's layout, not the kernel's, so reading its fields fails the build, as does reading those of an element of a Go slice or array of them; a struct the program lays out itself, such as the options a kfunc takes, has no `bpfCore` prefix.

A struct the kernel embeds by value, such as `struct sock`'s `__sk_common`, is a field of struct type, declared as a `bpfCore` struct or an anonymous one; read through it as in C (`&sk.__skCommon.SkcDport`).

A field of an enum type, such as `struct scx_exit_info`'s `kind`, has a `bpfCore` integer type of the enum's size, named for the enum. The object doesn't load if its type is a plain integer:

```go
type bpfCoreScxExitKind int32 // enum scx_exit_kind

type bpfCoreScxExitInfo struct {
    Kind bpfCoreScxExitKind
}
```

A bit field, such as `struct sock_common`'s `skc_reuse:4`, is a field of any integer type. Read it with `bpf.CoreReadBitfield`, as C reads one with `BPF_CORE_READ_BITFIELD_PROBED`: it reads the bytes that hold the field at the kernel's offset and returns the field's bits, sign-extended if the kernel's field is signed:

```go
reuse := bpf.CoreReadBitfield(unsafe.Pointer(&sk.__skCommon.SkcReuse))
```

It reads a field that is a bit field on some kernels and not on others, such as `sk_protocol`, either way. See [`examples/bindsnoop`](https://github.com/kyleseneker/tinybpf/tree/main/examples/bindsnoop).

Don't copy a whole struct with one read (`bpf.CoreRead(&sk.__skCommon)` or `bpf.ProbeReadKernel(&local, size, task)`): the Go struct's layout isn't the kernel's. The build fails on a field read it has no type to relocate against.

### Kernel Checks

The `bpf` package asks about the kernel's types as libbpf's `bpf_core_*` macros do. The loader resolves each answer from the kernel's BTF, so the verifier sees a constant and skips the branch the kernel can't take.

| Go | Returns |
|----|---------|
| `bpf.CoreTypeExists[T]()` | 1 if the kernel has T's type, or 0 |
| `bpf.CoreTypeSize[T]()` | the size in bytes of the kernel's type |
| `bpf.CoreFieldExists(field)` | 1 if the kernel's struct has the field, or 0 |
| `bpf.CoreFieldSize(field)` | the size in bytes of the kernel's field |
| `bpf.CoreFieldOffset(field)` | the offset in bytes of the field in the kernel's struct |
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

An inline conversion, such as `(*bpfCoreTaskStruct___old)(task).State`, reads the field as a variable does. See [`examples/off_cpu`](https://github.com/kyleseneker/tinybpf/tree/main/examples/off_cpu).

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

Each function a member holds becomes a struct_ops program in section `struct_ops/<name>`. It takes the operation's [arguments](#program-arguments) after its context, and returns the operation's result, or 0 for one without. The generated loader has the map in `Maps`; attach it with cilium/ebpf's `link.AttachStructOps`. See [`examples/sched_ext`](https://github.com/kyleseneker/tinybpf/tree/main/examples/sched_ext) and [`examples/sched_ext_counter`](https://github.com/kyleseneker/tinybpf/tree/main/examples/sched_ext_counter).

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

A package the program imports can declare kfuncs too, as a C header does. Go keeps an unexported name in its package, so the package calls each one from an exported function, such as `func TaskRelease(task unsafe.Pointer) { bpfKfuncBpfTaskRelease((*bpfCoreTaskStruct)(task)) }`. Several packages can declare the same kfunc, with the same types: the build fails if they differ.

The build gives each kfunc its declaration's prototype, as clang gives a kfunc its C prototype, and the loader matches it to the kernel's, so build on any machine. The types it matches are:

- An integer of the kernel's width, such as `int32` for `s32` and `uint64` for `u64`, and `bool` for `bool`.
- `*T` for a pointer to a struct, where `T` is a `bpfCore` struct whose fields the program reads, as above, or a Go struct the program lays out itself, such as the options it passes `bpf_xdp_ct_lookup` with their size.
- `unsafe.Pointer` for `void *`.
- A `func` of these types for a function; see [kfuncs that take a function](#kfuncs-that-take-a-function).

The loader refuses a declaration that does not match: `unsafe.Pointer` for `struct task_struct *` fails the load with `kfunc "bpf_task_from_pid": type mismatch between Void and Struct:"task_struct"` in cilium/ebpf, and `func_proto [5] incompatible with kernel` in libbpf. A type that has no C equivalent, such as a string, fails the build. See [`examples/kfunc-task`](https://github.com/kyleseneker/tinybpf/tree/main/examples/kfunc-task).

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
    (*job)(value).Runs++
    return 0
}

if j := jobs.Lookup(&id); j != nil && bpfKfuncBpfWqInit(&j.Work, unsafe.Pointer(&jobs), 0) == 0 {
    bpfKfuncBpfWqSetCallback(&j.Work, run, 0)
    bpfKfuncBpfWqStart(&j.Work, 0)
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

A variable named `CONFIG_` or `LINUX_` is a kconfig variable, which libbpf and cilium/ebpf set from the kernel's version and its configuration, in `/boot/config-$(uname -r)` or `/proc/config.gz`. A `CONFIG_` variable is a `bool` for an option set to `y`, an integer for a number, and a `[N]byte` for a string. The option must be set, or the load fails, as it does in C. Any other type fails the build.

Any other variable is a kernel symbol, which C declares as `extern const void name __ksym`: the loader finds its address in `/proc/kallsyms`. The variable's address is the symbol's, which the program reads with a helper, such as `bpf.ProbeReadKernel(unsafe.Pointer(&v), 4, unsafe.Pointer(&progActive))`.

### Checking for a Symbol

`bpf.KsymExists` reports whether the kernel has a kernel symbol or a kfunc, as libbpf's `bpf_ksym_exists` does. Give it the symbol's address or the kfunc:

```go
if bpf.KsymExists(bpfKfuncBpfTaskFromPid) {
    task := bpfKfuncBpfTaskFromPid(pid)
    // ...
}
```

The build makes the symbol weak, as C's `__weak` does, so the program loads on a kernel without it, and the verifier drops the code that uses it. A kfunc check needs Linux 6.4 or later, as in C.

## Not Supported

- kconfig options that can be `m`, which C reads into libbpf's `enum libbpf_tristate`.
- Typed `__ksym` variables, such as `runqueues` for `bpf_per_cpu_ptr`: a `//go:extern` kernel symbol has no type.
- Objects a program allocates and the lists and trees that hold them, such as `bpf_obj_new` and `bpf_rbtree_add`: Go has no `__contains` tag.

Loading needs Linux; macOS builds objects only. See the [Support matrix](support-matrix.md) for toolchain versions.
