# Writing Go for eBPF

The BPF verifier statically analyzes every execution path before load and
rejects programs that violate memory safety, exceed the 512-byte stack, use
unbounded loops, or call disallowed helpers. The constraints below reflect
those rules plus the subset of Go that TinyGo can compile with
`-gc=none -scheduler=none -panic=trap -opt=0`.

## Language constraints

Only a subset of Go is compatible with the BPF sandbox.

### Supported

- Integer types (`uint8`--`uint64`, `int8`--`int64`) and `bool`
- Fixed-size arrays and structs, composite literals, and `new(T)`, `&T{...}`, and `make([]T, n)` with a constant `n`, which `tinybpf` places on the stack
- Pointers, `unsafe.Pointer`, `unsafe.Add`, `unsafe.Sizeof`, and `unsafe.Offsetof`
- `if`, `switch`, `for` loops with a bound the verifier can prove, and `range` over arrays and integers
- Functions and methods with any number of results, closures and method values that are called directly, and generics
- `copy` of a constant length, and assignment of structs and arrays small enough for llc to copy with loads and stores
- String constants, read by index and `len` (`const want = "bash"; comm[i] != want[i]`) or copied into a byte array (`copy(buf[:], "tinybpf")`)
- Unsigned division and remainder; signed with `--cpu v4`
- `sync/atomic` adds, loads, and stores, and the methods of its typed values such as `atomic.Uint64`
- Panics and the checks Go adds for an index out of range and a division by zero, which end the program (see [below](#panics-and-runtime-checks))
- Standard library functions that use none of the constructs below, such as `encoding/binary`'s `BigEndian.Uint32` and `math/bits`

### Unsupported

A BPF program has no Go runtime, so Go that needs one fails the build. `tinybpf` reports the construct and its line, as in `Go maps are not supported in BPF programs (probe.go:20)`; a use inside a library function is reported at your call to it.

| Construct | Use instead |
|-----------|-------------|
| Go maps | A `bpf.MapDef` map, with `bpf.MapLookupElem` and `bpf.MapUpdateElem` |
| `append`, and `make` or `new` of a size known only at run time | A fixed-size array, or a per-CPU array map for a large buffer |
| Comparing, concatenating, or converting strings, or `range` over a string | A `[N]byte`, compared byte by byte or with `bpf.Strncmp` |
| `defer` | The cleanup on each return path |
| Interfaces, type assertions, and type switches | Concrete types, or generics for code shared across types |
| `print`, `println`, and `fmt` | `bpf.Printk` (see [Printing to the trace pipe](#printing-to-the-trace-pipe)) |
| Goroutines, channels, and `select` | Nothing: a program runs to completion on one CPU |
| Floating point | Integer arithmetic, such as values scaled by a power of ten |
| Signed division and remainder at `--cpu v3` | Unsigned values, or `--cpu v4` (Linux 6.6 or later) |
| `copy` of a length known only at run time, or of a large array | A constant length, or a bounded loop |
| More than 512 bytes of stack | A per-CPU array map |
| A loop whose bound the verifier can't prove | A constant bound, or a variable bound capped by one (`i < n && i < 64`) |

The first seven fail when the program is compiled, goroutines in TinyGo and the rest in `tinybpf`; the next four fail in llc, which reports the line; and the last fails at load, in the verifier (see [Debugging verifier rejections](verifier-debugging.md)).

### Panics and runtime checks

A panic ends the program, which returns 0. That covers an explicit `panic` and
two checks Go adds itself: an index out of range and a division by zero. So the
checks stay in the program, and the verifier sees them: an index that Go checks
against an array's length is in bounds on every path the verifier explores, as
a C program would have to check by hand.

```go
var counts [16]uint64

//export count
func count(ctx unsafe.Pointer) int32 {
    cpu := bpf.GetSmpProcessorID()
    counts[cpu]++ // a CPU above 15 ends the program, returning 0
    return 1
}
```

What 0 means depends on the program type: XDP's `XDP_ABORTED`, TC's
`TC_ACT_OK`, a socket filter dropping the packet, an LSM hook allowing the
operation. Where that is the wrong answer, check the condition yourself and
return the value you want. Do the same while the program holds a reference,
such as a reserved ring buffer record: a panic that ends the program before
the record is submitted or discarded fails the verifier with "Unreleased
reference".

Go's nil checks are not kept, as C has none. The verifier still rejects
dereferencing a pointer it can't prove is not nil, such as a map lookup's
result, so check those as you would in C; taking a field's address from a
kernel pointer for `bpf.ProbeReadKernel` does not panic.

A function that can panic is inlined into the programs that call it, since
only a program can end itself; marking one `//go:noinline` fails the build,
and so does a function that is not inlined because its address is taken.

## Program structure

A BPF program needs a map definition, helper calls, and an exported entry point. The `bpf` package, `github.com/kyleseneker/tinybpf/bpf`, provides the helpers, map definitions, and register layouts, as `bpf_helpers.h` and `bpf_tracing.h` do for C:

```go
//go:build tinygo

package main

import (
    "unsafe"

    "github.com/kyleseneker/tinybpf/bpf"
)

var events = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 1 << 24}

//export my_program
func my_program(ctx unsafe.Pointer) int32 {
    pid := uint32(bpf.GetCurrentPidTgid() >> 32)
    _ = pid
    return 0
}

func main() {}
```

### Conventions

| Convention | Details |
|------------|---------|
| Build tag | `//go:build tinygo` -- add a `_stub.go` with `//go:build !tinygo` for IDE compatibility |
| Entry points | `//export funcname` (not `//go:export`) |
| Helpers | `bpf.Xxx` from the `bpf` package; see [BPF helpers](#bpf-helpers) |
| Maps | Package-level `bpf.MapDef` variables in package `main`; see [Map definitions](#map-definitions) |
| Compilation | `tinygo build -gc=none -scheduler=none -panic=trap -opt=0` |

### TinyGo features used

| Feature | Purpose |
|---------|---------|
| `//export` | Prevents dead code elimination of entry points |
| Functions without a body | External declarations that tinybpf rewrites by name to BPF helper calls, CO-RE intrinsics, and kfunc calls |
| `-gc=none -scheduler=none -panic=trap -opt=0` | Eliminates runtime and replaces panics with trap; `-opt=0` leaves optimization to tinybpf's `opt` stage so `bpfCore` field accesses stay typed for CO-RE |

## Map definitions

Declare each map as a package-level variable in package `main`. `tinybpf` emits it in the `.maps` section with the BTF map definition libbpf and cilium/ebpf expect, named after the variable.

A map with keys and values is a `bpf.Map[K, V]`, as a C program declares one with `__type(key, K)` and `__type(value, V)`. The key and value sizes come from the types, the object's BTF carries the types, so `bpftool map dump` prints them as structs, and its `Lookup`, `Update`, and `Delete` take and return typed pointers:

```go
type stats struct {
    Count uint64
    Bytes uint64
}

var counts = bpf.Map[uint32, stats]{Type: bpf.MapTypeHash, MaxEntries: 1024}

//export count
func count(ctx unsafe.Pointer) int32 {
    pid := uint32(bpf.GetCurrentPidTgid() >> 32)
    if v := counts.Lookup(&pid); v != nil {
        v.Count++
        return 0
    }
    counts.Update(&pid, &stats{Count: 1}, bpf.NoExist)
    return 0
}
```

The kernel needs a map's key and value types for some features, such as a `bpf_spin_lock` in a value, so use a `bpf.Map` for those. A map without keys and values, such as a ring buffer, is a `bpf.MapDef`, as a C program declares one with only `__uint` fields:

```go
var events = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 1 << 24}
```

A `bpf.MapDef` can also give sizes in place of types: `bpf.MapDef{Type: bpf.MapTypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 1024}`.

`Type` takes a `bpf.MapType` constant, generated from `enum bpf_map_type`. Common ones:

| Constant | Use |
|----------|-----|
| `bpf.MapTypeHash` | Key-value store |
| `bpf.MapTypeArray` | Fixed-size integer-indexed array |
| `bpf.MapTypeProgArray` | Tail call program array |
| `bpf.MapTypePerfEventArray` | Per-CPU perf event output |
| `bpf.MapTypePerCPUHash`, `bpf.MapTypePerCPUArray` | Per-CPU hash map and array |
| `bpf.MapTypeLRUHash` | LRU hash map |
| `bpf.MapTypeLPMTrie` | Longest prefix match (IP routing) |
| `bpf.MapTypeArrayOfMaps`, `bpf.MapTypeHashOfMaps` | Maps of inner maps |
| `bpf.MapTypeRingbuf` | Lock-free ring buffer |

Without the package, declare the struct yourself as `bpfMapDef` in package `main`, with the same fields.

## BPF helpers

The `bpf` package declares every BPF helper as a Go function named after it in camel case, with Go's spelling of initialisms: `bpf.MapLookupElem` for `bpf_map_lookup_elem`, `bpf.GetCurrentUIDGID` for `bpf_get_current_uid_gid`. Each has the C prototype's types, with every pointer as `unsafe.Pointer`, and the first sentence of the kernel's description as its doc. All 211 helpers of kernel v6.18 are declared, generated from `include/uapi/linux/bpf.h` (`bpf/helpers.go`); the helper list is frozen, and newer kernel features are kfuncs. The ones most programs use:

| Purpose | Helpers |
|---------|---------|
| Maps | `MapLookupElem`, `MapUpdateElem`, `MapDeleteElem` |
| Events to userspace | `RingbufReserve`, `RingbufSubmit`, `RingbufOutput`, `PerfEventOutput` |
| Current task | `GetCurrentPidTgid`, `GetCurrentUIDGID`, `GetCurrentComm`, `GetCurrentTask` |
| Memory | `ProbeReadKernel`, `ProbeReadKernelStr`, `ProbeReadUser`, `ProbeReadUserStr` |
| Time and stacks | `KtimeGetNs`, `GetStack`, `GetStackid` |
| Output | `Printk` (see [Printing to the trace pipe](#printing-to-the-trace-pipe)), `TracePrintk` |
| Networking | `SkbLoadBytes`, `SkbStoreBytes`, `L3CsumReplace`, `L4CsumReplace`, `Redirect` |
| Control flow | `TailCall`, `Loop` |

Pass a map to a helper by address, and convert addresses the kernel returns as integers, as C casts them:

```go
val := bpf.MapLookupElem(unsafe.Pointer(&counts), unsafe.Pointer(&key))
task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
```

`bpf.Htons`, `bpf.Ntohs`, `bpf.Htonl`, and `bpf.Ntohl` convert byte order, as `bpf_endian.h` does in C. The package also has the flags helpers take (`bpf.Any`, `bpf.NoExist`, `bpf.FUserStack`, `bpf.FCurrentCPU`, ...) and XDP and TC results (`bpf.XDPPass`, `bpf.TCActShot`, ...). Its helpers work only in programs `tinybpf` builds; under the standard Go toolchain they panic, so `go vet` and gopls can still load the package.

Without the package, declare a helper in package `main` as a function without a body named `bpf` plus the helper's name in camel case, such as `func bpfGetCurrentPidTgid() uint64`. Case and underscores are ignored, so `bpfGetCurrentUIDGID` and `bpf_get_current_uid_gid` also work. An unknown helper name fails the build with a suggestion.

## CO-RE (Compile Once -- Run Everywhere)

CO-RE enables BPF programs to work across kernel versions without recompilation. Field offsets are resolved at load time via BTF relocations rather than hardcoded at compile time.

### Portable struct access

Declare a Go struct with the `bpfCore` prefix that lists the kernel fields you read. Only the field names and types matter; the order and the struct's size do not need to match the kernel:

```go
type bpfCoreTaskStruct struct {
    Pid        int32
    Tgid       int32
    RealParent *bpfCoreTaskStruct
}
```

Hold the kernel pointer in a typed variable and read each field by passing its address to `bpf_probe_read_kernel`. Each `&task.Field` is relocated by the BPF loader against the running kernel's BTF:

```go
task := (*bpfCoreTaskStruct)(unsafe.Pointer(uintptr(bpf.GetCurrentTask())))
var pid int32
bpf.ProbeReadKernel(unsafe.Pointer(&pid), 4, unsafe.Pointer(&task.Pid))
```

Follow a pointer field the same way (`task->real_parent->tgid` in C):

```go
var parent *bpfCoreTaskStruct
bpf.ProbeReadKernel(unsafe.Pointer(&parent), 8, unsafe.Pointer(&task.RealParent))
var ppid int32
bpf.ProbeReadKernel(unsafe.Pointer(&ppid), 4, unsafe.Pointer(&parent.Tgid))
```

A struct the kernel embeds by value, such as `struct sock`'s `__sk_common`, is a field of struct type. Declare it as a `bpfCore` struct named after the kernel's, or as an anonymous struct, and read through it as in C (`sk->__sk_common.skc_dport`); the access is relocated through both structs:

```go
type bpfCoreSockCommon struct {
    SkcDaddr uint32
    SkcDport uint16
}

type bpfCoreSock struct {
    __skCommon bpfCoreSockCommon
}

var dport uint16
bpf.ProbeReadKernel(unsafe.Pointer(&dport), 2, unsafe.Pointer(&sk.__skCommon.SkcDport))
```

Do not copy the whole struct with one read (`bpf.ProbeReadKernel(&local, size, task)`): the stub's layout is not the kernel's, so the copy contains the wrong bytes. `tinybpf` emits `llvm.preserve.struct.access.index` intrinsics for each `bpfCore` field access and fails the build when an access has no type information to relocate against.

### Field naming convention

Go struct fields use CamelCase (`Pid`, `LoginUid`), but kernel structs use snake_case (`pid`, `login_uid`). The transform automatically converts field names in BTF metadata, treating a run of capitals as one word and keeping underscores:

| Go field | Kernel BTF |
|----------|-----------|
| `Pid` or `PID` | `pid` |
| `Tgid` | `tgid` |
| `LoginUid` or `LoginUID` | `login_uid` |
| `SkcV6Daddr` | `skc_v6_daddr` |
| `__data_loc_filename` | `__data_loc_filename` |

The struct type name is also converted: `bpfCoreTaskStruct` becomes `task_struct` in BTF (the `bpfCore` prefix is stripped and the remainder is converted to snake_case).

### Field and type existence checks

Check whether a field or type exists in the running kernel's BTF before accessing it.

`bpf.CoreTypeExists[T]()` returns 1 if the kernel has the type a `bpfCore` struct is named after, as `bpf_core_type_exists` does in C:

```go
if bpf.CoreTypeExists[bpfCoreSchedExtEntity]() != 0 {
    // read through a *bpfCoreSchedExtEntity
}
```

The type must be used elsewhere in the program, such as through a typed pointer variable, as it is when the program goes on to read it; otherwise the build fails, since TinyGo describes only the types a program uses.

For a field, declare `bpfCoreFieldExists` in package `main` and pass the field's address:

```go
func bpfCoreFieldExists(field unsafe.Pointer) int32

if bpfCoreFieldExists(unsafe.Pointer(&task.Tgid)) != 0 {
    bpf.ProbeReadKernel(unsafe.Pointer(&ev.Tgid), 4, unsafe.Pointer(&task.Tgid))
}
```

These are compile-time relocation markers, not kernel helpers. `tinybpf` rewrites them to `llvm.bpf.preserve.type.info` and `llvm.bpf.preserve.field.info` intrinsics. The BPF loader resolves them to 0 or 1 at load time.

### Fields that differ between kernels

When a kernel renames a field, declare a `bpfCore` struct for each version with a `___` suffix, as C does with flavors such as `task_struct___old`. The loader ignores the suffix when it matches kernel types. Check which field the running kernel has, and read each version through a variable of its own type:

```go
type bpfCoreTaskStruct___new struct {
    __state uint32
}

type bpfCoreTaskStruct___old struct {
    State int64
}

n := (*bpfCoreTaskStruct___new)(task)
if bpfCoreFieldExists(unsafe.Pointer(&n.__state)) != 0 {
    bpf.ProbeReadKernel(unsafe.Pointer(&state32), 4, unsafe.Pointer(&n.__state))
} else {
    o := (*bpfCoreTaskStruct___old)(task)
    bpf.ProbeReadKernel(unsafe.Pointer(&state64), 8, unsafe.Pointer(&o.State))
}
```

TinyGo gives structs of the same layout one LLVM type, so the variable's type is what tells the versions apart. The build fails on a `bpfCore` field read through an inline conversion such as `(*bpfCoreTaskStruct___old)(task).State`.

### CO-RE conventions

| Convention | Details |
|------------|---------|
| Struct prefix | `bpfCore` -- e.g. `bpfCoreTaskStruct`, `bpfCoreCredStruct` |
| Field names | CamelCase in Go, automatically converted to snake_case for kernel BTF |
| Activation | Automatic -- no flag needed, transforms are no-ops without `bpfCore*` types |
| Field exists | `bpfCoreFieldExists(unsafe.Pointer(&s.Field))` returns 1 if the field exists |
| Type exists | `bpf.CoreTypeExists[bpfCoreX]()` returns 1 if the type exists |

## Common patterns

### Bounded loops

```go
var buf [16]byte
for i := 0; i < 16; i++ {
    buf[i] = 0
}
```

Runtime-variable bounds (`for i := 0; i < n; i++`) are rejected by the verifier.

### Fixed-size arrays instead of slices

```go
type event struct {
    Comm [16]byte
    PID  uint32
}
```

### Struct field access from context

The struct layout must exactly match the kernel's tracepoint or kprobe context. Check with `cat /sys/kernel/tracing/events/<category>/<event>/format`.

```go
type tpArgs struct {
    _         [16]byte // padding to match kernel layout
    Fd        int64
    Uservaddr uint64
}

//export my_program
func my_program(ctx unsafe.Pointer) int32 {
    args := (*tpArgs)(ctx)
    _ = args.Fd
    return 0
}
```

### Kprobe arguments and return values

A kprobe's context is the probed function's saved registers, `struct pt_regs`, which is laid out differently on each architecture. `bpf.PtRegs` has the layout for the architecture being built for, amd64 or arm64 (the host's, or `GOARCH` when set), as libbpf selects registers with `__TARGET_ARCH_*`, with accessors in place of libbpf's macros:

```go
//export do_unlinkat
func do_unlinkat(ctx unsafe.Pointer) int32 {
    regs := (*bpf.PtRegs)(ctx)
    name := regs.Parm2() // PT_REGS_PARM2
    // ...
}

//export do_unlinkat_exit
func do_unlinkat_exit(ctx unsafe.Pointer) int32 {
    ret := int64(int32((*bpf.PtRegs)(ctx).Ret())) // PT_REGS_RC, as the int the function returns
    // ...
}
```

`Parm1` through `Parm5` return a C function's arguments and `Ret` its return value; the registers are also fields, such as `Di` and `Si` on amd64 and `Regs[0]` onward on arm64. A kprobe and a kretprobe on the same function can share one object; see [`examples/kprobe`](../examples/kprobe/).

A kprobe on a system call's function, such as `__x64_sys_execve`, which a `ksyscall/execve` section names and cilium/ebpf's `link.Kprobe("sys_execve", ...)` attaches to, sees that function's registers, whose only argument is a pointer to the registers the system call was made with. `SyscallParm1` through `SyscallParm5` read the system call's arguments through that pointer, as libbpf's `BPF_KPROBE_SYSCALL` does, with `bpf_probe_read_kernel` and the system call's own registers (R10 for the fourth argument on amd64, `orig_x0` for the first on arm64); see [`examples/attach-types`](../examples/attach-types/).

A uprobe on a Go function sees Go's register ABI instead: `GoArg1` through `GoArg5` return its integer arguments (RAX, RBX, RCX, RDI, RSI on amd64; X0 onward on arm64, as in C), and `GoResult` its first result. Do not put uretprobes on Go functions: the kernel replaces the return address on the goroutine stack, and the Go runtime's stack unwinding fails on it. Attach a uprobe at each of the function's return instructions instead, where `GoResult` holds the result; see [`examples/uprobe`](../examples/uprobe/).

### Printing to the trace pipe

`bpf.Printk` is libbpf's `bpf_printk` for up to three arguments. The format is a string constant that ends in the NUL byte the kernel requires:

```go
bpf.Printk("pid = %d, ret = %d\n\x00", pid, uint64(ret), 0)
```

The format strings go in `.rodata.str1.1`, as C string literals do, and the output appears in `/sys/kernel/tracing/trace_pipe`. Without the trailing `\x00` the kernel rejects the call at run time.

### Reading user memory

Direct dereference of userspace pointers is rejected. Use `bpf.ProbeReadUser`:

```go
var sa sockaddrIn
bpf.ProbeReadUser(unsafe.Pointer(&sa), uint32(unsafe.Sizeof(sa)), unsafe.Pointer(uintptr(args.Addr)))
```

### Map operations

Always nil-check the result of a lookup before dereferencing it:

```go
var counters = bpf.Map[uint32, uint64]{Type: bpf.MapTypeArray, MaxEntries: 256}

func incrementCounter(idx uint32) {
    if v := counters.Lookup(&idx); v != nil {
        atomic.AddUint64(v, 1)
    }
}
```

With a `bpf.MapDef`, call the helpers with the map's address: `bpf.MapLookupElem(unsafe.Pointer(&counters), unsafe.Pointer(&idx))`.

A program runs on every CPU at once, so update shared values with `sync/atomic`, as C programs use `__sync_fetch_and_add`, `READ_ONCE`, and `WRITE_ONCE`:

| Go | Compiles to | Kernel |
|----|-------------|--------|
| `atomic.AddUint32`, `atomic.AddUint64`, `atomic.Uint64.Add`, ... with the result unused | BPF's atomic add | Every supported kernel |
| The same with the result used | BPF's fetching atomic add | 5.12 |
| `atomic.LoadUint32`, `atomic.StoreUint64`, `atomic.Uint64.Load`, ... | A volatile load or store, like `READ_ONCE` and `WRITE_ONCE` | Every supported kernel |
| `atomic.CompareAndSwapUint32`, `atomic.SwapUint64`, ... | BPF's `cmpxchg` and `xchg` | 5.12 |

Go's atomics are sequentially consistent, but BPF before Linux 6.15 has no instructions that order other memory accesses, so loads and stores do not, as `READ_ONCE` and `WRITE_ONCE` do not in C. Each is still a single instruction, which no other CPU sees half done.

### Spin locks

To update several fields of a map value together, put a `bpf.BpfSpinLock` in the value, as C puts a `struct bpf_spin_lock` field, and hold it with `Lock` and `Unlock`, which call `bpf_spin_lock` and `bpf_spin_unlock`:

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

The map must be a `bpf.Map`, whose BTF the kernel reads to find the lock, and a value holds at most one. The verifier rejects a call to anything but `Unlock` while the lock is held, and a function that returns holding it. Kprobe, tracepoint, raw tracepoint, perf event, and socket filter programs cannot use spin locks; XDP, TC, cgroup, LSM, struct_ops, and fentry/fexit programs can. Userspace reads a value under its lock with cilium/ebpf's `ebpf.LookupLock` flag. See [`examples/flows`](../examples/flows/).

### Pinned maps

To pin a map at `/sys/fs/bpf/<name>`, set `Pinning` to `bpf.PinByName`:

```go
var shared_state = bpf.MapDef{
    Type: bpf.MapTypeHash, KeySize: 4, ValueSize: 8, MaxEntries: 1024,
    Pinning: bpf.PinByName,
}
```

### Variables set by the loader

Package-level variables in package `main` become global variables the loader can set before the program is loaded, as C programs use `const volatile` options. `tinybpf` places them in `.data` (or `.bss` when zero), drops the `main.` prefix from their names, and keeps every read a real load, so the value the loader sets is the value the program sees. Unlike C's `const volatile` options, which libbpf places in read-only `.rodata`, they stay writable, so the verifier does not treat their values as constants: it checks both sides of a branch on one, and a loop bound or array size the verifier must know has to be a Go `const`:

```go
const invalidUID = 0xFFFFFFFF

var targUID uint32 = invalidUID // set by the loader; checked in the kernel

//export execve_enter
func execve_enter(ctx unsafe.Pointer) int32 {
    if targUID != invalidUID && targUID != uint32(bpf.GetCurrentUIDGID()) {
        return 0
    }
    // ...
}
```

Set them with the `LoadWith` function that `tinybpf generate` emits, which passes the object's program, map, and variable specs to a function before loading:

```go
objs, err := loader.LoadWith(objectPath, func(specs *loader.Specs) error {
    return specs.TargUID.Set(uint32(uid))
})
```

After loading, read or write them through the loaded objects, as C programs do through a skeleton's `bss`, for example to turn recording on once the programs are attached:

```go
if err := objs.Enabled.Set(int32(1)); err != nil {
    return err
}
```

Without the generated loader, set them through `CollectionSpec.Variables["targUID"]` before loading, or `Collection.Variables["targUID"]` after, in `cilium/ebpf`. Variables in other packages are not exported.

A `//go:section` line puts a variable in another section. In `.rodata` or `.rodata.<name>` it is read-only once loaded, like C's `const volatile` options, so the verifier treats its value as a constant. In `.data.<name>` it gets a map of its own. Any other section fails the build, and so does an extern variable (`//go:extern`).

```go
//go:section .rodata
var targUID uint32 = invalidUID // set by the loader; a constant to the verifier
```

### struct_ops maps

A struct_ops map sets the members of a kernel struct of operations, such as a sched_ext scheduler's `struct sched_ext_ops`, and registers it with the kernel. In C it is a variable of the kernel's struct type in the `.struct_ops.link` section. In Go, declare the struct with the `bpfCore` prefix, which names it after the kernel's (`bpfCoreSchedExtOps` for `sched_ext_ops`, its members in snake_case), and pass the variable's address to `bpf.StructOps` in `main`:

```go
type bpfCoreSchedExtOps struct {
    Name [128]byte
}

var minimalSched = bpfCoreSchedExtOps{Name: [128]byte{'m', 'i', 'n', 'i', 'm', 'a', 'l'}}

func main() {
    bpf.StructOps(unsafe.Pointer(&minimalSched))
}
```

TinyGo keeps a package-level variable only if code takes its address, which no program does for a struct_ops map; tinybpf removes `main` and the call and places the variable in `.struct_ops.link`. The loader copies each member into the kernel's struct by name, so the Go struct lists only the members it sets, and an object can hold struct_ops maps without any program. The generated loader has the map in `Maps`; attach it with cilium/ebpf's `link.AttachStructOps`. See [`examples/sched_ext`](../examples/sched_ext/).

An operation is a member of type `func(ctx unsafe.Pointer) int32`, set to a package-level function:

```go
type bpfCoreSchedExtOps struct {
    Running func(ctx unsafe.Pointer) int32
    Name    [128]byte
}

func countRunning(ctx unsafe.Pointer) int32 {
    p := (*runningArgs)(ctx).P // running(struct task_struct *p): one 8-byte slot per argument
    // ...
    return 0
}

var countingSched = bpfCoreSchedExtOps{Running: countRunning, Name: [128]byte{'c', 'o', 'u', 'n', 't', 'i', 'n', 'g'}}
```

tinybpf makes each function a struct_ops program, in section `struct_ops/<name>` with the `main.` prefix dropped (a mapping in `build.programs` or `--section` is an error, and sleepable `struct_ops.s` programs are not supported), and the member a pointer to it, as a C variable holds `.running = (void *)count_running`. The loader loads the program for the operation of the member's name. Its context holds the operation's arguments as an fentry program's does, and it returns the operation's result, or 0 for an operation without one. See [`examples/sched_ext_counter`](../examples/sched_ext_counter/).

## kfuncs (kernel functions)

Modern kernel extensions beyond the 211-helper set use **kfuncs** -- kernel functions resolved via BTF at load time. tinybpf provides basic kfunc support through a naming convention.

Declare a kfunc with the `bpfKfunc` prefix:

```go
func bpfKfuncBpfCastToKernCtx(ctx unsafe.Pointer) unsafe.Pointer
```

The transform pipeline preserves kfunc extern declarations (instead of rewriting them to helper IDs). The BPF loader resolves them via BTF at load time.

| Convention | Details |
|------------|---------|
| Prefix | `bpfKfunc` -- e.g. `bpfKfuncBpfCastToKernCtx` |
| Name | The kfunc's name in camel case after the prefix; a run of capitals is one word, so `bpfKfuncBpfTaskFromPID` also names `bpf_task_from_pid`. Underscores are kept, for names camel case cannot express, such as two single-letter words in a row (`bpfKfuncBpf_x_y` names `bpf_x_y`) |
| Resolution | Handled by the BPF loader (cilium/ebpf, libbpf) via kernel BTF |

**Note:** kfunc support is basic -- extern preservation and prefix stripping. The loader must support BTF-based kfunc resolution.

### Build requirements for kfuncs

- **No flag needed.** `llc` emits `.BTF` from TinyGo's debug info, but TinyGo
  emits no debug info for extern-only declarations, so the kfuncs themselves
  are missing. `tinybpf` adds an extern `FUNC` entry for each kfunc, copied
  from the kernel's BTF, and lists them in a `.ksyms` `DATASEC` as clang does.
  libbpf refuses to open an object without both.
- **Build on Linux.** Kfunc augmentation reads the kernel's BTF from
  `/sys/kernel/btf/vmlinux`. On macOS or any host without that file,
  augmentation is skipped (with a notice under `--verbose`) and the resulting
  object will not load on a Linux target that expects the kfunc.

## Known limitations

### Build / host limits

- **LLVM version must be >= TinyGo's bundled LLVM.** TinyGo 0.45.x bundles LLVM 22. See [LLVM version mismatch](troubleshooting.md#llvm-version-mismatch) for distro-specific install notes (e.g. Ubuntu 24.04 ships LLVM 18 by default).
- **macOS: compile only.** The build pipeline works on macOS, but loading programs into the kernel requires Linux.

### Design limits

- **Iterator programs (`iter/`) are not supported.** BPF iterators rely on iterator-specific context struct handling and `bpf_iter_*` kfunc sequencing that tinybpf does not implement. Passing `--program-type iter` or an `iter/` or `iter.s/` section is rejected with an explicit error. Not implemented; use C + libbpf for iterators.

