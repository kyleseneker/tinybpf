# Changelog

All notable changes to tinybpf are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- `bpf.Map[K, V]`, a map with keys of type K and values of type V, as C declares one with `__type(key, K)` and `__type(value, V)`: the object's BTF carries the key and value types, which the kernel needs for local storage maps and a `bpf_spin_lock` in a value and which `bpftool map dump` prints by, and the key and value sizes come from the types. Its `Lookup`, `Update`, and `Delete` take and return typed pointers. Before, a map had only sizes

## [0.10.0] - 2026-12-03

### Added
- Each release file has a build provenance attestation, which `gh attestation verify <file> --repo kyleseneker/tinybpf` checks
- [Debugging verifier rejections](docs/verifier-debugging.md), a guide to the verifier's log: getting it with cilium/ebpf, a generated loader, or bpftool; tracing a rejection to its Go line, which every object carries in its line info; and fixing the common rejections
- The editor setup for gopls, which skips a BPF program's files unless the `tinygo` build tag is set
- `bpf.CoreTypeExists[T]()`, which returns 1 if the kernel the program is loaded on has the type a `bpfCore` struct is named after, as libbpf's `bpf_core_type_exists` does

### Changed
- TinyGo 0.45 is the supported TinyGo, in place of 0.44, as the support policy moves to each new release; it requires Go 1.26 or 1.27 and bundles LLVM 22
- `bpfCoreTypeExists` declared in package `main` fails the build with a message pointing to `bpf.CoreTypeExists[T]()`: its argument, the address of a value, does not tell tinybpf the value's type
- A Go construct that BPF programs can't have, such as a Go map, `append`, `defer`, a string comparison or conversion, `println`, a channel, or an interface, fails the build with the construct and its Go line, as in "Go maps are not supported in BPF programs (probe.go:20)". The build failed in opt with "use of undefined value '@runtime.hash32'", or in ELF validation with a BTF name error that called itself a tinybpf bug. A use inside a library function is reported at the program's call to it: "strings.HasPrefix is not supported in BPF programs: it needs internal/stringslite.HasPrefix at strings.go:521 (probe.go:22)". A `make` or `new` of a size known only at run time, which produced IR opt rejected, is reported the same way
- Errors start with `error:` and end with a `hint:` line, and say what is wrong rather than which internal step found it: `stage "transform" failed: 1 problem(s) in sections:` is gone, as are hints that described what failed or the IR's internals. A failed tool's error names it, as in `llc failed: exit status 1`, with the command and its output. An error that only a tinybpf bug can cause says so. A build that succeeds prints only where it wrote the object: progress messages, such as the count of panic paths and the programs it detected, print only with `--verbose`; the estimate of each function's stack before opt, which often overstated it, is gone, as llc reports a stack over 512 bytes at its Go line; and a program that calls kfuncs, built where there is no kernel BTF, gets a `warning:` that the object has no BTF for them
- When llc rejects a program at a Go line, the hint says what BPF lacks and what to do instead, for signed division at CPU v3, floating point, a copy that becomes `memmove`, and a stack over 512 bytes, rather than "ensure llc supports BPF target and input IR is valid". A TinyGo error at a Go line, such as a goroutine, no longer comes with the hint to check that TinyGo is installed
- The supported and unsupported Go in [Writing Go for eBPF](docs/writing-go-for-ebpf.md#language-constraints) now matches what builds: `new`, a `make` of a constant size, string constants, closures, generics, and `range` over arrays work, which it listed as unsupported, and each unsupported construct names what to use instead
- Input that tinybpf ignored or misread now fails the build with a message saying what is wrong:
  - an unknown key in `tinybpf.json`, such as a misspelled one;
  - an unknown optimization profile, which built with the default;
  - a section that isn't a BPF program type's, such as `tracepiont/...`, with the nearest type's suggested;
  - a `struct_ops/`, `struct_ops.s/`, or `iter.s/` section: a struct_ops program's section comes from its `bpf.StructOps` variable, and sleepable struct_ops and iterator programs are not supported;
  - a program without a section, which was put in a section named after it and failed in llc with "symbol is already defined";
  - a section for a name that isn't a function of the package, which was ignored;
  - a variable in a section loaders don't read variables from, such as `.bss.<name>`, which cilium/ebpf does not read;
  - an extern variable (`//go:extern`), which was put in `.data` and left undefined, so the object could not load

### Fixed
- A program that calls kfuncs, built on Linux with kernel BTF, failed to load with cilium/ebpf, and so with its generated loader, with "lookup of line: offset ... is not the beginning of a string"; bpftool loaded it, with line information that pointed at the wrong source. Adding the kfuncs' BTF rebuilt the object's `.BTF` section, which moved the strings, and could renumber the types, that its line and function information refer to. tinybpf now appends the kfuncs' BTF, which leaves them in place
- With TinyGo 0.45, a struct_ops variable with an operation failed to build with "takes 2 arguments": TinyGo 0.45 gives a function's closure context parameter attributes, and tinybpf matched its text exactly
- A variable in a `.data.<name>` or `.rodata.<name>` section failed ELF validation with "VAR has name ..., tinybpf bug": it kept its `main.` prefix, and opt split it or folded it into a constant. It is now exported as `.data` variables are, so the loader can set it, and in `.rodata.<name>` it is read-only once loaded, as C's `const volatile` options are
- Setting `toolchain.llvm_dir` failed every build: tinybpf looked in that directory for `pahole`, which is not an LLVM tool
- `--dump-ir` wrote nothing: without `--tmpdir` the snapshots were deleted with the intermediates, and a cached transform wrote none. It now keeps the intermediates, prints their path, and runs the transform
- A relative `--tmpdir` broke the IR, so opt failed: tinybpf replaced each occurrence of the directory's name, such as each `t` for `--tmpdir t`, rather than only its path
- A build with several programs in `tinybpf.json` rarely hit the transform cache, as the programs were listed in random order
- A program name that isn't a function of the package listed every function in the module, runtime ones included, with a hint about TinyGo's flags; it now lists the package's exported functions
- A program with a value that TinyGo allocates under a number rather than a name, such as the temporary of a large array copy or an interface conversion, failed in opt with "instruction expected to be numbered": tinybpf moved the allocation to the top of the function under that number, ahead of values numbered before it. The allocation now gets a name of its own
- `bpfCoreFieldExists` given anything but the address of a field read through a typed `bpfCore` pointer was relocated against a guess: the field at the same byte offset in any `bpfCore` struct, or the first field of the only one. It now fails the build with an example of the form it needs
- Every function's BTF signature was shifted by one: a program returned its context pointer and took no arguments, and a function taking two arguments took one. TinyGo's debug information lists a function's parameter types without its return type, which LLVM reads first. tinybpf now adds the return type, and names a program's BTF function after the program rather than after its Go function (`prog`, not `main_prog`), as clang does, so tools that find a BPF function by its BTF name, such as freplace programs, find it
- `bpfCoreTypeExists` failed to build with "unknown intrinsic": tinybpf called an LLVM intrinsic that does not exist, with no type to relocate against. `bpf.CoreTypeExists[T]()` replaces it
- A field of a struct a kernel struct embeds by value, such as `sk.__sk_common.skc_dport`, was read at the wrong offset when the inner struct was declared as an anonymous struct: only the access to the outer field was relocated, so the inner field was read at its offset in the Go struct rather than the kernel's. Declared as a `bpfCore` struct, it failed the build with "unsupported IR type". Accesses through a struct nested in a `bpfCore` struct are now relocated through each struct, as clang does for C, and one that cannot be relocated fails the build
- A `panic`, and the checks Go adds for an index out of range and a division by zero, were deleted along with the condition that led to them: `if x > lim { panic(...) }` compiled as if the check were absent. TinyGo ends a panic path with `unreachable`, which LLVM's optimizer treats as impossible, and tinybpf removed the call before it. A panic now ends the program, which returns 0, so the checks stay and the verifier sees them, as it would a C program's own checks. A function that can panic is inlined into the programs that call it; one marked `//go:noinline` fails the build. Go's nil checks are still left out, as C has none: the verifier rejects dereferencing a pointer it can't prove is not nil

## [0.9.0] - 2026-11-29

### Added
- `bpf` package, `github.com/kyleseneker/tinybpf/bpf`, the Go counterpart of libbpf's `bpf_helpers.h` and `bpf_tracing.h` for BPF programs: typed declarations of all 211 helpers with the kernel's descriptions (`bpf.MapLookupElem`, `bpf.GetCurrentUIDGID`, ...), `bpf.MapDef` and the map type constants, generated from `bpf.h`; flag and XDP/TC result constants; `bpf.Printk`; and `bpf.PtRegs` for amd64 and arm64 with C (`Parm1`–`Parm5`, `Ret`) and Go (`GoArg1`–`GoArg5`, `GoResult`) argument accessors. Helpers and `MapDef` declared in package `main` keep working. The examples and the `tinybpf init` scaffold use the package
- Variables set by the loader: package-level variables in package `main` are exported as global variables without the `main.` prefix and are no longer folded into constants, so a loader can set them before load, as C programs use `const volatile` options. Unlike those, which libbpf places in read-only `.rodata`, they are writable, so the verifier does not treat their values as constants. `tinybpf generate` emits typed `ProgramSpecs`, `MapSpecs`, and `VariableSpecs` and a `LoadWith` that passes them to a function before loading, so a loader can set variables, retarget programs, resize maps, or skip loading a program by setting its spec to `nil` (libbpf's `bpf_program__set_autoload`), as libbpf's skeleton allows between open and load
- `bootstrap` example, a port of libbpf-bootstrap's bootstrap: process exec and exit with lifetimes and exit codes, a ring buffer, CO-RE reads of `task_struct` and of the tracepoint record, and a minimum-duration filter set by the loader. A CI smoke test checks the reported values for known processes, and the kernel matrix checks them on every longterm and stable kernel
- `kprobe` example, a port of libbpf-bootstrap's kprobe: a kprobe and kretprobe pair on the kernel's unlink function (`do_unlinkat`, or `filename_unlinkat` since Linux 7.0), arguments and the return value from per-architecture `pt_regs` layouts selected by `GOARCH`, a CO-RE read of `struct filename`, and `bpf_printk`-style output. A CI smoke test checks the reported pid, filename, and result of known unlinks on the runner's 7.0 kernel, and the kernel matrix checks them on every longterm and stable kernel
- `lsm` example, a port of libbpf-bootstrap's lsm: a BPF LSM program that denies every `bpf()` call while attached and keeps an earlier program's denial. Linux 6.15 added an argument to the `bpf` hook, which moved that verdict; the C version still reads the old slot, while the port has a program for each layout and loads the one for the running kernel, chosen from kernel BTF and the other skipped with `LoadWith`. It also keeps the earlier verdict only when it is an errno, as the verifier requires since 6.12, and attaches with a single `bpf()` call, since the program denies any after it. A CI smoke test checks that `bpf()` fails with `EPERM` while it runs and works after, on the runner's kernel and every longterm and stable kernel
- `sockfilter` example, a port of libbpf-bootstrap's sockfilter: a socket filter on a raw packet socket that sends each unfragmented IPv4 packet's protocol, addresses, and ports through a ring buffer, writing every field of the record, which the C version does not. A CI smoke test checks the report of a UDP datagram between known loopback ports, on the runner's kernel and every longterm and stable kernel
- `tc` example, a port of libbpf-bootstrap's tc: a TC program attached through a clsact qdisc and a direct-action cls_bpf filter, as libbpf's `bpf_tc_attach` does, which works on every supported kernel, and direct packet access to the Ethernet and IPv4 headers bounded by `data_end`. A CI smoke test pings the loopback address and checks the reported total length and TTL, on the runner's kernel and every longterm and stable kernel
- `xdp` example, a port of cilium/ebpf's xdp: an XDP program attached through a BPF link that counts the packets from each IPv4 source address in an LRU hash map with atomic increments, reading the headers with direct packet access. A CI smoke test pings the loopback address and checks the count, on the runner's kernel and every longterm and stable kernel
- struct_ops maps: `bpf.StructOps(unsafe.Pointer(&v))` in `main` declares a package-level variable `v` of a `bpfCore` struct, named after the kernel's (`bpfCoreSchedExtOps` for `struct sched_ext_ops`), a struct_ops map, the Go counterpart of C's `SEC(".struct_ops.link")`; the call takes the variable's address, which TinyGo needs to keep it, and tinybpf places the variable in `.struct_ops.link` with the struct's BTF. An object can hold struct_ops maps without any program, and `tinybpf generate` puts them in `Maps`. A member of type `func(ctx unsafe.Pointer) int32` set to a package-level function is an operation: tinybpf makes the function a struct_ops program, in section `struct_ops/<name>`, and the member a pointer to it, as a C variable holds `.running = (void *)count_running`
- `sched_ext` example, a port of cilium/ebpf's sched_ext: a sched_ext scheduler with the kernel's default operations, attached with `link.AttachStructOps`. A CI smoke test checks that the kernel reports it enabled while it runs and disabled after; the kernel matrix checks the same on kernels with sched_ext (6.12+) and that it reports the kernel's lack of it on older ones
- `sched_ext_counter` example: a sched_ext scheduler with a `running` operation in Go that counts each time a task starts running and records its pid, read directly from its typed argument. A CI smoke test checks that the scheduler is enabled while it runs and that the count grows, on the runner's kernel and every longterm and stable kernel with sched_ext
- `minimal` example, a port of libbpf-bootstrap's minimal and the place to start: a tracepoint on `write()` that prints to the trace pipe for the loader's process only, which it picks out with a variable the loader sets before loading. It replaces `tracepoint-connect` in the README's quickstart and in `scripts/e2e.sh`, which no longer needs network access. A CI smoke test checks that it prints for its own pid and no other, on the runner's kernel and every longterm and stable kernel
- `attach-types` example, a port of chapter 7's hello from Liz Rice's *Learning eBPF*: one exec reported by six programs, a syscall kprobe (`ksyscall`), a kprobe, fentry, a tracepoint, a BTF-enabled tracepoint, and a raw tracepoint, each reading the path the way its type allows, and their verifier logs printed through `LoadWithOptions`. It fixes the C version's BTF-enabled tracepoint, which read its context as the tracepoint's record, and attaches its kprobe and fentry to `security_bprm_check`, since Linux 7.0 removed the C version's `do_execve`, which earlier kernels inline. A CI smoke test checks that each program reports an exec whose pid and path are known, on the runner's kernel and every longterm and stable kernel
- `bpf.PtRegs` has `SyscallParm1`–`SyscallParm5`, which read a system call's arguments in a kprobe on its syscall function, such as a `ksyscall/execve` program, like libbpf's `BPF_KPROBE_SYSCALL`: through the pointer to the system call's registers that the function takes, with `bpf_probe_read_kernel` and the system call's argument registers (R10 for the fourth on amd64, `orig_x0` for the first on arm64)
- Loaders from `tinybpf generate` have `LoadWithOptions`, which passes cilium/ebpf's `CollectionOptions` when loading, such as a verifier log level or the kernel's BTF for CO-RE, as libbpf's `bpf_object_open_opts` does
- `cgroup_skb` example, a port of cilium/ebpf's cgroup_skb: a cgroup SKB program attached to the cgroup v2 root's egress hook through a BPF link that counts sent packets in an array map with a 64-bit atomic increment. A CI smoke test checks that the count grows by at least the pings sent, on the runner's kernel and every longterm and stable kernel
- `--program-type` accepts every program type libbpf names a section for, such as `cgroup_skb`, `tp_btf`, `raw_tp`, `tcx`, and the sleepable `.s` and `.multi` variants, and its error lists them in order
- `bpf.Htons`, `bpf.Ntohs`, `bpf.Htonl`, and `bpf.Ntohl`, the byte order conversions of libbpf's `bpf_endian.h`
- `profile` example, a port of libbpf-bootstrap's profile: a `perf_event` program on a sampling perf event per CPU, attached through a BPF link or, before Linux 5.15, the `PERF_EVENT_IOC_SET_BPF` ioctl; kernel and user stacks from `bpf_get_stack` in a ring buffer record; and symbolization from `/proc/kallsyms` and ELF symbol tables and DWARF data, with source lines and inlined functions. A CI smoke test checks that a busy Go program's function appears symbolized in its sampled user stack on the runner's kernel, and the kernel matrix checks it on every longterm and stable kernel, where kernels before 5.15 attach through the ioctl
- `uprobe` example, a port of libbpf-bootstrap's uprobe: uprobes on the command's own Go functions, arguments and results read under Go's register ABI, and return probes attached at each return instruction found in the function's machine code, since uretprobes crash Go programs. A CI smoke test checks the arguments and results of known calls and that the traced process survives
- `uprobe` and `uretprobe` are recognized program types for `--program-type`
- `fentry` example, a port of libbpf-bootstrap's fentry: an fentry and fexit pair with typed arguments from the BTF-described context, a direct CO-RE read through a kernel pointer, the filename carried from entry to exit in a per-thread hash map, and programs retargeted before load to the kernel's unlink function. A CI smoke test checks the reported pid, filename, and result of known unlinks on the runner's 7.0 kernel, and the kernel matrix checks them on every longterm and stable kernel
- `execsnoop` example, a port of libbpf-tools execsnoop: paired execve tracepoints, per-pid state in a hash map, argv capture, a CO-RE parent pid read, and in-kernel filters set by the loader. A CI smoke test checks the reported pid, parent pid, and argv, and the in-kernel uid filter

### Changed
- `tinybpf init` projects run tinybpf as a Go tool: the Makefile and `gen.go` call `go tool tinybpf` (set `TINYBPF=tinybpf` to use a `tinybpf` on `PATH`), and the README's quick start adds it with `go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf`, which also requires the `bpf` package at the same version. The quick start now runs the program and shows its output
- Go 1.26 is the minimum Go version in `go.mod`, as the support policy already stated; Go 1.25 was never tested
- The E2E, Verifier, Compat, and kernel matrix workflows run on every push to `main` and every pull request, as well as weekly
- ELF validation no longer counts an empty code section, such as the `.text` llc emits for an object without functions, as a program: an object needs a section of code or a struct_ops map
- Package-level variables without a value, such as a loader-set `var myPid int32`, go in `.bss` rather than `.data`, where clang puts C's `int my_pid = 0;`: zero-valued globals are placed as llc places them, and constants go in `.rodata` even when zero
- The support policy covers kernel.org's stable kernels as well as its longterm ones, and the kernel matrix tests both, so changes in new kernels show up when they ship rather than when GitHub's runners move to them
- ELF validation, which runs at the end of every build and in `tinybpf verify`, checks every name in `.BTF` against the BTF name rules of every supported kernel (no dots before Linux 6.4, at most 127 bytes before 6.1), so an object the kernel would reject at load fails the build instead. bpftool and libbpf drop BTF the kernel rejects with a warning, so loading with them did not catch it; cilium/ebpf fails

### Fixed
- `tinybpf version` reported `(dev)` for a CLI installed with `go install` or `go get -tool`; it now reports the tinybpf module version
- `tinybpf init` and `tinybpf generate` wrote their files readable only by their owner (mode 0600); they are now written with mode 0644
- `--verbose` printed the path of the build's intermediates directory, which is deleted when the build ends; the path is printed only when the intermediates are kept (`--keep-temp` or `--tmpdir`)
- A `bpfCore` struct with a field of struct type, such as a nested struct or a Go function value, failed the build with "unsupported IR type": CO-RE laid out only integer, pointer, and array fields. It now lays out literal struct fields with their alignments, and `float` and `double` fields
- The IR parser ended a global's initializer at a brace inside a string constant, such as `c"a}b"`, and read a literal struct type, such as the `{ ptr, ptr }` of a rewritten map, as the initializer
- `sync/atomic` loads and stores, such as `atomic.LoadUint32` and `atomic.Uint64.Store`, crashed llc: it compiles atomic loads and stores only at `-mcpu=v4`, as load-acquire and store-release instructions that kernels before 6.15 reject, and rejects sequentially consistent ones, which Go's are. They now compile to volatile loads and stores, as C BPF programs use `READ_ONCE` and `WRITE_ONCE`
- Go functions that return a struct or several values, take a struct by value, or have more than five parameters crashed llc when opt kept them as functions, as it does for a function several programs call: a BPF call returns one register and passes five. They are now inlined into their callers, as C BPF code marks such functions `__always_inline`, and a function marked `//go:noinline` that would need it is reported
- A struct with the same layout as a map definition, such as an XDP program's `xdp_md` (six `uint32` fields, like `bpf.MapDef`), had its fields read at the wrong offsets, so the XDP program read `data_meta` as `data_end` and the verifier rejected it. TinyGo gives structs of the same layout one LLVM type, and the map pass rewrote that type into the BTF map layout of pointer fields. Only the map variables are rewritten now
- Values that TinyGo allocates for a program, such as a local `uint64` whose address is passed to a helper, became stack slots aligned to 4 bytes whatever their type, so an 8-byte value could land at a misaligned stack offset, which the verifier rejects for every program. Each stack slot now has the alignment TinyGo gives the allocation
- Atomic adds from `sync/atomic`, such as a counter's `atomic.AddUint32(p, 1)`, failed to load on kernels before 5.12: with LLVM 20 and newer at the default `-mcpu=v3`, llc compiles them to BPF's fetching atomic add even when the result is unused. An atomic add whose result is unused now compiles to the non-fetching atomic add every supported kernel accepts, as clang's `__sync_fetch_and_add` did before LLVM 20. Atomics are also no longer scoped to a single thread: TinyGo scopes them to its one goroutine when built without a scheduler, but a BPF program runs on every CPU at once
- The build cache stored opt's output after tinybpf's post-opt passes, under a key that covers only opt's inputs, so a build with a newer tinybpf could reuse post-opt output from an older one. The cache now holds opt's own output, and the post-opt passes run on every build
- `tinybpf init` projects did not build or run: the program was placed in a section with its own name, which llc cannot emit and no loader can attach; the Makefile's build directory was also its phony `build` target; and the generated loader's package clashed with the project's. The scaffold now targets the execve tracepoint, writes a `main.go` that loads the program and prints each exec's pid, and generates the loader into package `main`; E2E builds and runs a scaffolded project. `tinybpf build` rejects a program placed in a section of its own name with a clear error
- The IR parser read quoted identifiers, which TinyGo emits for symbols outside package `main`, as empty names: call targets, `declare` names, and named types such as `%"github.com/kyleseneker/tinybpf/bpf.MapDef"`. Cleanup also missed references written with quoted names
- Helper names had to be the kernel helper's name in exact camel case, so Go-style casing such as `bpfGetCurrentUIDGID` was rejected as an unknown helper. Helper names now ignore case and underscores (`bpfGetCurrentUidGid`, `bpfGetCurrentUIDGID`, and `bpf_get_current_uid_gid` all work). The `//go:extern` lines in the docs, examples, and `tinybpf init` scaffold had no effect, since TinyGo ignores the directive on functions, and are removed
- CO-RE type and field names and kfunc names started a new word at every capital, so a Go-style initialism such as `PID` became `p_i_d`, which the kernel does not have. A run of capitals is now one word (`RealParentPID` becomes `real_parent_pid`), and underscores are kept
- Programs with string constants, such as `bpf_trace_printk` format strings, failed to load with cilium/ebpf ("VAR main$string ... Invalid name"). TinyGo gives each string constant a debug variable named `main$string`, which became a BTF variable with a name the kernel rejects. String constants now get no BTF variable, as C string literals get none, and every BTF name is made a valid identifier, which also covers Go methods kept as subprograms
- Builds with sections of more than one program type, such as a `kprobe`/`kretprobe` or `fentry`/`fexit` pair, failed with "conflicting program types" unless `--program-type` was set, and setting it then rejected the other half of the pair. Mixed sections are now allowed when `--program-type` is omitted
- Loaders from `tinybpf generate` failed to create maps on kernels before 5.11 ("MEMLOCK may be too low"), which charge BPF memory against `RLIMIT_MEMLOCK`. Generated `Load`/`LoadWith` now call cilium/ebpf's `rlimit.RemoveMemlock` first, as libbpf does automatically; it is a no-op on 5.11 and newer
- CO-RE accesses through a pointer loaded from a struct field, such as an fentry argument read through a typed context struct (`args.Name.Name`), were not relocated. The pointer's type is now taken from the debug type of the field it was loaded from
- CO-RE accesses through a `bpfCore` struct whose layout matched another type in the program were silently not relocated: TinyGo reuses one LLVM type for identical layouts, so the access no longer named the `bpfCore` type. Accesses are now also recognized through the debug type of the pointer they go through
- Renaming a map global (`@main.events` to `@events`) also rewrote longer symbols that start with the same name, such as a function `main.eventsHandler`, leaving a call to an undefined symbol; renames now match whole symbols only

### Removed
- The monthly `helper-table-update` workflow. `bpf.h` has added no helper since kernel 6.18, the version the tables are generated from, as new kernel interfaces are kfuncs, and the workflow could not open its pull requests. `go generate ./internal/transform` regenerates the tables by hand
- `rawtp-sched` example, replaced by `bootstrap`, which covers the same CO-RE reads and more
- `xdp-filter` example, replaced by `xdp`
- `cgroup-connect` example, replaced by `cgroup_skb`
- `tracepoint-connect` example, replaced by `minimal`; the source of the IR test fixture built from it is now `internal/ir/testdata/probe`
- `fentry-open` example, replaced by `fentry`
- `percpu-counter` example, replaced by `profile`
- `lsm-file-open` example, replaced by `lsm`
- `tc-filter` example, replaced by `tc`. It attached with a TCX link, which needs Linux 6.6
- `kprobe-openat` example, replaced by `kprobe`. It declared the arm64 `pt_regs` layout only, so on amd64 it read the wrong registers

## [0.8.1] - 2026-11-28

### Fixed
- CO-RE field reads were never relocated. TinyGo's optimizer (`-opt=1`) folded `bpfCore` field addresses into plain byte offsets, so programs read kernel structs at the Go stub's offsets and got the wrong data on every kernel, and `bpfCoreFieldExists` always returned 0. tinybpf now compiles with `-opt=0`, relocates each field access against the named kernel struct, and fails the build when an access cannot be relocated. Read kernel structs through a typed pointer variable as shown in `docs/writing-go-for-ebpf.md`; copying a whole `bpfCore` struct with one read never worked
- User functions that TinyGo did not inline were deleted, leaving calls to undefined functions. Functions reachable from programs, and from user globals such as callbacks, are now kept as BPF subprograms in `.text`
- Program auto-detection treated non-exported Go functions as programs; only exported functions are considered now
- Quoted function names, such as Go methods (`main.(*T).m`), were parsed as empty names

### Changed
- TinyGo is invoked with `-opt=0` instead of `-opt=1`; tinybpf's own `opt` stage does the optimization. The generated code for every example is unchanged
- The `verifier-safe` profile runs `instcombine<no-verify-fixpoint>`, which unoptimized input needs on LLVM 18 and newer
- The kernel matrix checks that `rawtp-sched` reads the real pid and tgid of a process that calls exec, not just that it loads

## [0.8.0] - 2026-11-28

**Breaking changes**
- Only the latest TinyGo release is supported: TinyGo 0.44 with Go 1.26/1.27 and LLVM 22 or newer. See the support policy in `docs/support-matrix.md`. TinyGo 0.40 and LLVM 20/21 are no longer tested.
- `--btf` runs `pahole -J` only when `llc` emitted no `.BTF` section, and kfunc BTF augmentation no longer requires `--btf`.
- Iterator programs (`iter/` sections, `--program-type iter`) are rejected with an explicit error.

### Added
- `tinybpf generate` with `//go:embed` loader when BPF object is reachable from output directory
- Scaffold generates `gen.go` with `//go:generate` directives
- Age-based cache eviction (30-day default, automatic on cache open)
- Auto-detection warning when multiple programs found without `--programs`
- `kfunc-task` example: end-to-end validation of the kfunc path via `bpf_task_from_pid` + `bpf_task_release`
- kfunc BTF augmentation: each kfunc extern gets an extern `FUNC` entry copied from the build host's kernel BTF, listed in a `.ksyms` DATASEC, so libbpf and cilium/ebpf can resolve it
- Auto-infer `--program-type` from `--section` values when omitted
- Build failures from a TinyGo release that rejects the Go on PATH now get a specific hint instead of the generic one
- Scheduled `helper-table-update` workflow: monthly refresh of the BPF helper table from the latest stable kernel tag on kernel.org; opens a PR when the upstream table changes

### Changed
- Bumped `github.com/cilium/ebpf` to v0.22.0 in the root and example modules (fixes the integer overflow advisory in `LoadCollectionSpecFromReader`); building tinybpf requires Go 1.25 or newer
- The `default` optimization profile runs `default<O2>` with `optsize` forced on every function instead of `default<Os>`, which LLVM 23 removed; on LLVM 21 and 22 the generated BPF code was identical for every example
- `tinybpf doctor` compares system LLVM against the LLVM bundled with the installed TinyGo instead of a fixed floor
- Split monolithic `stages.go` (1813 lines) into 8 per-pass files (`pass_*.go`), merged `core.go` and `btfmap.go` into their respective pass files
- Transform passes use structured AST instead of regex on raw IR lines
- Cache keys include tool version fingerprints (in-place LLVM upgrades invalidate cache)
- `consumeLinkage` refactored to token-based scanner
- `copyFile` streams with `io.Copy` instead of buffering entire file
- All examples use `LoadAndAssign` with typed structs; READMEs standardized
- CI: the PR lane runs the current TinyGo, Go, and LLVM. The weekly compat sweep runs every supported Go/LLVM combination on Linux amd64 and arm64, building, validating, and verifier-loading every example, plus a macOS build-only lane and a canary on the newest TinyGo, Go, and LLVM releases. The kernel matrix boots the newest point release of every kernel.org longterm series (it previously booted each series' original .0 release)

### Fixed
- Programs with more than one map: every map got the first map's type, key/value size, and max entries. TinyGo emits one shared `bpfMapDef` debug type, and the map BTF pass rewrote it in place. Each map now gets its own BTF struct
- Transform-stage cache entries survived tinybpf upgrades; the key now includes a fingerprint of the tinybpf executable
- Runtime functions TinyGo 0.44 exports under C names (`fminimum`, `fmaximum`, ...) were auto-detected as BPF programs and broke `llc`; they are now recognized as runtime by their debug names
- CO-RE field offset computation accounts for struct alignment padding
- Misc docs and Makefile path fixes
- Attribute groups emptied by stripping now retain `nounwind` so `opt` accepts them
- Strip `call void @abort()` from TinyGo panic paths; `unreachable` terminator preserves semantics and avoids BPF llc rejecting `abort`
- CO-RE offset discovery skips GEPs with non-integer trailing operands instead of aborting the whole transform

### Removed
- `iter/` program type from `knownProgramTypes`; iterator programs are now rejected with an explicit error and documented as unsupported
- `docs/examples.md` (duplicated README tables and per-example READMEs)
- Verbose FAQ, "BPF in a nutshell", and "Why TinyGo" intro from `writing-go-for-ebpf.md`
- Expanded prose in architecture "Design decisions"; collapsed to a bullet list
- `getting-started.md` trimmed to toolchain prerequisites + install (build flow lives in README)
- `CONTRIBUTING.md` trimmed to dev setup + VM workflow (no imagined-contributor PR process)
- `support-matrix.md` trimmed (CI matrix section redundant with workflow file)
- `GOVERNANCE.md` and `COMPATIBILITY.md` -- premature v1.0-style governance and semver commitments for a solo-maintained 0.x project with no users to make promises to

## [0.7.0] - 2026-04-01

### Added
- Test coverage for per-CPU maps, map-in-map, ring buffer reserve/submit, tail calls, spinlocks, LSM sections, and multi-program extraction
- kfunc extern preservation in helper rewriting pass
- Stack usage analysis warning pass
- LSM and LSM-sleepable program type validation tests
- btfmap tests for per-CPU hash, per-CPU array, LRU hash, prog array, array-of-maps, and LPM trie

### Fixed
- Release workflow restored with binary smoke tests and SBOM generation

### Removed
- `struct_ops` from `knownProgramTypes` (fundamentally incompatible with Go)

## [0.6.0] - 2026-03-14

### Added
- Public library API: `tinybpf.Build()` facade for programmatic compilation
- Pure Go LLVM IR parser replacing 15 line-based stages with 8 AST-based passes
- Content-addressed build cache for pipeline stages
- `tinybpf.json` project config replacing `linker-config.json`
- `tinybpf verify` command for offline ELF validation
- CO-RE `bpfCoreFieldExists` and `bpfCoreTypeExists` intrinsics
- BPF helper table auto-generated from kernel `bpf.h` (pinned to kernel v6.18)
- Go workspace and `make example` target
- Multi-error diagnostics with fuzzy helper name suggestions

### Changed
- All implementation packages moved under `internal/`
- Config package produces `tinybpf.Request` directly

## [0.5.0] - 2026-02-23

### Added
- CO-RE exists intrinsics for compile-time field probing
- `--program-type` flag for section validation
- 211 BPF helpers (up from 68)
- Data section transform (`.data`, `.bss`, `.rodata`)
- `tc-filter`, `cgroup-connect`, and `fentry-open` examples
- Release artifact smoke testing
- Multi-kernel CI matrix for CO-RE validation

### Changed
- Scaffold uses `tinybpf build` instead of two-step workflow
- `network-sidecar` example renamed to `tracepoint-connect`

## [0.4.0] - 2026-02-22

### Added
- `xdp-filter` and `kprobe-openat` examples
- `--dump-ir` flag for intermediate IR stage snapshots
- Diagnostic errors with IR line numbers and snippets
- 5/6-field map BTF with pinning and zeroinitializer support
- Pahole discovery and version check in doctor
- `.maps` section executable flag validation
- BPF helper coverage expanded to 68

### Changed
- All tests migrated to table-driven style
- Cyclomatic complexity reduced across production code

## [0.3.0] - 2026-02-21

### Added
- Transform benchmarks (`BenchmarkTransformLines`)
- CI benchmark gate and LLVM matrix

### Changed
- 3.67x faster transform pipeline (hot-path regex eliminated)
- CI upgraded to Go 1.24/1.25, LLVM 20/21

## [0.2.0] - 2026-02-18

### Added
- `tinybpf build` command (compile Go source to BPF ELF in one step)
- `tinybpf init` command for project scaffolding
- `--help` support with consistent usage formatting
- 44 BPF helpers with fuzz tests
- Troubleshooting guide and enhanced doctor diagnostics
- Coverage gate, fuzz smoke tests, govulncheck, SBOM, security policy

## [0.1.0] - 2026-02-17

### Added
- Initial release: `tinybpf link` command for linking pre-compiled LLVM IR to BPF ELF
- 8-pass IR transformation pipeline
- CI with GoReleaser, linting, and tests
- `tracepoint-connect` example
