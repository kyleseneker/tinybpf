# Changelog

All notable changes to tinybpf are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- `bpf.Kptr[T]`, a map value's pointer to an object of the kernel's, as C's `__kptr` declares

## [0.14.0] - 2026-12-29

### Added
- `bpf.XDPMd`, `bpf.SkBuff`, `bpf.BpfSockAddr`, and the other contexts of network and cgroup programs
- `bpf.BpfTCPSock`, for the TCP socket that `bpf.TCPSock` returns
- `bpf.SockOpsStateCb` and the other constants of `sockops` programs, with TCP's states, such as `bpf.TCPEstablished`
- `bpf.SkPass`, `bpf.SkDrop`, and `bpf.FIngress`, for programs that pass, drop, or redirect a socket's data
- `bpf.TCXNext`, `bpf.NetkitNext`, and the other results of `tcx` and `netkit` programs
- `bpf.BpfDevmapVal`, `bpf.BpfCpumapVal`, `bpf.FBroadcast`, and `bpf.FExcludeIngress`, for XDP redirects
- `bpf.SkLookupFReplace` and `bpf.SkLookupFNoReuseport`, for `sk_lookup` programs
- `bpf.DevcgAccWrite` and the other constants of `cgroup/dev` programs, and `bpf.FSysctlBaseName`
- `bpf.NfDrop`, `bpf.LwtDrop`, and the other results of `netfilter`, `lwt`, and `flow_dissector` programs
- `bpf.BpfDynptr`, for a variable that holds a `struct bpf_dynptr`
- A guide to testing programs with `go test`
- A table of every program section and how far it is tested
- The command that `tinybpf init` writes prints the verifier's log when the kernel rejects the program

### Changed
- A section that libbpf doesn't know, such as `xdp/devmp` or `classifier/ingress`, fails the build
- `tinybpf.json` is looked for no higher than the module's `go.mod`, and outside a module only in the working directory

### Fixed
- The `xdp` example counts every CPU's first packet from a new address
- Builds of the same program always write the same object
- The kernel accepts reads and writes of different context fields in the branches of an `if` or a `switch`
- A `./llc` in a discovered `tinybpf.json` is the file beside it, not the one on `PATH`
- `tinybpf doctor` fails for a tool that can't run
- `tinybpf generate --type` reports an object without BTF instead of crashing
- `tinybpf generate` rejects the package name `_` and struct members that would be one Go field
- `tinybpf init` rejects `init`, `programs`, `maps`, `variables`, and names that start with `tinygo_`
- A tracepoint program that takes another section's context fails the build
- `copy` of a length that a loop multiplies by itself, such as `i*i`, copies its last bytes
- `min` of a `uint64` sum such as `x&^7 + 16` no longer gives a lower value than Go does
- `copy` of a one-byte string to an index such as `i-j+8`, and a write at a byte index such as `129-i`, go where Go puts them
- A variable whose struct has the fields of a `bpf.MapDef` or a `bpf.Map` is no longer taken for a map, nor a map for it
- `MaxEntries` and a map's other fields can be above 2147483647
- The kernel accepts an index that is an 8- or 16-bit sum, such as `port + uint16(n)`, once a comparison bounds it
- The kernel accepts an index that is checked to be in a range such as 8 to 15 or 16 to 31
- The kernel accepts an index that a loop computes before it, such as `n*3 + 1`, and checks inside it
- A helper used as a function value, and a call of a function chosen at run time, fail the build and `verify`
- A `math/bits` call between a string's conversion and its comparison no longer fails the build
- An atomic add whose result is unused compiles to one that kernels before 5.12 accept when debug information names it
- An exported function that returns a float and that programs call fails the build
- `--dump-ir` fails the build when it can't write a snapshot
- An archive with several members of one name links each of them
- An archive member whose name starts with `-` or `@` fails the build
- Builds without `HOME` or `XDG_CACHE_HOME` run without a cache instead of keeping one in the temporary directory
- `verify` and `generate` reject an object with two `.BTF` sections
- The released binaries build packages with Go 1.27
- `build` and `doctor` say when the Go on `PATH` is newer than the one that built tinybpf
- Two kernel structs with Go fields of the same types, read at one address, each give their own field
- A kernel struct with a member of no size, such as `[0]uint64`, is read at the kernel's offsets
- Every field read from a copy of a kernel struct fails the build
- An element of an array of kernel structs is read at the kernel's offsets when Go declares only some of the struct's fields
- A field of a kernel struct read at the address of a kernel symbol or a map, such as `&initTask`, fails the build
- A `struct_ops` variable can hold a function whose type has a name, such as `type operation func(ctx unsafe.Pointer) int32`
- A kernel enum is read through a pointer that no variable holds, and with `bpf.CoreRead`
- A program can call another program, such as the target of a tail call that failed
- Reading through a pointer or a string that the verifier can't follow, such as `names[i]` in a local array, fails the build
- `generate` fails for two different types of one name, such as the `Stat` of two packages named `flow`
- `generate` takes a struct with a field such as `_1`, which it names `X1`
- A loader's `Load` fails for an object that lacks one of its programs, maps, or variables
- `link` fails instead of writing over one of its inputs
- A damaged cache entry is built again instead of failing every build
- An interrupted build says so, and one whose tool runs out of time names `--timeout`
- `tinybpf.Build` returns its context's error once the context is done
- Errors show TinyGo's output unchanged when the program names a variable `Config`
- `bits.Mul64`, a check such as `a > math.MaxUint64/b`, and a loop that sums its counter no longer fail the build
- A `switch` with many cases builds with `--cpu v4`
- A loop that keeps the `&T{}` of each pass can call a function that nothing else calls
- Importing a package for its constants, such as `time`, no longer fails the build
- Errors for variables set at program start, and for loops over a string, give the program's line
- An error names the tool that failed when its path has a space, and prints a command that a shell can run
- `verify` rejects an object that a linker made an executable
- `link` takes an input whose name starts with `-` or `@`, and tools can be in a directory of any name, such as `R&D`
- A relative `XDG_CACHE_HOME` is ignored instead of making a cache in the working directory
- `bpf.Loop` returns -7, not 4294967289, for more than 8388608 passes
- A map or variable whose name the kernel rejects, such as `größe`, fails the build with an error that says so
- `link` takes a module whose globals have no names, such as `@0`
- `tinybpf doctor` fails for an `llc` without the BPF target, and shows the version of LLVM's own releases

## [0.13.1] - 2026-12-24

### Fixed
- `--program-type` checks every program's section, including those from `link` inputs and struct_ops variables
- Loaders compile for an object path with a space or a bracket, and for a program named `program_specs`
- `generate` rejects an object path that `//go:embed` can't take

## [0.13.0] - 2026-12-24

### Added
- Go functions, closures, and method values as the callbacks of `bpf.Loop`, `ForEachMapElem`, `FindVma`, and `UserRingbufDrain`
- `Map.ForEach`, `bpf_for_each_map_elem` with typed keys and values
- `bpf.BpfTimer`, for timers in map values, with `Map.TimerInit` and `Map.TimerSetCallback`
- kfuncs that take a function, such as `bpf_wq_set_callback`, declared with a Go `func` parameter
- `bpf.BpfWq` and `bpf.BpfTaskWork`, for work queues and task work in map values
- Global functions: `//export` on a function programs call, with C's `__arg_ctx` and `__arg_trusted` where its parameters need them
- Typed program arguments, declared after the context, as with C's `BPF_PROG`, `BPF_KPROBE`, `BPF_KRETPROBE`, and `BPF_KSYSCALL`
- `freplace` programs with the parameters of the function they replace
- `bpf.CoreRead`, libbpf's `BPF_CORE_READ`
- `bpf.For`, a `range` loop over the kernel's number iterator, libbpf's `bpf_for`, and loops over its other iterators
- `bpf.CanLoop` and `bpf.BarrierVar`, libbpf's `can_loop` and `barrier_var`
- `copy` and `clear` of a length known only at run time, such as `n += copy(buf[n:], name[:size])`
- `==` and `!=` of arrays of any length, such as two `[6]byte` MAC addresses, C's `__builtin_memcmp`
- String comparison, as in `string(p[:4]) == "GET "`, C's `__builtin_memcmp`, and functions such as `strings.HasPrefix`
- Iterator programs, `iter/` and `iter.s/`, and `bpf.SeqPrint`, libbpf's `BPF_SEQ_PRINTF`
- Sleepable struct_ops programs, `struct_ops.s/`
- The `task_iter` example, a port of libbpf-bootstrap's task_iter
- The `traceparent` example, a port of OpenTelemetry eBPF Instrumentation's HTTP/1 `traceparent` scan

### Changed
- Helpers take a callback as a Go function, without its `callback_ctx`, not as an `unsafe.Pointer`
- A function marked `//export` that a program calls is never inlined
- A program whose first parameter is not its context fails the build
- `TailCall`, `SpinLock`, and `SpinUnlock` return nothing, as in the kernel

### Fixed
- A function that returns or stores the address of a variable, or returns a function literal, compiles to what it says
- Each pass of a loop has its own `&v`, as in `ps[i] = &point{}`
- Packages of one program can declare the same kfunc, with the same types
- A program can use the variables of other packages
- A program whose context parameter is named `context` keeps its body
- A program's BTF function is global, as clang's is, without which the kernel rejects an `freplace` program
- A method value's BTF names its parameters, without which the kernel rejects the object
- The `verifier-safe` profile inlines functions and rotates loops, as the others do
- `generate` declares a type that holds a kernel pointer, as a `uint64`
- A `bpfCore` struct's field read through a conversion, a call's result, or a dereference is relocated
- A kernel struct's enum field can be read, with a `bpfCore` integer type named for the enum
- A field of an element of a Go slice or array of `bpfCore` structs fails the build
- A plain struct's field read through a conversion is not taken for a `bpfCore` struct's
- `build` reports ignored directives in a package named by its files
- A license the program declares, with `//go:section license` or C's `SEC("license")`, is kept
- Structs with the same fields, such as two `bpfCore` ones, are not relocated or named in BTF as one
- A program with several struct_ops variables of one type, or of types with the same fields, builds
- The `verifier-safe` profile and custom pass pipelines build programs that use CO-RE, or functions that call ones that can panic
- A length or offset that `min` or `max` limits, such as `min(n, 64)`, is bounded on Linux 6.6 and older
- An index or length such as `n%10`, `63-n`, or `bits.Len64(n)` is bounded
- A value checked against both ends of a range, such as `n < 8 || n > 64`, is bounded on Linux 6.12 and older
- A loop that fills or copies a variable number of bytes builds
- A copy of an array or struct, such as `s := *b`, takes no more stack than its size
- `copy` and `clear` of a large constant length build
- A local array written at a variable index, as in `buf[n] = c`, can be read again on Linux before 7.1
- A local array accessed at a small variable index, as in `buf[n&7]`, loads
- Tail calls with constant indexes in different branches stay separate, as with C's `bpf_tail_call_static`

## [0.12.0] - 2026-12-13

### Added
- `bpf.CoreFieldSize`, `bpf.CoreFieldOffset`, and `bpf.CoreTypeSize`
- `bpf.CoreEnumValue` and `bpf.CoreEnumValueExists`, libbpf's `bpf_core_enum_value` checks
- `bpf.CoreReadBitfield`, libbpf's `BPF_CORE_READ_BITFIELD_PROBED`
- `//go:extern` kconfig variables and kernel symbols, C's `__kconfig` and `__ksym`, and `bpf.KsymExists`
- `build.program_type`, `build.pass_pipeline`, `--custom-pass`, and `--llvm-dir`
- `generate -o`, as `build` and `link` take it
- The `bindsnoop` example, a port of libbpf-tools bindsnoop
- The `fsdist` example, a port of libbpf-tools fsdist

### Changed
- `bpf.CoreFieldExists` replaces a program's own `bpfCoreFieldExists`
- `Request` is `Config`, which `LoadConfig` reads from `tinybpf.json` and `Override` merges
- `--program`, `--section`, and `build.programs` name the only programs, and the flags replace the file's
- A build checks every setting before it runs a tool, and reports all that are wrong at once
- `tinybpf doctor` fails when a TinyGo given by flag or config can't be used, as for the LLVM tools
- The library uses the cache by default, as the CLI does
- Errors give their Go line after the problem, as `(prog.go:12)`, and those about programs, maps, helpers, and variables now give one
- `tinybpf generate` checks the object as `tinybpf verify` does
- Every input that cannot be read is reported at once, with one job as with many
- Every tool runs in tinybpf's environment with `LC_ALL=C`, as TinyGo did, and `-v` logs each one's command and stderr
- Without the cache, only a package build runs the LLVM tools' `--version`, to check them against TinyGo's
- `tinybpf verify` takes the object as its argument, as `tinybpf generate` does, not by `--input`
- `tinybpf generate` names the package `$GOPACKAGE` when `go generate` writes the loader into its package
- Help goes to stdout, and every usage error prints the error, then the command's usage
- Examples build with `make build`, as `tinybpf init` projects do, not `make example` or their `scripts/build.sh`
- off_cpu reports each wait's cgroup with `-cgroup`, in cgroup v1 too, as perf does
- A kfunc's BTF comes from its Go declaration, not the build host's kernel, so declare struct pointers as `*bpfCoreX`
- Examples' load-time filters are read-only `.rodata`, as their C's `const volatile` are

### Removed
- `diag.Wrap`, `diag.WrapCmd`, `diag.WrapErrors`, and `diag.Errors.PassName`, which only tinybpf used
- The `elfcheck` package, which only tinybpf used; `tinybpf verify` checks objects as it did
- `--llvm-objcopy`, `toolchain.llvm_objcopy`, and `Toolchain.Objcopy`: tinybpf reads `.llvmbc` itself
- `--btf`, `--pahole`, `build.btf`, `toolchain.pahole`, and `Request.EnableBTF`: `llc` emits `.BTF` whenever pahole could
- The `config` package: `tinybpf.LoadConfig` and `tinybpf.FindConfig` read `tinybpf.json`
- `diag.StageBTF`: no build step reads the kernel's BTF

### Fixed
- A package build whose LLVM is older than TinyGo's says so, not that llvm-link can't parse the IR
- `tinybpf clean-cache --help` no longer cleans the cache, and `clean-cache` and `version` reject flags and arguments
- `make build` in a `tinybpf init` project rebuilds the object when any of its sources changes, not only `bpf/<name>.go`
- `--tinygo` and `toolchain.tinygo` look a name without a slash up on `PATH`, as `tinybpf doctor` did
- `tinybpf doctor` checks that TinyGo builds for the build's architecture, not always amd64
- An unknown `--cpu` fails the build instead of building for `generic`
- A pass pipeline or custom pass `opt` rejects, such as `inline`, fails before the build's first stage
- A negative `--timeout` fails the build instead of meaning 30s
- Library errors name `Config` fields, not CLI flags
- A new object, like a new file of `tinybpf generate`, gets the mode `os.Create` gives, 0644 under the usual umask, not 0600
- Cache entries in use are no longer evicted 30 days after they were stored
- Programs or sections whose names hold `,` or `=` no longer share cached output with others
- `--keep-temp` keeps TinyGo's IR with the other intermediates, and `Result.TempDir` is empty when they are not kept
- A `.o` that `clang -flto` wrote, which is bitcode, links
- Two archives of the same name each link their own members, not one's twice
- An archive in an archive is linked, and a member that is no input fails the build instead of being dropped
- A struct_ops member's BTF prototype matches its program's
- A tail-call or struct_ops program, or a kfunc, whose name another symbol has fails with an error naming both
- Errors name a source file whose name has a non-ASCII letter as it is, not as LLVM escapes it
- A bool variable without a value goes in `.bss`, as other such variables do, not `.data`
- A field of a `bpfCore` struct the program holds fails the build, not read at the kernel's offset through a pointer
- A `//go:section` or `//go:extern` in a `var` block, which TinyGo ignores, fails the build
- IR that tinybpf cannot read fails with its line number instead of passing through unread
- Kfuncs and helpers declared in a package the program imports build, as those in package main do
- An unknown helper's suggestion ignores case, as helper names do
- Only a struct whose name starts with `bpfCore` is a CO-RE struct, not one whose name contains it
- `new` of a type of size zero, such as `new(struct{})`, builds
- A program that takes more than its context fails the build, as the verifier would reject it
- A tail-call or struct_ops program that takes no context builds, as an exported one does
- A function that is no program fails the build when `//go:section` gives it a section of its own
- An unexpected transform error is reported as a tinybpf bug, not as wrong TinyGo flags
- Map errors hint at how to declare a map, not at missing debug information
- Errors no longer quote LLVM IR
- A helper suggestion counts two swapped letters as one typo, as a section suggestion does
- `tinybpf verify` names the variable that holds an address in a big-endian object

## [0.11.0] - 2026-12-07

### Added
- `bpf.Map[K, V]`: maps whose BTF carries their key and value types, with typed `Lookup`, `Update`, and `Delete`
- Generated loaders expose global variables to read and write after load
- `Map.TaskStorageGet`, for task local storage
- off_cpu example, a port of perf's off-CPU profiler
- `bpf.BpfSpinLock`, for spin locks in map values
- flows example, a port of OpenTelemetry eBPF Instrumentation's network flow monitor
- `bpf.ProgArray`, for tail calls, with its programs set at load
- `bpf.MapOfMaps[K, I]`, for maps of maps, with its maps set at load
- rdns example, a port of OpenTelemetry eBPF Instrumentation's reverse DNS tracker
- `--arch` and `build.arch`, the architecture of the kernels an object is for
- `generate --ident`, a prefix for a loader's names, so a package can hold several loaders
- Generated loaders declare the Go types of map keys, values, and variables, and of `--type`, as bpf2go does
- Generated loaders that embed their object build only for the architecture the object records
- The bootstrap example's event type is shared by its BPF program and user space
- LLVM installed off `PATH`, by Homebrew or apt.llvm.org, is found without `llvm_dir`
- `doctor` warns of a TinyGo other than 0.45 and of one that refuses the Go on `PATH`
- A `Dockerfile` and `.devcontainer` with Go, TinyGo, LLVM, bpftool, and tinybpf
- A tutorial, from `tinybpf init` to a running program and a verifier rejection

### Changed
- Examples declare maps with keys and values as `bpf.Map`, as their C originals use `__type`
- A `bpfCore` field read through an inline conversion fails the build; read it through a typed variable
- The default optimization profile unrolls bounded loops as clang -O2 does; `aggressive` is `default<O3>`
- BTF names a type as package main's source does, as C names a struct: `stat` for `main.stat`
- Relative paths in `tinybpf.json` are relative to its directory, not the working directory
- Objects have no DWARF, which loaders ignore, and kfunc builds no longer need `llvm-objcopy`

### Removed
- Maps of a program's own `bpfMapDef` type; declare them with `bpf.MapDef` or `bpf.Map`

### Fixed
- CO-RE reads through `___` flavors of one layout are relocated against their own flavor
- Map helpers return negative errors as negative on kernels before 6.4
- The build cache no longer reuses output built with other flags or by another tinybpf
- Packet bounds checks on `uintptr`s compile to pointer comparisons the verifier follows, as C's do
- Failed or interrupted builds cached partial output and left unvalidated objects
- Package variables TinyGo couldn't compute at build time read zero
- Objects built on macOS used macOS's `syscall` constants, and linux/amd64 objects had an `.eh_frame` section
- String, slice, and pointer variables built, then failed to load
- Calls to functions without bodies that aren't helpers, CO-RE checks, or kfuncs built, then failed to load
- Maps declared outside package main failed to build
- Arrays and structs of maps built, then failed to load
- Types whose names contained `bpfMapDef` were taken for maps
- Helpers given a copy of a map or another variable in place of a map built, then failed to load
- Kfunc calls passed an extra argument, so kfuncs of five parameters failed to build
- Generated loaders took exported functions that programs call for programs, and failed to load
- `verify` and builds passed objects that loaders reject, such as maps without BTF
- Generated loaders failed to load when `LoadWith` skipped a program a `bpf.ProgArray` holds
- Objects that call kfuncs carried the kernel's types their parameters reach, hundreds of KB with clashing names
- `--program` and `--section` each replaced half of `build.programs`
- `--tmpdir` changed an existing directory's permissions
- `llvm_dir` without `llvm-ar` or `llvm-objcopy` failed every build
- `doctor` ignored `tinybpf.json` and `--pahole`, and stopped at the first missing tool
- `make setup` couldn't install TinyGo on macOS, or LLVM on Linux releases but Ubuntu 24.04, and never installed pahole
- `make setup` added a `PATH` to `/etc/environment` that broke login sessions' `PATH`
- `init` took names its project couldn't build with, and `generate` names its loader couldn't compile with
- Objects held the building machine's paths, so the same source built elsewhere differed
- A map that `//go:section` placed outside `.maps` built, as data
- A variable named like a program, or with a name LLVM quotes such as `café`, failed in opt
- Programs in sections cilium/ebpf gives no type, such as `tp.s/...`, built, and loaders skipped them

## [0.10.0] - 2026-12-03

### Added
- `bpf.CoreTypeExists[T]()`
- Build provenance attestations for release files
- Verifier debugging guide
- gopls setup in the install docs

### Changed
- TinyGo 0.45 is the supported TinyGo
- Go constructs BPF programs can't have (maps, `append`, `defer`, interfaces, ...) fail the build with the construct and its Go line
- Errors print as `error:` and `hint:`; progress messages need `--verbose`
- llc failures get hints for signed division, floating point, `memmove`, and the stack limit
- Unknown `tinybpf.json` keys and optimization profiles, misspelled sections, programs without a section, and extern variables fail the build
- `bpfCoreTypeExists` is replaced by `bpf.CoreTypeExists[T]()`
- The supported-Go docs match what builds

### Fixed
- Panics and Go's index and division checks were deleted with their conditions
- CO-RE didn't relocate fields of nested kernel structs
- BTF function signatures were off by one
- `bpfCoreFieldExists` guessed the field it couldn't relocate
- `bpfCoreTypeExists` failed to build
- Large array copies and interface conversions failed in opt
- Programs calling kfuncs, built on Linux, failed to load with cilium/ebpf
- struct_ops operations failed to build with TinyGo 0.45
- `.data.<name>` and `.rodata.<name>` variables failed ELF validation
- `llvm_dir`, `--dump-ir`, and a relative `--tmpdir` broke builds
- Builds with several programs missed the transform cache

## [0.9.0] - 2026-11-29

### Added
- `bpf` package: helpers, map types, `Printk`, `PtRegs`, and byte order conversions
- Loader-set variables, and `LoadWith` and `LoadWithOptions` in generated loaders
- struct_ops maps and programs (`bpf.StructOps`)
- `bpf.PtRegs` syscall argument accessors (`SyscallParm1`–`SyscallParm5`)
- `--program-type` accepts every program type libbpf names a section for
- Examples, most ported from C and each tested on every supported kernel: `minimal`, `bootstrap`, `kprobe`, `uprobe`, `fentry`, `profile`, `lsm`, `sockfilter`, `tc`, `xdp`, `cgroup_skb`, `execsnoop`, `attach-types`, `sched_ext`, `sched_ext_counter`

### Changed
- `tinybpf init` projects run tinybpf with `go tool`
- Go 1.26 is required
- The kernel matrix covers stable as well as longterm kernels
- Zero-valued variables go in `.bss`
- ELF validation checks BTF names against every supported kernel
- ELF validation accepts an object with only struct_ops maps

### Fixed
- `tinybpf version` reported `(dev)`
- `tinybpf init` and `generate` wrote files with mode 0600
- `tinybpf init` projects didn't build or run
- `--verbose` printed the path of a deleted intermediates directory
- Atomic adds failed on kernels before 5.12, and atomic loads and stores crashed llc
- Functions returning structs or taking more than five arguments crashed llc
- Structs with a map definition's layout, such as `xdp_md`, were read at the wrong offsets
- Stack slots weren't aligned to their type
- `bpfCore` structs with struct, float, or function fields failed to build
- CO-RE missed accesses through pointer fields and through types sharing a layout
- CO-RE, kfunc, and helper names mishandled Go initialisms and casing
- String constants broke loading with cilium/ebpf
- Mixed program types, such as a kprobe and kretprobe, needed `--program-type`
- Generated loaders failed on kernels before 5.11 without a raised memlock limit
- The IR parser mishandled quoted names and braces in strings
- Renaming a map renamed longer symbols with the same prefix
- The cache could reuse post-opt output across tinybpf versions

### Removed
- `helper-table-update` workflow
- Nine examples, each replaced by a C port: `rawtp-sched` (by `bootstrap`), `xdp-filter` (`xdp`), `cgroup-connect` (`cgroup_skb`), `tracepoint-connect` (`minimal`), `fentry-open` (`fentry`), `percpu-counter` (`profile`), `lsm-file-open` (`lsm`), `tc-filter` (`tc`), `kprobe-openat` (`kprobe`)

## [0.8.1] - 2026-11-28

### Fixed
- CO-RE field reads were never relocated
- User functions TinyGo didn't inline were deleted
- Program auto-detection treated non-exported functions as programs
- Quoted function names, such as Go methods, were parsed as empty

### Changed
- TinyGo runs with `-opt=0`; tinybpf's `opt` stage optimizes
- The `verifier-safe` profile works on LLVM 18 and newer

## [0.8.0] - 2026-11-28

**Breaking changes**
- Only the latest TinyGo is supported: TinyGo 0.44 with Go 1.26/1.27 and LLVM 22 or newer
- `--btf` runs `pahole` only when `llc` emitted no `.BTF`; kfunc BTF no longer needs `--btf`
- Iterator programs are rejected

### Added
- `tinybpf generate` embeds the BPF object when the output directory can reach it
- Scaffold generates `gen.go` with `//go:generate` directives
- Age-based cache eviction
- `kfunc-task` example
- kfunc BTF from the build host's kernel BTF
- `--program-type` inferred from `--section` values
- A hint for a TinyGo that rejects the Go on `PATH`
- Monthly `helper-table-update` workflow

### Changed
- cilium/ebpf v0.22.0
- The `default` profile works on LLVM 23
- `tinybpf doctor` compares system LLVM with TinyGo's bundled LLVM
- Transform passes use a structured IR instead of regexes
- Cache keys include tool versions
- Examples use `LoadAndAssign` with typed structs

### Fixed
- Programs with more than one map gave every map the first map's settings
- Transform cache entries survived tinybpf upgrades
- Runtime functions TinyGo exports under C names were detected as programs
- CO-RE field offsets ignored struct padding
- Emptied attribute groups broke `opt`
- `abort` calls on panic paths broke llc
- CO-RE offset discovery aborted on GEPs with non-integer operands

### Removed
- Iterator program type
- `docs/examples.md`, `GOVERNANCE.md`, `COMPATIBILITY.md`, and verbose doc sections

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
