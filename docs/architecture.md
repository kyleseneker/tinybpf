# Architecture

## Pipeline overview

`tinybpf` transforms TinyGo-emitted LLVM IR into a valid eBPF ELF object through a fixed sequence of stages. Each stage either invokes a standard LLVM binary or performs in-process IR rewriting, failing fast with a structured diagnostic on error.

```mermaid
graph TD
    P["Go package"] --> Q["tinygo build<br>compile for Linux to LLVM IR"]
    Q --> R["Go source<br>directives, kfunc prototypes, field reads"]
    R --> C
    A[".ll / .bc / .o / .a"] --> B["Normalize<br>expand archives, extract bitcode"]
    B --> C["llvm-link<br>merge into single IR module"]
    C --> D["IR Transform<br>the stages below"]
    D --> E["opt<br>apply optimization pass pipeline"]
    E --> F["llc -march=bpf<br>BPF code generation"]
    F --> K["Finalize<br>drop DWARF"]
    K --> I["ELF validation<br>tinybpf verify's checks"]
    I --> J["bpf.o"]
```

### Stage details

| Stage | Input | Output | Cached | Error stage |
|-------|-------|--------|--------|-------------|
| Check | the build's settings | | No | `config` |
| Compile | Go package | `00-compiled.ll` | No | `tinygo-compile` |
| Normalize | `.ll`, `.bc`, `.o`, `.a` | IR/bitcode paths | No | `input-normalization` |
| Link | Normalized IR | `01-linked.ll` | Yes | `llvm-link` |
| Transform | `01-linked.ll` | `02-transformed.ll` | Yes | `transform` |
| Opt | `02-transformed.ll` | `03-optimized.ll` | Yes | `opt` |
| Codegen | `03-optimized.ll` | `04-codegen.o` | Yes | `llc` |
| Finalize | `04-codegen.o` | `05-final.o` (without DWARF) | No | `finalize` |
| ELF validate | `05-final.o` | output ELF, renamed into place | No | `elf-validate` |

After opt, the transform's [post-opt stages](#post-opt-stages) rewrite `03-optimized.ll` in place. The opt cache
holds opt's output from before them, so they run on every build, and llc's cache key holds the source they embed.

Finalize reads the codegen object once and writes it, without its DWARF, to `05-final.o` in the work directory. It then runs [`tinybpf verify`'s checks](cli-reference.md#verify) on it, naming each variable
that holds an address at its Go line from the DWARF it dropped. Only an object that passes is
written beside the output path and renamed over it, so a failed or interrupted build leaves the output path as it was
(`internal/pipeline/pipeline.go`'s `finalize`).

`llc` emits `.BTF` and `.BTF.ext` from the IR's debug info, including
the `.maps` `DATASEC` that libbpf reads map definitions from, and each kfunc's
extern `FUNC` in the `.ksyms` `DATASEC`, from the prototype its declaration
carries, as for clang's. TinyGo gives a function it only declares no debug info,
so after TinyGo compiles a package, the compile step type-checks it with
`golang.org/x/tools/go/packages`, from TinyGo's GOROOT and with its build tags,
and gives each kfunc declaration in `00-compiled.ll` a `DISubprogram` of its Go
signature (`internal/transform/kfunc_prototype.go`, `internal/gosrc`). It first
fails on a directive TinyGo ignored, such as `//go:section` in a `var` block,
which would leave the variable as if it had none. It also adds the license a
`//go:section license` variable declares, as TinyGo leaves out a variable the
program doesn't use. The
loader matches the prototype to the kernel's, so the object depends on no
machine's kernel. IR given as input must describe its kfuncs itself, as clang's
does; the kfuncs stage fails for one without a prototype.

The compile step also records the type of the struct each field read through a
pointer is of, in a program that reads `bpfCore` structs
(`internal/transform/field_reads.go`). TinyGo's debug info types only variables,
and LLVM gives structs of one layout one type with one of their names, so
nothing in the IR says that `(*bpfCoreTaskStruct)(p).Tgid` reads a kernel struct.
The core-access stage reads each record as it reads a variable's.

Finalize also removes the object's DWARF sections with their relocations and
symbols. DWARF is most of an object llc writes, and loaders ignore it: the BTF
holds what they use of it, the types and the line information, which names
each line's source file and holds its text, so the verifier's log and
`llvm-objdump -S` show Go lines without the source. tinybpf rewrites the ELF itself (`internal/object/rewrite.go`).

### Cache keys

Each cached stage computes a SHA-256 key from its inputs and tool configuration. A stage first removes its output, which a reused `--tmpdir` may hold from another build, and stores it only when the stage succeeds. A cancelled or timed-out tool gets SIGTERM, which lets it remove the output it was writing, and is killed five seconds later.

Every key holds the stage's name and input files' contents, the `--version` output of `llvm-link`, `opt`, and `llc`, which a build reads only when it uses the cache, and tinybpf's identity. That identity is the tinybpf module's version and checksum from the build info when it has them, as builds from the module cache do, whether `go install` of a version or a program that depends on tinybpf. Otherwise, as in a build from a working tree, whose edits the build info can't tell apart, it is a digest of the running executable. A stage that runs a tool also holds the tool's path and every argument, with the paths of its inputs and of the work directory replaced by placeholders, so a change to any flag misses. A key is the SHA-256 of these parts encoded as JSON, so no two different lists of parts make the same key.

| Stage | Key also holds |
|-------|---------------|
| Link | `llvm-link` path and arguments |
| Transform | the programs and their sections |
| Opt | `opt` path and arguments: the pass pipeline, the profile's flags, custom passes |
| Codegen | `llc` path and arguments, including `-mcpu` |

Cache is stored under `$XDG_CACHE_HOME/tinybpf/v1/` in two-character hex shard directories. A build that finds an entry marks it used, and evicts the entries no build has stored or used in 30 days.

## IR transformation pipeline

TinyGo emits valid LLVM IR, but it targets the host architecture and carries Go runtime artifacts that the BPF verifier would reject. The transform's stages bridge this gap, including automatic CO-RE (Compile Once -- Run Everywhere) support for `bpfCore`-prefixed struct types. `internal/transform/stages.go` declares them, in order, and each stage is the file `pass_<name>.go`; a test holds the tables below to that list. `--dump-ir` writes the module after each stage, numbered in this order.

Errors are **collect-all** where a stage checks each item of the module on its own, so the user sees every error at once, and **fail-fast** where a failure would leave a partly rewritten module the next stages can't work on.

### Pre-opt stages

`transform.Run` runs these on `01-linked.ll`, writing `02-transformed.ll`.

| # | Stage | Purpose | Errors |
|---|-------|---------|--------|
| 1 | **module-rewrite** | Replace `target datalayout` and `target triple` with BPF values, failing for a module built for a target that is not 64-bit little-endian, and record the triple's architecture in the object's `.comment` section, for `generate` to constrain an embedding loader to it; remove host-specific function attributes (`target-cpu`, `target-features`, `allockind`, `uwtable`, etc.) | Fail-fast |
| 2 | **atomics** | Remove the single-thread sync scope TinyGo gives atomics, since a BPF program runs on every CPU at once; turn atomic loads and stores into volatile ones, which llc compiles at every CPU version | None |
| 3 | **func-btf** | Add each function's return type to its debug signature, which TinyGo leaves out, and the names of the parameters TinyGo describes no variable for, such as a method value's, before struct-ops types each struct_ops member as a pointer to its function's | None |
| 4 | **struct-ops** | Place each variable passed to `bpf.StructOps` in `.struct_ops.link`, point its debug type at its struct, and remove the calls; turn each function member into a pointer to the function, and the function into a program, in section `struct_ops/<name>` or the `struct_ops.s` one the build gives it, failing for one whose name another symbol has | Collect-all |
| 5 | **prog-arrays** | Make each function a `bpf.ProgArray` holds a program, failing for one whose name another symbol has, and point the array that backs its `Programs` at each program, which map-btf emits as the map's values | Collect-all |
| 6 | **initializers** | Fail the build when `runtime.initAll` still runs package initializers, which TinyGo leaves there when it cannot compute a package's variables at build time, naming each variable they set and its Go line; extract-programs would remove them, and the variables would read zero | Collect-all |
| 7 | **core-enum-value** | Replace each call to a CO-RE enum check, such as `bpf.CoreEnumValue[T]("name")`, with `llvm.bpf.preserve.enum.value` for the enumerator of the kernel enum `T` is named for, as clang does for `bpf_core_enum_value`, and add the enum's debug type, which TinyGo does not describe. Fail for a type that is no `bpfCore` type, a name that is no constant string, and a check used other than by a call. This stage and the next two run before extract-programs, which deletes the uncalled generic functions they leave | Collect-all |
| 8 | **ksym-exists** | Replace each call to `bpf.KsymExists` with a comparison of its symbol's address with null, as clang compiles `bpf_ksym_exists`, and make the symbol `extern_weak`, as C's `__weak` does, so a loader gives a symbol the kernel lacks the address 0 instead of failing the load. Fail for a symbol that is no kfunc or `//go:extern` variable, or is a kconfig variable, and for a check used other than by a call | Collect-all |
| 9 | **inline-asm** | Replace each call to a `bpf` function that is a macro of inline asm in C with that asm: `bpf.CanLoop`, libbpf's `can_loop`, with the instruction `may_goto`, and `bpf.BarrierVar`, its `barrier_var`, with an empty asm that gives back its operand. Fail for one used other than by a call, and for a `BarrierVar` of anything but an integer or a pointer | Collect-all |
| 10 | **extract-programs** | Keep the programs, what they reference, and the maps and package main's variables a loader sees, and remove the rest with LLVM's `internalize` and `globaldce`; of the runtime's functions, keep the body only of those that compare strings, leaving calls to the others for later stages to rewrite or reject. The programs are those struct-ops and prog-arrays made and those the build names, or the exported functions; place each in its section and every other function in `.text`, where an exported one is global and has `weak` linkage, so opt neither inlines it nor assumes what it returns. Fail the build for a program or section it names that the package lacks, a program without a section or whose name is not a C identifier, and any other function in a section of its own; an object of struct_ops maps alone needs no program | Fail-fast |
| 11 | **program-arguments** | Make each program that declares arguments after its context take only its context, as the kernel calls it, and read the arguments from it first, as C's `BPF_PROG`, `BPF_KPROBE`, `BPF_KRETPROBE`, and `BPF_KSYSCALL` do: from 8-byte slots, from the registers of the module's architecture, or, for a system call's, from the registers it was made with, through `bpf_probe_read_kernel`. An `freplace` program keeps its parameters, which are those of the function it replaces. Fail for a program whose first parameter is not its context, more arguments than its type has, one that is no integer or pointer, and a program with arguments that a function calls | Collect-all |
| 12 | **global-functions** | Give each global function, one marked `//export` that a program calls, the prototype the kernel verifies it by: a parameter a program gives its context to is a pointer to the context's struct, or, where the kernel knows it by none, has the BTF tag of C's `__arg_ctx`, and a pointer to a `bpfCore` struct has that of `__arg_trusted`. Describe an `freplace` program's parameters alike. Remove the attributes TinyGo inferred of it and of each function that reaches it, by which opt would drop calls to it and writes of what it is given. Fail for one that returns no integer, takes anything but integers and pointers, or has more than five parameters | Collect-all |
| 13 | **array-comparisons** | Compile each `==` or `!=` of arrays of more than four elements, which TinyGo compiles to a call of `runtime.memequal`, to comparisons of 8-byte words, and of 4, 2, and 1 bytes at the end, that stop at the first that differs, as clang compiles `__builtin_memcmp`; more than 128 bytes take a loop. They read the arrays where the program has them, not in the variables TinyGo copies them to, unless the program may write memory first | None |
| 14 | **string-conversions** | Replace each conversion of a byte slice to a string, or of a string to a byte slice, which TinyGo compiles to a call that copies the bytes to the heap. A string that is only read, such as by a `switch`, before anything may write memory, is the slice's own bytes; TinyGo makes it so only within one block. Any other becomes a `runtime.alloc` and an `llvm.memcpy`, if the number of bytes is a constant, as in `string(p[:4])`; unsupported rejects the rest | None |
| 15 | **slice-lengths** | Mark each slice's length and capacity, which TinyGo computes once it has checked the slice's bounds, as a subtraction that doesn't wrap. opt finds that out itself only in some of the optimization profiles, and `copies` needs it to tell how much of an array a slice has | None |
| 16 | **unsupported** | Fail the build at each use of a Go construct BPF programs cannot have, such as a Go map, `append`, `defer`, a string concatenation, a channel, or an interface, naming the construct and its Go line; a use inside a library function, such as `fmt.Sprintf`, is reported at the program's call to it. TinyGo compiles these to calls to runtime functions that extract-programs removes, or to type descriptors | Collect-all |
| 17 | **panics** | Rewrite each panic path, such as an explicit `panic`, a failed bounds or nil check, or a division by zero, to call an opaque noreturn function, so opt keeps the check that leads to it. After opt, unreachable ends each panic path with a return of 0 from its program | None |
| 18 | **rewrite-helpers** | Convert mangled `@main.bpfXxx(args, ptr undef)` calls to `inttoptr (i64 ID to ptr)(args)` | Collect-all |
| 19 | **core-access** | Replace each getelementptr that accesses a field of a `bpfCore` struct, or of a struct nested in one, with preserve intrinsics. Only types prefixed `bpfCore` are affected. Fail for a field of one the program holds, an alloca or an element of a Go slice or array, whose layout is Go's, not the kernel's | Collect-all |
| 20 | **core-field-info** | Replace each call to a CO-RE field check, such as `bpf.CoreFieldExists`, with `llvm.bpf.preserve.field.info` on its argument, as clang does for `bpf_core_field_exists`, and each `bpf.CoreReadBitfield` with the `bpf` package's read, given the field's struct and its relocated offset, size, signedness, and shifts, as `BPF_CORE_READ_BITFIELD_PROBED` takes them | Collect-all |
| 21 | **core-type-info** | Replace each call an instance of a generic bpf package function such as `CoreTypeExists[T]` makes with `llvm.bpf.preserve.type.info` for `T`'s debug type, as clang does for `bpf_core_type_exists(T)` | Collect-all |
| 22 | **core-sanitize** | Rename `bpfCore` struct types and their members, and the members of the structs nested in them by value, to kernel-style snake_case; give each member of a `bpfCore` integer type the kernel enum the type is named for | None |
| 23 | **force-inline** | Mark `alwaysinline` each function that must be inlined into its callers: one a BPF call cannot express, which returns an aggregate (a Go struct or several values), takes one by value, takes a function, or has more than five parameters; each subprogram that can panic, since only a program can end the program; and each string comparison, as clang compiles C's `memcmp`; fail for one marked `//go:noinline`. A global function is never inlined | Collect-all |
| 24 | **inline-allocators** | Inline each function whose memory outlives its call, such as one that returns `&point{x, y}` or a function literal that uses its variables, into its callers with LLVM's `always-inline`, since BPF has no heap and replace-alloc gives a function's memory only until it returns; fail for one LLVM cannot inline. The CO-RE stages come first, as inlining folds away the address of a struct's first field | Collect-all |
| 25 | **large-values** | Keep each value of more than eight scalars, such as the `[64]byte` that `s := *b` copies, in memory, as clang keeps C's structs: opt would split TinyGo's one LLVM value into its elements, which llc would hold on the stack in eight bytes each. The value is a copy in a variable, or the memory it is read from if the program writes none before its last use; a function takes and returns the address of one. Load and store each `bool` as a byte, as clang does, so opt can hold one of a copied struct in a register. Run before replace-alloc, whose opt passes would split the values too | None |
| 26 | **replace-alloc** | Convert `@runtime.alloc` calls to entry-block `alloca` + `llvm.memset`, with the alignment of the allocation. The passes of a loop share an `alloca`, so a loop that uses an earlier pass's memory after a later one allocates, such as `ps[i] = &point{}`, is first unrolled with LLVM's `loop-unroll`; fail for one without a constant bound | Collect-all |
| 27 | **address-arithmetic** | Rewrite the `uintptr` arithmetic that computes an address, such as a packet's data plus an offset, into getelementptrs from a pointer, and comparisons of addresses into those of pointers, as clang compiles C's pointer arithmetic, so opt keeps each bounds check in the form the verifier learns a packet's size from | None |
| 28 | **data-sections** | Place each variable without a section in `.data`, `.rodata`, or `.bss`, and each `//go:extern` variable a program uses where loaders resolve it, as C's `__kconfig` and `__ksym` do: a `CONFIG_` or `LINUX_` variable in `.kconfig`, with the debug type of its value, and any other in `.ksyms`, as a typeless symbol. Fail for a variable in a section loaders do not read variables from, at its Go line, and for a kconfig variable that is no bool, integer, or byte array | Collect-all |
| 29 | **place-maps** | Place each global whose type is a map's in `.maps`, the only globals the map stages read; fail for a map `//go:section` puts elsewhere and for a variable in `.maps` that is not a map, at its Go line | Collect-all |
| 30 | **export-variables** | Name each variable of package main for its Go name, with global linkage, so a loader can set it by name; fail for a variable whose Go name another symbol has | Collect-all |
| 31 | **map-btf** | Name each map global after its Go variable, failing when two share a name (`@main.events` -> `@events`, `@"example.com/pkg.Counts"` -> `@Counts`); rewrite each `bpf.MapDef`, `Map`, `ProgArray` and `MapOfMaps` global to libbpf's BTF map definition | Collect-all |
| 32 | **string-debug-info** | Drop the debug information of TinyGo's string constants, so they get no BTF variable, as C string literals get none | None |
| 33 | **kernel-structs** | Give each bpf package type that is a kernel struct, such as `BpfSpinLock` or `BpfTimer`, its kernel name in BTF, with struct members pointing at the struct, not its typedef | None |
| 34 | **btf-names** | Name the debug subprogram of each program and global function after its symbol, and make it global, as clang does; name each type, and each variable of another package, as package main's source does, as C names a struct (`main.stat` -> `stat`, `example.com/shared.Event` -> `shared_Event`), with `_` for characters BTF rejects; fail when two variables share a name | Collect-all |
| 35 | **closed-world** | Fail the build at each call to a function without a body that is not a helper, a kfunc, or an LLVM intrinsic, such as a misspelled CO-RE intrinsic or a helper of another `bpf` package, naming it and its Go line; llc would leave it a call loaders look up as a kfunc. Fail it, too, for each variable that holds maps without being one, such as an array of maps, naming it and its Go line | Collect-all |
| 36 | **kfuncs** | Rename `@main.bpfKfuncXxx` declarations and call sites to the kernel kfunc name, one that several packages declare to one declaration, failing with both Go lines if their prototypes differ, without the context parameter TinyGo gives Go functions, and place each in `.ksyms`, as clang does, where llc lists it from its prototype, failing for a declaration without one and when another symbol has the name | Collect-all |
| 37 | **license** | Keep the module's license through `opt`, failing for one that is no text and for two; add a `license` section with `"GPL"` if it has none | Fail-fast |
| 38 | **cleanup** | Remove what the stages left unreferenced, such as the declarations of calls they rewrote, with LLVM's `globaldce` and `strip-dead-prototypes` | None |

### Post-opt stages

`transform.RunPostOpt` runs these on opt's output, `03-optimized.ll`, in place.

| # | Stage | Purpose | Errors |
|---|-------|---------|--------|
| 1 | **inline-remaining** | Mark `alwaysinline` each function opt left a call to that must be inlined, by force-inline's rules, and run the build's opt passes again: a function that calls one that can panic can panic itself once opt inlines that one into it, and the call to a function literal given to another function may appear only once opt inlined the other. After each run, remove what is now inlined everywhere, as cleanup does. Most builds have none, and opt does not run again | Fail-fast |
| 2 | **map-arguments** | Fail the build at each helper that takes a map, such as `bpf_map_lookup_elem`, given a local variable, such as a copy of a map, or a variable outside `.maps`, which the verifier rejects; opt has inlined a map's methods, so the argument is the map the program names | Collect-all |
| 3 | **callbacks** | Pass each helper and kfunc that takes a callback, such as `bpf_loop`, the function and then its closure context, which TinyGo passes the other way around: the variables a function literal captures, on the program's stack, are its `callback_ctx`, and a function that captures none gets null. Fail for a callback that is not a function, for a context off the stack, such as a map value whose method is the callback, and for a timer's or a kfunc's callback that captures variables. A kfunc's callback is the parameter that is a function in its prototype | Collect-all |
| 4 | **relax-atomics** | Give monotonic ordering to atomic adds whose results are unused, so llc emits the non-fetching atomic add that kernels before 5.12 accept | None |
| 5 | **release-iterators** | Destroy the kernel iterators, such as that of a loop over `bpf.For`, that are live where a panic path starts, by a call of their `bpf_iter_<type>_destroy`: the verifier rejects a program that ends with one live. One that is live on only some of the ways to a panic is destroyed on those, in blocks of their own | None |
| 6 | **clamps** | Compile each `min` or `max` that a constant limits, such as `min(n, 64)` or `if n > 64 { n = 64 }`, to inline asm that compares the register that holds the result with the constant, as C's `bpf_clamp_umax` macros do: llc may compare `n` and leave the result in a copy, whose bounds the verifier of Linux 6.6 and older doesn't learn. The comparison `i < min(n, 64)` of a loop is left for llc, which makes it `i < n && i < 64`. Limit the same way each remainder, quotient, and count of bits that an address, an argument, or a loop is computed from, such as `n % 10` in `digits[n%10]`: opt drops Go's check of it, which always passes, and the verifier can't follow the multiplications llc computes it with. Subtract an index such as `63 - n` from 63 in inline asm, since llc would subtract `n` from the address of the array, which the verifier rejects | None |
| 7 | **range-checks** | Compare a value with both ends of a range where opt made that one comparison, such as `n-8 > 56` for `n < 8` or `n > 64`, if a branch depends on it: from opt's, the verifier of Linux 6.12 and older learns the bounds of `n-8` but not of `n` | None |
| 8 | **copies** | Compile each `llvm.memcpy` and `llvm.memmove` to loads that are each stored before the next, of up to 8 bytes as far as the addresses are known to be aligned, since llc loads all or much of a copy before it stores any. A copy between memory that may overlap goes in the direction that reads each byte before it writes there, or through a variable, or, of more than 128 bytes, in the direction that a comparison of the addresses gives. A copy or `llvm.memset` of more than 128 stores, or of a length known only at run time, which llc cannot compile, is a loop. One that ends where an array does, as `copy(buf[n:], s)` may, keeps each address below that end in a way the verifier can check | None |
| 9 | **word-comparisons** | Give each load that is not known to be aligned the alignment its address has, such as 8 bytes for the start of a map's value, and split each branch on a comparison of words that are not aligned, such as those of a packet, into comparisons of parts that are: llc would put each word together from its bytes with shifts, in more than twice the instructions | None |
| 10 | **stack-arrays** | Compile each store narrower than 8 bytes to a local array at an index the program computes, as in `buf[n] = c`, so that the verifier takes it to write all of each 8-byte word it may write any of: before Linux 7.1, a word that such a store may write a part of can no longer be read, by a load or a helper. Add a small index, such as `n&7`, to the array's address with an add, since llc may use an `or`, which no verifier allows on an address | None |
| 11 | **unreachable** | End each panic path the `panics` stage kept with a return of 0 from its program, failing the build if one is left in a subprogram opt did not inline, such as a callback or a global function; replace any other `unreachable` terminator and `@llvm.trap` call, which llc rejects, with a default return | Collect-all |
| 12 | **source-paths** | Name each source file by its directory's import path, as `go build -trimpath` does (`github.com/x/y/bpf/prog.go`, `github.com/x/y@v1.2.3/...` from the module cache, `runtime/...`), so an object holds no path of the machine that built it, and embed the source of each file the line information names in its `DIFile`, from which llc copies each line's text into the object's BTF | None |

Each stage receives a parsed `*ir.Module` and modifies the AST in place.

### Fail loud on partial match

The most-important rule for transform authors: if a pass recognizes *what* a
construct is but cannot parse *how*, return an error rather than silently
skipping. Do not paper over parse failures with `if err != nil { continue }`.
A construct that looks structurally like a helper call, map global, or CO-RE
intrinsic but does not match the expected shape is almost always a
TinyGo-output drift the user needs to know about.

## Design notes

- **Shell out to LLVM.** The pipeline invokes `llvm-link`, `opt`, `llc` as
  subprocesses rather than linking against `libLLVM`. No CGo; the Go binary
  stays portable.
- **AST-based IR rewriting.** `internal/ir` parses LLVM IR into an AST with
  `Raw` fallback fields on every node, guaranteeing round-trip serialization
  (`Serialize(Parse(input)) == input` for unmodified modules). Transforms
  operate on structure, not text.
- **Unknown helpers suggest alternatives.** Levenshtein-based "did you mean?"
  hints on the generated helper table.
- **One tool runner.** Every tool, TinyGo as well as LLVM's, runs
  through `llvm.Run`, in tinybpf's environment with `LC_ALL=C`, so the
  messages hints match are in English, and with the variables its stage sets,
  such as TinyGo's `GOOS` and `GOARCH`, which the command in an error shows.
  Resolved paths are checked against a basename allowlist; shell
  metacharacters in paths are rejected.
- **Content-addressed cache.** Per-stage artifacts in
  `$XDG_CACHE_HOME/tinybpf/v1/`, sharded by two-char hex prefix. BTF
  injection and ELF validation are not cached: BTF augmentation reads the
  host kernel's `vmlinux` BTF, so its result is host-kernel-specific and not
  pure with respect to the cache key inputs; ELF validation runs against the
  object it produces.
- **Inspectable intermediates.** `--keep-temp`, `--tmpdir`, and `--dump-ir`
  preserve every stage output plus a numbered dump after each transform pass.
- **Diagnostics.** Errors say what is wrong in terms of the Go program, at
  its Go line where there is one, such as a Go map, which BPF programs can't
  have. When a tool failed, they add the command and its output, and, where
  one applies, a hint says what to do. An error that IR tinybpf did not
  expect causes says it is a tinybpf bug. Progress messages print only with
  `--verbose`, and warnings start with `warning:`.
