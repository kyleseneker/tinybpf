# Architecture

## Pipeline overview

`tinybpf` transforms TinyGo-emitted LLVM IR into a valid eBPF ELF object through a fixed sequence of stages. Each stage either invokes a standard LLVM binary or performs in-process IR rewriting, failing fast with a structured diagnostic on error.

```mermaid
graph TD
    A[".ll / .bc / .o / .a"] --> B["Normalize<br>expand archives, extract bitcode"]
    B --> C["llvm-link<br>merge into single IR module"]
    C --> D["IR Transform<br>12-pass AST rewrite"]
    D --> E["opt<br>apply optimization pass pipeline"]
    E --> F["llc -march=bpf<br>BPF code generation"]
    F --> G{"--btf and no .BTF?"}
    G -- yes --> H["pahole -J<br>BTF injection"]
    G -- no --> K["kfunc BTF augmentation<br>extern FUNCs + .ksyms"]
    H --> K
    K --> I["ELF validation<br>verify ELF64, EM_BPF, sections, symbols, data relocations, BTF names"]
    I --> J["bpf.o"]
```

### Stage details

| Stage | Input | Output | Cached | Error stage |
|-------|-------|--------|--------|-------------|
| Normalize | `.ll`, `.bc`, `.o`, `.a` | IR/bitcode paths | No | `input-normalization` |
| Link | Normalized IR | `01-linked.ll` | Yes | `llvm-link` |
| Transform | `01-linked.ll` | `02-transformed.ll` | Yes | `transform` |
| Opt | `02-transformed.ll` | `03-optimized.ll` | Yes | `opt` |
| Codegen | `03-optimized.ll` | `04-codegen.o` | Yes | `llc` |
| Finalize + BTF | `04-codegen.o` | `05-final.o` (with optional `.BTF` and kfunc augmentation, without DWARF) | No | `finalize` / `btf` |
| ELF validate | `05-final.o` | output ELF, renamed into place | No | `elf-validate` |

After opt, the transform's post-opt stages (`transform.RunPostOpt`: map-arguments,
relax-atomics, unreachable, source-paths) rewrite `03-optimized.ll` in place,
with `--dump-ir` snapshots numbered after the pre-opt stages': they
fail the build at each helper that takes a map, such as `bpf_map_lookup_elem`,
given a local variable, such as a copy of a map, or a variable outside `.maps`,
which the verifier rejects, now that opt has inlined a map's methods so the
argument is the map the program names; they give monotonic ordering to atomic adds whose results are unused, so llc emits
the non-fetching atomic add that kernels before 5.12 accept; they end each
panic path that the `panics` pass kept with a return of 0 from its program,
failing the build if one is left in a subprogram opt did not inline; and they
replace any other `unreachable` terminator and `@llvm.trap` call, which llc
rejects, with a default return. Last, they name each source file by its
directory's import path, as `go build -trimpath` does
(`github.com/x/y/bpf/prog.go`, `github.com/x/y@v1.2.3/...` from the module
cache, `runtime/...`), so an object holds no path of the machine that built it,
and embed the source of each file the line information names in its `DIFile`,
from which llc copies each line's text into the object's BTF
(`internal/transform/pass_source_paths.go`). The opt cache holds opt's output
from before these passes, so they run on every build, and llc's cache key holds
the source it reads.

Finalize copies the codegen object to `05-final.o` in the work directory,
edits its BTF in place, validates it, and removes its DWARF: cilium/ebpf's `LoadCollectionSpec`,
which generated loaders load objects with, must read it and give every program a type, and `elfcheck` adds
the kernel's BTF name rules and rejects variables holding addresses, naming each at its Go line from the DWARF. Only an
object that passes is
written beside the output path and renamed over it, so a failed or interrupted
build leaves the output path as it was (`internal/pipeline/pipeline.go`'s
`finalizeOutput`). There is no separate Finalize stage between codegen and BTF.

`llc` already emits `.BTF` and `.BTF.ext` from the IR's debug info, including
the `.maps` `DATASEC` that libbpf reads map definitions from. `--btf` runs
`pahole -J` only when that section is missing, because pahole would replace
it with DWARF-derived BTF that lacks the `DATASEC`.

kfunc augmentation always runs: `tinybpf` scans the ELF for undefined function
symbols (kfunc externs), adds an extern `FUNC` for each, copied from the
kernel's `vmlinux` BTF, and lists them in a `.ksyms` `DATASEC`. TinyGo emits no
debug info for extern-only declarations, so without this step libbpf and
cilium/ebpf cannot resolve the kfunc. It appends these types and their names
after the section's own, which keeps the type IDs and string offsets that
`.BTF.ext`, the object's function and line information, refers to. The kernel
BTF is read from `/sys/kernel/btf/vmlinux`; on hosts where it is unavailable
(e.g. macOS), the step prints a warning and is skipped. See
`internal/pipeline/btf.go` and `internal/pipeline/btf_append.go`.

Last, finalize removes the object's DWARF sections with their relocations and
symbols. DWARF is most of an object llc writes, and loaders ignore it: the BTF
holds what they use of it, the types and the line information, which names
each line's source file and holds its text, so the verifier's log and
`llvm-objdump -S` show Go lines without the source. `pahole -J` reads the
DWARF, so this comes after it. tinybpf rewrites the ELF itself, as it replaces
`.BTF` for kfuncs (`internal/pipeline/elf_rewrite.go`), so neither needs
`llvm-objcopy`.

### Cache keys

Each cached stage computes a SHA-256 key from its inputs and tool configuration. A stage first removes its output, which a reused `--tmpdir` may hold from another build, and stores it only when the stage succeeds. A cancelled or timed-out tool gets SIGTERM, which lets it remove the output it was writing, and is killed five seconds later.

Every key holds the stage's input files' contents, the `--version` output of `llvm-link`, `opt`, and `llc`, and tinybpf's identity. That identity is the tinybpf module's version and checksum from the build info when it has them, as builds from the module cache do, whether `go install` of a version or a program that depends on tinybpf. Otherwise, as in a build from a working tree, whose edits the build info can't tell apart, it is a digest of the running executable. A stage that runs a tool also holds the tool's path and every argument, with the paths of its inputs and of the work directory replaced by placeholders, so a change to any flag misses.

| Stage | Key also holds |
|-------|---------------|
| Link | `llvm-link` path and arguments |
| Transform | programs + sorted sections |
| Opt | `opt` path and arguments: the pass pipeline, the profile's flags, custom passes |
| Codegen | `llc` path and arguments, including `-mcpu` |

Cache is stored under `$XDG_CACHE_HOME/tinybpf/v1/` in two-character hex shard directories.

## IR transformation pipeline

TinyGo emits valid LLVM IR, but it targets the host architecture and carries Go runtime artifacts that the BPF verifier would reject. The 20 stages before opt bridge this gap, including automatic CO-RE (Compile Once -- Run Everywhere) support for `bpfCore`-prefixed struct types.

```mermaid
graph LR
    A["module-rewrite"] --> S["struct-ops"]
    S --> R["prog-arrays"]
    R --> N["initializers"]
    N --> B["extract-programs"]
    B --> U["unsupported"]
    U --> P["panics"]
    P --> I["force-inline"]
    I --> C["replace-alloc"]
    C --> D["rewrite-helpers"]
    D --> E["core"]
    E --> X["address-arithmetic"]
    X --> F["sections"]
    F --> G["map-btf"]
    G --> Q["string-debug-info"]
    Q --> FB["func-btf"]
    FB --> K["kernel-structs"]
    K --> BN["btf-names"]
    BN --> W["closed-world"]
    W --> H["finalize"]
```

| Pass | Name | Sub-stages | Purpose | Error behavior |
|------|------|------------|---------|----------------|
| 1 | **module-rewrite** | retarget, strip-attributes, system-scope-atomics, lower-atomic-loads-stores | Replace `target datalayout` and `target triple` with BPF values, failing for a module built for a target that is not 64-bit little-endian, and record the triple's architecture in the object's `.comment` section, for `generate` to constrain an embedding loader to it; remove host-specific function attributes (`target-cpu`, `target-features`, `allockind`, `uwtable`, etc.); remove the single-thread sync scope TinyGo gives atomics, since a BPF program runs on every CPU at once; turn atomic loads and stores into volatile ones, which llc compiles at every CPU version | Fail-fast |
| 2 | **struct-ops** | | Place each variable passed to `bpf.StructOps` in `.struct_ops.link`, point its debug type at its struct, and remove the calls; turn each function member into a pointer to the function, and the function into a `struct_ops/<name>` program | Collect-all |
| 3 | **prog-arrays** | | Make each function a `bpf.ProgArray` holds a program, and point the array that backs its `Programs` at each program, which map-btf emits as the map's values | Collect-all |
| 4 | **initializers** | | Fail the build when `runtime.initAll` still runs package initializers, which TinyGo leaves there when it cannot compute a package's variables at build time, naming each variable they set and its Go line; extract-programs would remove them, and the variables would read zero | Collect-all |
| 5 | **extract-programs** | | Keep only user program functions and their dependencies; discard TinyGo runtime (debug metadata preserved for BTF); an object of struct_ops maps alone needs no program | Fail-fast |
| 6 | **unsupported** | | Fail the build at each use of a Go construct BPF programs cannot have, such as a Go map, `append`, `defer`, a string comparison or conversion, a channel, or an interface, naming the construct and its Go line; a use inside a library function, such as `fmt.Sprintf`, is reported at the program's call to it. TinyGo compiles these to calls to runtime functions that extract-programs removes, or to type descriptors | Collect-all |
| 7 | **panics** | | Rewrite each panic path, such as an explicit `panic`, a failed bounds or nil check, or a division by zero, to call an opaque noreturn function, so opt keeps the check that leads to it; mark `alwaysinline` each subprogram that can panic. After opt, each panic path returns 0 from its program | Collect-all |
| 8 | **force-inline** | | Mark `alwaysinline` each function a BPF call cannot express: one that returns an aggregate (a Go struct or several values), takes one by value, or has more than five parameters | Collect-all |
| 9 | **replace-alloc** | | Convert `@runtime.alloc` calls to entry-block `alloca` + `llvm.memset`, with the alignment of the allocation | Collect-all |
| 10 | **rewrite-helpers** | | Convert mangled `@main.bpfXxx(args, ptr undef)` calls to `inttoptr (i64 ID to ptr)(args)` | Collect-all |
| 11 | **core** | rewrite-core-access, rewrite-core-exists, sanitize-core-fields | Replace getelementptr on `bpfCore` structs with preserve intrinsics; rewrite field/type existence calls; convert CamelCase metadata field names to snake_case. Activates only on types prefixed `bpfCore`; no-op otherwise. | Collect-all |
| 12 | **address-arithmetic** | | Rewrite the `uintptr` arithmetic that computes an address, such as a packet's data plus an offset, into getelementptrs from a pointer, and comparisons of addresses into those of pointers, as clang compiles C's pointer arithmetic, so opt keeps each bounds check in the form the verifier learns a packet's size from | Never fails |
| 13 | **sections** | assign-data-sections, place-maps, assign-program-sections | Place user-defined globals into `.data`/`.rodata`/`.bss`; place each global whose type is a map's in `.maps`, the only globals the map passes read; apply BPF section attributes to functions; promote `internal` linkage to global. A program without a section, a section for a function the module lacks, a variable in a section loaders do not read variables from, an extern variable, a map `//go:section` puts elsewhere, and a variable in `.maps` that is not a map are errors, naming the variable's Go line | Collect-all |
| 14 | **map-btf** | strip-map-prefix, rewrite-map-btf | Name each map global after its Go variable, failing when two share a name (`@main.events` -> `@events`, `@"example.com/pkg.Counts"` -> `@Counts`); rewrite each `bpf.MapDef`, `Map`, `ProgArray` and `MapOfMaps` global to libbpf's BTF map definition | Collect-all |
| 15 | **string-debug-info** | | Drop the debug information of TinyGo's string constants, so they get no BTF variable, as C string literals get none | None |
| 16 | **func-btf** | | Add each function's return type to its debug signature, which TinyGo leaves out, and name each program's after its symbol | None |
| 17 | **kernel-structs** | | Give each bpf package type that is a kernel struct, such as `BpfSpinLock`, its kernel name in BTF, with struct members pointing at the struct, not its typedef | None |
| 18 | **btf-names** | | Name each type as package main's source does, as C names a struct (`main.stat` -> `stat`, `example.com/shared.Event` -> `shared_Event`), with `_` for characters BTF rejects | None |
| 19 | **closed-world** | | Fail the build at each call to a function without a body that is not a helper, a kfunc, or an LLVM intrinsic, such as a misspelled CO-RE intrinsic or a helper of another `bpf` package, naming it and its Go line; llc would leave it a call loaders look up as a kfunc. Fail it, too, for each variable that holds maps without being one, such as an array of maps, naming it and its Go line | Collect-all |
| 20 | **finalize** | strip-kfunc-prefix, add-license, cleanup | Rename `@main.bpfKfuncXxx` declarations and call sites to the kernel kfunc name, without the context parameter TinyGo gives Go functions (`stripKfuncPrefixModule`); inject `license` section with `"GPL"` if not present; remove orphaned declares, unreferenced globals, and stale attribute groups | Fail-fast |

**Error behavior** falls into two camps that match the structural-vs-item-level
split. Item-level passes (`struct-ops`, `prog-arrays`, `initializers`, `unsupported`, `panics`, `force-inline`, `replace-alloc`,
`rewrite-helpers`, `core`, `sections`, `map-btf`, `closed-world`) are **collect-all**: they accumulate every problem in one
traversal and return them together, so the user sees every error at once.
Structural passes (`module-rewrite`, `extract-programs`,
`finalize`) are **fail-fast**: they stop on the first failure because their
errors cascade and a follow-on pass cannot make progress against a partly
rewritten module. `string-debug-info`, `func-btf`, `kernel-structs`, and `btf-names` have no errors.

Each pass receives a parsed `*ir.Module` and modifies the AST in place.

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
- **Subprocess sanitization.** Every tool invocation passes through
  `llvm.Run`, which sets `LC_ALL=C`, `TZ=UTC`, and forwards only
  `PATH`/`HOME`/`TMPDIR`. Resolved paths are checked against a basename
  allowlist; shell metacharacters in paths are rejected.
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
