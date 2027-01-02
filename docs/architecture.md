# Architecture

Both [`tinybpf build`](cli-reference.md#build) and [`tinybpf link`](cli-reference.md#link) produce
a relocatable BPF ELF object. The compiler's work ends with offline validation. [Loader generation](cli-reference.md#generate)
is a separate command. CO-RE relocation, kernel verification, and attachment happen later on Linux.

## Pipeline Overview

```mermaid
graph TD
    P["Go package"] --> Q["TinyGo<br>Linux target, unoptimized IR"]
    Q --> R["Go source<br>directives, kfunc prototypes, field reads"]
    A[".ll / .bc / .o / .a"] --> B["Normalize<br>expand archives, extract bitcode"]
    R --> C["llvm-link<br>merge modules"]
    B --> C
    C --> D["Pre-opt stages<br>rewrite Go constructs for BPF"]
    D --> E["opt<br>run the chosen LLVM passes"]
    E --> F["Post-opt stages<br>rewrite optimized instructions"]
    F --> G["llc -march=bpf<br>emit instructions and BTF"]
    G --> H["Finalize<br>strip DWARF and validate ELF"]
    H --> I["Publish BPF object"]
```

### Stage Details

The [pipeline](https://github.com/kyleseneker/tinybpf/blob/main/internal/pipeline/pipeline.go)
checks the settings and resolves the tools first. A package build starts at Compile. A build from IR starts
at Normalize. Both continue at Link.

| Stage | Output | Cached | Diagnostic Stage |
|-------|--------|--------|------------------|
| Compile | `00-compiled.ll` | No | `tinygo-compile` |
| Normalize | One or more IR or bitcode files | No | `input-normalization` |
| Link | `01-linked.ll` | Yes | `llvm-link` |
| Pre-opt transformations | `02-transformed.ll` | Unless dumping IR | `transform` |
| Optimize | `03-optimized.ll` | Yes | `opt` |
| Post-opt transformations | `03-optimized.ll`, rewritten in place | No | `opt` |
| Code generation | `04-codegen.o` | Yes | `llc` |
| Finalize | `05-final.o` without DWARF | No | `finalize` |
| Validate and publish | Configured output, default `bpf.o` | No | `elf-validate` or `finalize` |

### What Go Source Adds

TinyGo targets Linux on the chosen CPU architecture. The flags `-gc=none -scheduler=none -panic=trap -opt=0`
omit the GC and scheduler, turn panics into traps, and preserve field accesses for relocation.

The [Go source reader](https://github.com/kyleseneker/tinybpf/tree/main/internal/gosrc) uses
`go/packages` with TinyGo's GOROOT and build tags. The build uses this information before linking to do
three things that would be unreliable from IR alone.

- Check directives TinyGo can ignore, including `//go:section` inside a grouped declaration. Preserve an
  explicit [license](writing-go-for-ebpf.md#program-license) even if no program reads the variable.
- Supply [kfunc prototypes](https://github.com/kyleseneker/tinybpf/blob/main/internal/transform/kfunc_prototype.go)
  from declarations without bodies. An IR input must already carry the prototypes.
- Record [field reads](https://github.com/kyleseneker/tinybpf/blob/main/internal/transform/field_reads.go)
  through pointers. Two structs can have the same memory layout. The Go type tells `core-access` whether
  `(*bpfCoreTaskStruct)(p).Tgid` needs a relocation.

### What the Loader Reads

`llc` builds `.BTF` and `.BTF.ext` from debug metadata. The object describes the definitions in `.maps`,
extern kfuncs in `.ksyms`, CO-RE relocations, and source lines. The loader matches kernel types and kfuncs
to the target's BTF at load time. The compiler never needs the build host's kernel BTF.

[Finalization](https://github.com/kyleseneker/tinybpf/blob/main/internal/object/rewrite.go) removes DWARF
sections and their relocations and symbols. The original object remains available for diagnostics, for example
to identify a Go variable holding an address. After [offline validation](cli-reference.md#verify), tinybpf
writes a file beside the destination and renames it into place. A failed build can leave an **older** object
at the requested output path.

### Cache Keys

Cached stages use a SHA-256 key over the stage name, input contents, LLVM versions, tinybpf identity, and
stage-specific settings. For a released module the identity includes its version and checksum when available.
For a local build it comes from the executable, so local edits that change the binary invalidate entries.

| Stage | Additional Inputs |
|-------|-------------------|
| Link | `llvm-link` path and arguments |
| Pre-opt transformations | Program names, section mappings, and the program type |
| Optimize | `opt` path, passes, and flags |
| Code generation | `llc` path and arguments including `-mcpu` |

Input and work directory paths in tool arguments use placeholders. Only successful stages populate the cache.
Each entry starts with the SHA-256 of its contents. A build runs the stage again if they don't match.
The optimization cache contains LLVM's output before the post-opt stages. Those stages always run, so the
input to `llc` includes the current source text for line information.

The cache lives in `$XDG_CACHE_HOME/tinybpf/v1` or `~/.cache/tinybpf/v1`. Builds mark hits as used
and evict entries unused for 30 days. With neither `XDG_CACHE_HOME` nor `HOME` set, builds run without a cache.
Use `--cache=false` to bypass it or [`clean-cache`](cli-reference.md#clean-cache) to remove it.

## IR Transformation Pipeline

Each stage edits a parsed `*ir.Module`. [stages.go](https://github.com/kyleseneker/tinybpf/blob/main/internal/transform/stages.go)
defines the order. [Tests](https://github.com/kyleseneker/tinybpf/blob/main/internal/transform/stages_test.go)
compare these tables to that list. Stage names map to `pass_<name>.go` with hyphens converted to underscores.

A **collect-all** stage reports independent problems together. A **fail-fast** stage stops when an error leaves
the module partially rewritten. **None** means the stage itself returns no error.

### Pre-opt Stages

`transform.Run` runs these on `01-linked.ll`, writing `02-transformed.ll`.

| # | Stage | Purpose | Errors |
|---|-------|---------|--------|
| 1 | **module-rewrite** | Check for 64-bit little-endian input. Record the source architecture in `.comment`, switch to the BPF data layout and triple, strip target-specific attributes, and forbid jump tables. | Fail-fast |
| 2 | **atomics** | Remove TinyGo's single-thread scope. Lower atomic loads and stores to volatile accesses. | None |
| 3 | **func-btf** | Restore missing return types and parameter names in function debug signatures before struct_ops processing. | None |
| 4 | **struct-ops** | Move `bpf.StructOps` declarations to `.struct_ops.link` and turn function members into programs in `struct_ops/` or `struct_ops.s/` sections. | Collect-all |
| 5 | **prog-arrays** | Promote `bpf.ProgArray` targets to programs and preserve the slot references for map BTF. | Collect-all |
| 6 | **initializers** | Report initialization of package `main` left in `runtime.initAll` before dead-code elimination can silently discard it. Record the other packages' variables that it sets, or may set, for `unsupported`. | Collect-all |
| 7 | **core-enum-value** | Create enum debug types and `llvm.bpf.preserve.enum.value` intrinsics for named CO-RE enum checks. | Collect-all |
| 8 | **ksym-exists** | Make optional symbols weak and replace `KsymExists` with a non-null address check. Reject kconfig variables here. | Collect-all |
| 9 | **inline-asm** | Lower `CanLoop` to `may_goto` and `BarrierVar` to an inline assembly barrier on an integer or pointer. | Collect-all |
| 10 | **extract-programs** | Validate entry points and sections. Keep reachable code, maps, and exported variables with `internalize` and `globaldce`. Place other functions in `.text`. | Fail-fast |
| 11 | **program-arguments** | Replace typed arguments with reads from context slots, registers, or the saved syscall registers for the target architecture. | Collect-all |
| 12 | **global-functions** | Describe global and `freplace` function parameters in BTF, adding context and trusted-pointer tags where required. | Collect-all |
| 13 | **array-comparisons** | Replace `runtime.memequal` with word comparisons that stop on the first difference. Use a loop above 128 bytes. | None |
| 14 | **string-conversions** | Reuse read-only bytes for short-lived strings and lower constant-length conversions that need a copy to allocation and copy operations. | None |
| 15 | **slice-lengths** | Mark length and capacity subtractions after bounds checks as non-wrapping so later passes can infer copy limits. | None |
| 16 | **unsupported** | Report unsupported runtime operations, and uses of variables that only startup code sets, at the source line, including calls through library code. | Collect-all |
| 17 | **panics** | Preserve panic paths across optimization using an opaque non-returning call. The post-opt `unreachable` stage handles their exits. | None |
| 18 | **rewrite-helpers** | Replace helper declarations at call sites with calls through numeric BPF helper IDs and drop the hidden Go context. | Collect-all |
| 19 | **core-access** | Preserve accesses through pointers to `bpfCore` structs to their fields, nested members, and elements of arrays of structs. Reject reads through Go-owned copies. | Collect-all |
| 20 | **core-field-info** | Lower field checks and bitfield reads using relocations for offset, size, signedness, and shifts. | Collect-all |
| 21 | **core-type-info** | Lower generic type queries such as `CoreTypeExists[T]` to `llvm.bpf.preserve.type.info` for the debug type of `T`. | Collect-all |
| 22 | **core-sanitize** | Rename kernel structs and their members to snake case and associate typed integer fields with kernel enums. | None |
| 23 | **force-inline** | Mark calls the BPF ABI cannot express, programs that other functions call, panic-capable functions, and string comparisons for inlining. | Collect-all |
| 24 | **inline-allocators** | Inline functions whose storage outlives the call, after CO-RE has captured field accesses that inlining could erase. | Collect-all |
| 25 | **large-values** | Keep aggregates of more than eight scalars in memory to avoid expanding them into stack slots for individual elements. | None |
| 26 | **replace-alloc** | Replace `runtime.alloc` with aligned, zeroed stack storage. Unroll bounded loops that keep allocations across iterations. | Collect-all |
| 27 | **address-arithmetic** | Preserve the pointer origin in address arithmetic and comparisons so the verifier can recognize packet bounds. | None |
| 28 | **context-fields** | Keep each access to a field of a program's context an instruction with a constant offset, as the verifier requires. | None |
| 29 | **data-sections** | Place globals in data sections. Route kernel configuration and symbol declarations to `.kconfig` and `.ksyms`. | Collect-all |
| 30 | **place-maps** | Collect maps in `.maps` and reject conflicting section directives. Reject containers that hold undeclared maps. | Collect-all |
| 31 | **export-variables** | Export package `main` variables under their Go names and check for symbol collisions. | Collect-all |
| 32 | **map-btf** | Emit libbpf map definitions for `MapDef`, `Map`, `ProgArray`, and `MapOfMaps`. Reject duplicate map names. | Collect-all |
| 33 | **string-debug-info** | Omit BTF variables for string literals by stripping their debug declarations. | None |
| 34 | **kernel-structs** | Give kernel-defined types such as `BpfSpinLock` and `BpfTimer` their kernel names and struct references. Tag the pointer in each `Kptr`. | Collect-all |
| 35 | **btf-names** | Normalize symbol and type names for BTF, set global function linkage, and reject variable name collisions. | Collect-all |
| 36 | **closed-world** | Reject uses of functions without a body other than the known helpers, kfuncs, and intrinsics, and helpers used as function values. | Collect-all |
| 37 | **kfuncs** | Merge matching declarations, report conflicting prototypes, remove Go context arguments, and emit kernel-named externs in `.ksyms`. | Collect-all |
| 38 | **license** | Preserve a single text license through optimization. Supply `GPL` if none is declared. | Fail-fast |
| 39 | **cleanup** | Run `globaldce` and `strip-dead-prototypes` to discard unused definitions and declarations. | None |

### Post-opt Stages

`transform.RunPostOpt` runs these on opt's output, `03-optimized.ll`, in place.

| # | Stage | Purpose | Errors |
|---|-------|---------|--------|
| 1 | **inline-remaining** | Repeat required inlining and cleanup if optimization exposed calls that cannot remain in BPF. | Fail-fast |
| 2 | **context-marks** | Remove the marks of context-fields that optimization left. | None |
| 3 | **map-arguments** | Check that helpers receive the expected map references after inlining map methods. | Collect-all |
| 4 | **loaded-pointers** | Reject accesses through a pointer read from a variable, a map, or a computed element of a local array, where the verifier does not follow pointers. | Collect-all |
| 5 | **callbacks** | Convert Go closures to kernel callback arguments. Validate capture storage and reject captures where the callback can outlive the stack. | Collect-all |
| 6 | **relax-atomics** | Use monotonic ordering for unused atomic add results so `llc` can emit non-fetching adds on older kernels. | None |
| 7 | **release-iterators** | Destroy live kernel iterators on each path to a panic before the program returns. | None |
| 8 | **clamps** | Preserve limits from `min` and `max` on the result register for verifiers that cannot propagate the bound through a copy. | None |
| 9 | **range-checks** | Restore lower and upper comparisons after LLVM combines them, and compare 8- and 16-bit values in the register the program uses, so the verifier learns the bounds on the original value. Compute an address after the check of its index when LLVM moved it ahead, as out of a loop. | None |
| 10 | **copies** | Lower copies and fills to aligned loads and stores or loops, preserving overlap semantics and limiting stack use. | None |
| 11 | **word-comparisons** | Infer load alignment and split unaligned comparisons into smaller aligned parts that can short-circuit. | None |
| 12 | **stack-arrays** | Rewrite narrow stores at variable stack indices so the verifier can track which words are initialized. | None |
| 13 | **wide-products** | Compute products wider than 64 bits, and overflow checks of 64-bit products, from 64-bit products. BPF has no wider ones. | None |
| 14 | **unreachable** | Return zero on a panic and reject panic paths left in non-inlined subprograms. Replace remaining traps and unreachable terminators. | Collect-all |
| 15 | **source-paths** | Normalize source paths to import paths and embed source text in `DIFile` for BTF line information. | None |

### Fail Loud on Partial Match

A stage can skip unrelated instructions. Once it recognizes a helper call, map definition, or CO-RE intrinsic,
it must either handle the construct or report an error. Returning to the loop after a parse error risks
silently changing the program when TinyGo changes its output.

## Design Notes

- [`internal/ir`](https://github.com/kyleseneker/tinybpf/tree/main/internal/ir) parses LLVM text into a
  structured module. The serializer writes instructions from their fields. `FuzzParse` checks that the
  serialized module can be parsed and serialized again with stable output. Formatting may differ from the input.
- [`llvm.Run`](https://github.com/kyleseneker/tinybpf/blob/main/internal/llvm/runner.go) invokes executables
  directly. It checks tool names, sets `LC_ALL=C` for diagnostics, and applies per-command timeouts.
  Cancellation sends SIGTERM and allows five seconds for cleanup before killing the process.
- Diagnostics carry a stage, a source location when available, and the failing command and output for tool
  errors. Unknown helper names can include suggestions. `--verbose` shows commands and cache activity.

### Inspecting a Build

In the [tutorial](tutorial.md) project, use a new directory to keep the stage outputs.

```bash
go tool tinybpf build --dump-ir --tmpdir ./debug ./bpf
ls debug/dump-ir
llvm-objdump -d -S --no-show-raw-insn debug/05-final.o
```

Snapshots are numbered continuously across both tables. Compare adjacent files to see the first rewrite
that affects a value. For example, inspect `01-module-rewrite.ll` and `02-atomics.ll` to see how an atomic
increment changes. Compare `02-transformed.ll` with `03-optimized.ll` for the combined effect of LLVM and
the post-opt stages. See [Project Layout](project-layout.md) for the source and tests behind each step.
