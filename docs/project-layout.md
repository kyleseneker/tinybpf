# Project Layout

Package map for contributors working on `tinybpf` internals.

## Public API

```
tinybpf.go                 Request, Result, Toolchain types — the public SDK surface
build.go                   Build() entrypoint — validates, compiles, and orchestrates the pipeline
```

Import as:

```go
import "github.com/kyleseneker/tinybpf"
```

## Supporting public packages

```
bpf/                       For BPF programs: helpers, map definitions, register layouts (bpf_helpers.h + bpf_tracing.h)
  helpers.go               Helper declarations, generated from the kernel's bpf.h (TinyGo builds)
  helpers_stub.go          The same declarations with panicking bodies (standard Go, for vet and gopls)
  maptypes.go              Map type constants, generated from enum bpf_map_type
  mapdef.go                MapDef and the flag and action constants
  printk.go                Printk, the bpf_printk equivalent
  ptregs_<arch>.go         PtRegs for amd64 and arm64, with C and Go argument accessors
  syscall.go               PtRegs.SyscallParm1-5, a system call's arguments in a syscall kprobe (bpf_tracing.h's BPF_KSYSCALL)
  endian*.go               Htons, Ntohs, Htonl, and Ntohl (bpf_endian.h)
  structops.go             StructOps, which declares a struct_ops map (C's SEC(".struct_ops.link"))
  core.go                  CoreTypeExists[T], bpf_core_type_exists
  spinlock.go              BpfSpinLock, struct bpf_spin_lock, with Lock and Unlock
  *_stub.go                Panicking bodies for standard Go builds (vet, gopls, and tests)

config/                    Project config loading (tinybpf.json), validation, and merge
  config.go                Config struct, file parsing, field defaults
  convert.go               Config-to-Request conversion, tool resolution

diag/                      Structured error types with stage context, hints, and snippets

elfcheck/                  Post-link ELF validation (class, machine, variables holding addresses, BTF names, cilium/ebpf's reading)
```

## CLI

```
cmd/tinybpf/               CLI entrypoint (main package)
internal/
  cli/                     Flag parsing, subcommand dispatch, config/CLI merge
```

## Internal implementation

Everything below `internal/` is hidden from external consumers.

### Core pipeline

```
internal/
  pipeline/                Orchestration: normalize -> link -> transform -> opt -> codegen -> BTF -> validate
    pipeline.go            Stage sequencing, caching, verbose logging, BTF injection
    normalize.go           Input normalization (.a expansion, .o bitcode extraction)
    progtype.go            BPF program type validation and section name mapping
    btf.go                 Kfunc BTF augmentation (resolves kfunc externs against kernel vmlinux BTF)
    btf_append.go          Appends the kfuncs' BTF to the object's, keeping the IDs and offsets .BTF.ext refers to
    elf_rewrite.go         Removes and replaces ELF sections, renumbering the rest: DWARF stripping, kfunc .BTF
    abort_scrub.go         Post-opt passes on the optimized IR: TinyGo abort and trap paths, unused atomic adds
    pipelinetest/          The IR fixtures built into objects, for the tests of packages that read objects
```

### IR processing

```
internal/
  ir/                      LLVM IR parser, AST, and serializer
    ast.go                 AST node types (Module, Function, Global, BasicBlock, etc.)
    parse.go               Parses LLVM IR text into *ir.Module AST
    parse_inst.go          Instruction-level parsing
    parse_meta.go          Metadata and attribute parsing
    serialize.go           Serializes AST back to IR text (round-trip safe)
    testdata/              IR fixture files for parser/serializer tests

  transform/               TinyGo IR -> BPF IR rewriting (16 passes)
    transform.go           Run, which parses the IR, runs the passes, and writes the result
    stages.go              Pass registration and sequencing
    pass_module_rewrite.go BPF target retarget and attribute stripping
    pass_atomics.go        Atomics: system scope, loads and stores lowered to volatile, unused adds relaxed (post-opt)
    pass_struct_ops.go     struct_ops maps and the Go functions in them, which become struct_ops programs
    pass_prog_arrays.go    bpf.ProgArray's functions, which become programs, and the pointers to them its map holds
    pass_initializers.go   Package variables TinyGo left to initializers at run time, reported at their Go lines
    pass_extract_programs.go Program filtering and runtime removal
    pass_unsupported.go    Go constructs BPF programs can't have, such as maps and defer, reported at their Go lines
    pass_panics.go         Panic paths: kept as calls opt can't delete, then ended with a return of 0 after opt
    pass_force_inline.go   Inlining of functions a BPF call can't express (aggregate return or parameter, >5 parameters)
    pass_replace_alloc.go  malloc -> alloca + memset rewrite
    pass_rewrite_helpers.go BPF helper inttoptr injection
    pass_core.go           CO-RE pass entry point and shared helpers
    pass_core_access.go    CO-RE struct field access rewrite (preserve.struct.access.index)
    pass_core_exists.go    CO-RE field existence intrinsic rewrite
    pass_core_type_info.go CO-RE type relocations for bpf.CoreTypeExists[T], from the instance's type argument
    pass_core_sanitize.go  CO-RE BTF field-name CamelCase -> snake_case sanitization
    pass_address_arithmetic.go uintptr address arithmetic, such as packet bounds checks, rewritten as pointer arithmetic
    pass_sections.go       ELF section assignment
    pass_map_btf.go        Map naming after Go variables, BTF encoding, name sanitization
    pass_map_btf_values.go BTF definitions of prog arrays and maps of maps, with the programs and maps they hold
    pass_closed_world.go   Calls of functions without bodies, and variables holding maps, that nothing else claimed
    pass_func_btf.go       Function signatures in BTF: return types, and program names
    pass_kernel_structs.go Kernel structs of the bpf package, such as bpf_spin_lock, named as the verifier finds them in BTF
    pass_finalize.go       License injection, dead code removal, cleanup
    pass_source_paths.go   Source files named by import path, as -trimpath does, with their source embedded for BTF
    pass_map_arguments.go  Helpers given something other than a map, such as a copy of one, checked after opt
    helpers.go             BPF helper name-to-ID mapping
    bpfhelpers_gen.go      Generated helper table (from kernel bpf.h)
    gen.go                 Generates bpfhelpers_gen.go and the bpf package's helpers and map types from bpf.h
    suggest.go             Fuzzy-match suggestions for unknown helper names
    irutil.go              IR utility functions shared across passes
    irlayout.go            Sizes, alignments, and field offsets of IR types under the BPF datalayout
```

### LLVM tooling

```
internal/
  llvm/                    Tool discovery, optimization profiles, process execution
    runner.go              Tool resolution, binary validation, environment sanitization, exec with timeout
    passes.go              Named optimization profiles and custom pass validation
```

### Other internal packages

```
internal/
  cache/                   Content-addressed build cache for pipeline artifacts
  codegen/                 Go loader code generation from BPF ELF objects (tinybpf generate)
  doctor/                  Toolchain diagnostic subcommand (tool discovery, version checks)
  scaffold/                Project scaffolding (tinybpf init)
  testutil/                Test helpers (fake LLVM tools, sample IR fixtures)
```

## Examples

```
examples/
  minimal/                 Port of libbpf-bootstrap's minimal: write() tracepoint + loader-set variable + bpf_printk
  kprobe/                  Port of libbpf-bootstrap's kprobe: kprobe/kretprobe pair + per-arch pt_regs + bpf_printk
  uprobe/                  Port of libbpf-bootstrap's uprobe: uprobes on Go functions + Go register ABI + return-instruction probes
  fentry/                  Port of libbpf-bootstrap's fentry: fentry/fexit pair + typed BTF arguments + direct CO-RE reads
  attach-types/            Port of learning-ebpf's chapter 7 hello: one exec through ksyscall, kprobe, fentry, tp, tp_btf, raw_tp
  bootstrap/               Port of libbpf-bootstrap's bootstrap: sched tracepoints + ring buffer + CO-RE
  execsnoop/               Port of libbpf-tools execsnoop: tracepoint pair + per-pid hash map + perf output
  sched_ext/               Port of cilium/ebpf's sched_ext: struct_ops map with the kernel's default operations
  sched_ext_counter/       sched_ext scheduler with a Go running operation: struct_ops program + CO-RE + atomic counts
  lsm/                     Port of libbpf-bootstrap's lsm: deny bpf() + per-kernel program selection with LoadWith
  profile/                 Port of libbpf-bootstrap's profile: perf_event sampling + bpf_get_stack + symbolization
  off_cpu/                 Port of perf's off_cpu: tp_btf sched_switch + task local storage + CO-RE flavors + perf output
  cgroup_skb/              Port of cilium/ebpf's cgroup_skb: cgroup egress hook through a BPF link + array map + atomic count
  xdp/                     Port of cilium/ebpf's xdp: XDP through a BPF link + LRU hash map + atomic counts
  sockfilter/              Port of libbpf-bootstrap's sockfilter: socket filter on a raw packet socket + ring buffer
  tc/                      Port of libbpf-bootstrap's tc: clsact + cls_bpf attach + direct packet access
  flows/                   Port of OBI's network flow monitor: TC ingress/egress + spin lock in a map value + ring buffer
  rdns/                    Port of OBI's reverse DNS tracker: XDP + tail call through a program array + ring buffer
  kfunc-task/              Fentry + BTF-resolved kfunc calls (bpf_task_from_pid)
```

Examples are unified under a Go workspace (`go.work`) for IDE navigation and cross-module refactoring. Each example retains its own `go.mod` for independent dependency management. Build any example with `make example NAME=<name>`.

## Scripts

```
scripts/
  setup.sh                 Install all development dependencies (macOS + Linux)
  create-vm.sh             Create and boot an Ubuntu 24.04 QEMU VM for testing
  e2e.sh                   End-to-end validation (TinyGo -> pipeline -> verifier -> attach)
  inner-test.sh            Guest-side BPF program load test invoked inside a virtme-ng VM (used by kernel-matrix.sh)
  kernel-matrix.sh         Per-kernel validation of bootstrap, kprobe, fentry, profile, tc, sockfilter, and lsm (used by CI)
  verify-examples.sh       Build, validate, and verifier-load every example (used by compat and verifier CI)
  scaffold-smoke.sh        Build and run a tinybpf init project; it must report a known exec (used by E2E)
  tutorial-smoke.sh        Build and run docs/tutorial.md's code; it must count a known program's execs (used by E2E)
  check-doc-links.sh       Fail on broken relative Markdown links (used by CI)
```

`Dockerfile` holds the toolchain and tinybpf, and `.devcontainer/devcontainer.json` builds it into a privileged dev
container that mounts tracefs, so programs load in it.

## Key files for common tasks

| Task | Start here |
|------|-----------|
| Use tinybpf as a library | `tinybpf.go` (types), `build.go` (Build function) |
| Add a CLI flag | `internal/cli/root.go` (shared flags), `internal/cli/build.go` or `link.go` (command-specific) |
| Add a config field | `tinybpf.go` (Request field), `config/config.go` (struct), `config/convert.go` (to Request), `internal/cli/root.go` (flag + merge logic) |
| Add a transform pass | `internal/transform/stages.go` (registration), new `pass_*.go` file in `internal/transform/` |
| Change optimization profiles | `internal/llvm/passes.go` |
| Change ELF validation | `elfcheck/validate.go`, `elfcheck/btf.go` (BTF name rules) |
| Change doctor checks | `internal/doctor/doctor.go` |
| Change scaffolded output | `internal/scaffold/scaffold.go` |
| Add a new example | Copy an existing `examples/` directory and adapt |
