# Project Layout

Package map for contributors working on `tinybpf` internals.

## Public API

```
tinybpf.go                 Config, Toolchain, and Result types — the public SDK surface
config.go                  tinybpf.json: LoadConfig, FindConfig, Config's JSON, and Override, which merges settings
build.go                   Build() entrypoint — gives each setting its default, checks them, and runs the pipeline
progtype.go                BPF program types, and the check of each program's section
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
  syscall.go               PtRegs.SyscallParm1-5, a system call's arguments in a syscall kprobe (bpf_tracing.h's PT_REGS_PARM1_CORE_SYSCALL)
  endian*.go               Htons, Ntohs, Htonl, and Ntohl (bpf_endian.h)
  structops.go             StructOps, which declares a struct_ops map (C's SEC(".struct_ops.link"))
  core.go                  CoreRead and CoreReadBitfield, libbpf's BPF_CORE_READ, and CoreFieldExists, CoreTypeExists[T], ...: its bpf_core_* checks
  ksym.go                  KsymExists, libbpf's bpf_ksym_exists
  asm.go                   CanLoop and BarrierVar, libbpf's can_loop and barrier_var
  spinlock.go              BpfSpinLock, struct bpf_spin_lock, with Lock and Unlock
  timer.go                 BpfTimer, struct bpf_timer, with Start and Cancel, and the clocks
  work.go                  BpfWq and BpfTaskWork, struct bpf_wq and struct bpf_task_work
  *_stub.go                Panicking bodies for standard Go builds (vet, gopls, and tests)

diag/                      Structured error types with stage context, hints, and snippets
```

## CLI

```
cmd/tinybpf/               CLI entrypoint (main package)
internal/
  cli/                     The command table and its dispatch, flags over tinybpf.json, settings named by flag or key
```

## Internal implementation

Everything below `internal/` is hidden from external consumers.

### Core pipeline

```
internal/
  pipeline/                Orchestration: compile or normalize -> link -> transform -> opt -> codegen -> finalize
    pipeline.go            Stage sequencing, caching, the tool runner and its verbose log
    tinygo.go              Compiling the package with TinyGo, its ignored directives, and the types its IR lacks, the first stage of a package build
    normalize.go           Input normalization (.a expansion, .o bitcode extraction)
    pipelinetest/          The kitchen sink built into an object, for the tests of packages that read objects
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
    testdata/fuzz/         The parser's fuzz corpus

  transform/               TinyGo IR -> BPF IR rewriting, in stages
    transform.go           Run and RunPostOpt, which parse the IR, run the stages, and write the result
    stages.go              The stages, in order: architecture.md's stage tables describe each
    pass_<stage>.go        One file per stage, such as pass_extract_programs.go
    core.go                Helpers the CO-RE stages share
    map_btf_values.go      BTF definitions of prog arrays and maps of maps, with the programs and maps they hold
    rename.go              Symbol renames, with checks that no two symbols take one name
    helpers.go             BPF helper name-to-ID mapping
    bpfhelpers_gen.go      Generated helper table (from kernel bpf.h)
    gen.go                 Generates bpfhelpers_gen.go and the bpf package's helpers and map types from bpf.h
    suggest.go             Fuzzy-match suggestions for unknown helper names
    blocks.go              The branches between a function's blocks, and its loops
    irutil.go              IR utility functions shared across stages
    values.go              Where a value of a function comes from, for the checks of helpers' arguments
    pointer_flow.go        Where the address of a function's memory may go, for the functions whose memory outlives them
    limits.go              The constants that limit a value, such as the 9 of n%10, for clamps
    loop_allocations.go    Which loops use the memory of an earlier pass, for replace-alloc to unroll
    irlayout.go            Sizes, alignments, and field offsets of IR types under the BPF datalayout
    describe.go            Describe, which gives TinyGo's IR the debug info it lacks, from the program's Go source
    field_reads.go         The types of the structs a program reads through pointers, which core-access tells bpfCore structs by
    kfunc_prototype.go     The prototype of each kfunc, from its Go declaration
    transformtest/         The fixtures described by their Go source, as a package build compiles them
```

### LLVM tooling

```
internal/
  llvm/                    The toolchain, LLVM's tools and TinyGo: discovery, optimization profiles, process execution
    runner.go              Tool resolution, binary validation, exec with timeout
    passes.go              Named optimization profiles and opt's pass arguments
    tinygo.go              How TinyGo builds for a target, which a build and doctor share
    llvmtest/              LLVM's tools, found as a build finds them, run for the tests, which fail without them
```

### Other internal packages

```
internal/
  cache/                   Content-addressed build cache for pipeline artifacts
  codegen/                 Go loader code generation from BPF ELF objects (tinybpf generate)
  doctor/                  Toolchain diagnostic subcommand (tool discovery, version checks)
  fail/                    Constructors of the diag errors tinybpf's packages return, and the tinybpf-bug hint
  files/                   Writing a file whole, which every file tinybpf writes is written by
  gosrc/                   The type-checked Go source of a program, for the kfunc declarations and pointers TinyGo gives no debug info and the directives it ignores
  kerneltest/              The test that builds testdata/kernel under each profile, runs it in the kernel, and checks what it gives
  object/                  BPF ELF objects, each read once: what they hold for a loader, validation, section rewriting, and their BTF
  progtype/                The program types, which sections name, the kernel's structs for their contexts, and where their arguments are
  scaffold/                Project scaffolding (tinybpf init)
  suggest/                 Edit distance, for "did you mean" suggestions of helpers and sections
  testutil/                Test helpers: fake tools, files, ELF objects, BTF, the fixtures, and golden manifests
```

## Test fixtures

```
testdata/
  minimal.ll, invalid.ll   Hand-written IR, valid and not, for the IR and pipeline tests
  tinygo_*.ll              Real TinyGo output, which make fixtures regenerates in a pinned TinyGo image; CI fails on a diff
  probe/, kitchensink/     The Go sources of tinygo_probe.ll and tinygo_kitchensink.ll
  kitchensink.manifest     What the kitchen sink's object holds, which the pipeline tests compare it with
  kernel/                  Programs that internal/kerneltest runs in the kernel; those in shared/ are Go it runs too, to compare
  examples/                Each example's manifest, which make test-examples compares its object with
```

`UPDATE=1`, given to `make test` or `make test-examples`, rewrites the manifests.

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
  bindsnoop/               Port of libbpf-tools bindsnoop: kprobe/kretprobe pairs + CO-RE bit fields and flavors + perf output
  fsdist/                  Port of libbpf-tools fsdist: fentry/fexit or kprobe/kretprobe per kernel + global array histograms
  sched_ext/               Port of cilium/ebpf's sched_ext: struct_ops map with the kernel's default operations
  sched_ext_counter/       sched_ext scheduler with a Go running operation: struct_ops program + CO-RE + atomic counts
  lsm/                     Port of libbpf-bootstrap's lsm: deny bpf() + per-kernel program selection with LoadWith
  profile/                 Port of libbpf-bootstrap's profile: perf_event sampling + bpf_get_stack + symbolization
  off_cpu/                 Port of perf's off_cpu: tp_btf sched_switch + task local storage + CO-RE flavors + perf output
  task_iter/               Port of libbpf-bootstrap's task_iter: iterator program over tasks + kernel stacks + bpf_seq_write
  traceparent/             Port of OBI's HTTP/1 traceparent scan: kprobe/kretprobe pair + closure as bpf_loop's callback + ring buffer
  cgroup_skb/              Port of cilium/ebpf's cgroup_skb: cgroup egress hook through a BPF link + array map + atomic count
  xdp/                     Port of cilium/ebpf's xdp: XDP through a BPF link + LRU hash map + atomic counts
  sockfilter/              Port of libbpf-bootstrap's sockfilter: socket filter on a raw packet socket + ring buffer
  tc/                      Port of libbpf-bootstrap's tc: clsact + cls_bpf attach + direct packet access
  flows/                   Port of OBI's network flow monitor: TC ingress/egress + spin lock in a map value + ring buffer
  rdns/                    Port of OBI's reverse DNS tracker: XDP + tail call through a program array + ring buffer
  kfunc-task/              Fentry + BTF-resolved kfunc calls (bpf_task_from_pid)
```

Examples are unified under a Go workspace (`go.work`) for IDE navigation and cross-module refactoring. Each example retains its own `go.mod` for independent dependency management. Each example is laid out as `tinybpf init` lays out a project, with its commands in `cmd/` and its generated loader in `internal/loader/`: `make build` builds its object into `build/<example>.bpf.o` with tinybpf as a Go tool, and `make generate` its loader. Each example's `scripts/smoke.sh` runs it and checks what it reports; `scripts/smoke-examples.sh` runs them all.

## Scripts

```
scripts/
  setup.sh                 Install all development dependencies (macOS + Linux)
  create-vm.sh             Create and boot an Ubuntu 24.04 QEMU VM for testing
  e2e.sh                   minimal through TinyGo, tinybpf link, ELF checks, and the verifier, by hand (used by E2E)
  smoke-examples.sh        Run each example's scripts/smoke.sh, its runtime check (used by E2E and kernel-matrix.sh)
  lib.sh                   What the runtime checks share: starting, waiting for, and stopping commands, and failing
  kernel-tests.sh          Build testdata/kernel and run it in the running kernel (used by compat and kernel-matrix.sh)
  kernel-matrix.sh         Boot a kernel in a virtme-ng VM and run smoke-examples.sh and kernel-tests.sh there (used by CI)
  verify-examples.sh       Build, validate, and verifier-load every example (used by compat)
  scaffold-smoke.sh        Build and run a tinybpf init project; it must report a known exec (used by E2E)
  tutorial-smoke.sh        Build and run docs/tutorial.md's code; it must count a known program's execs (used by E2E)
  check-doc-links.sh       Fail on broken Markdown links to the repository's files (used by CI)
```

`toolchain.env` gives the toolchain's versions, which `setup.sh`, the Dockerfile, CI, and the Makefile read. The
`Dockerfile` holds the toolchain, as `setup.sh` installs it, and tinybpf, and `.devcontainer/devcontainer.json` builds it
into a privileged dev container that mounts tracefs, so programs load in it.

`mkdocs.yml` and `overrides/` build `docs/` into the site at <https://kyle.seneker.io/tinybpf/>, which
`.github/workflows/docs.yml` publishes from `main`. A new page goes in `mkdocs.yml`'s `nav`.

## Key files for common tasks

| Task | Start here |
|------|-----------|
| Use tinybpf as a library | `tinybpf.go` (types), `build.go` (Build function) |
| Add a CLI command | `internal/cli/root.go` (its row in `commands`), `internal/cli/<command>.go` (its flags and action) |
| Add a CLI flag | `internal/cli/settings.go` (shared flags), `internal/cli/<command>.go` (command-specific) |
| Add a setting | `tinybpf.go` (Config field and its JSON key), `build.go` (its default and check), `internal/cli/settings.go` (its flag and its row in `settings`) |
| Add a transform stage | `internal/transform/stages.go` (the list), a new `pass_<stage>.go` file, and the stage's row in `docs/architecture.md`, which a test holds to the list |
| Change optimization profiles | `internal/llvm/passes.go` |
| Change ELF validation | `internal/object/validate.go`, `internal/object/btf_names.go` (BTF name rules) |
| Change doctor checks | `internal/doctor/doctor.go` |
| Change scaffolded output | `internal/scaffold/scaffold.go` |
| Add a new example | Copy an existing `examples/` directory and adapt |
