# Project Layout

For a first change, follow one request from [CLI dispatch](https://github.com/kyleseneker/tinybpf/blob/main/internal/cli/root.go)
to [`Build`](https://github.com/kyleseneker/tinybpf/blob/main/build.go) and the
[pipeline](https://github.com/kyleseneker/tinybpf/blob/main/internal/pipeline/pipeline.go).
[Architecture](architecture.md) explains the order of operations. This page maps changes to source and tests.

## Public API

| File | Responsibility |
|------|----------------|
| [tinybpf.go](https://github.com/kyleseneker/tinybpf/blob/main/tinybpf.go) | `Config`, `Toolchain`, and `Result` |
| [config.go](https://github.com/kyleseneker/tinybpf/blob/main/config.go) | Config lookup, JSON, relative paths, and `Override` |
| [build.go](https://github.com/kyleseneker/tinybpf/blob/main/build.go) | `Build`, defaults, validation, and conversion to pipeline settings |
| [progtype.go](https://github.com/kyleseneker/tinybpf/blob/main/progtype.go) | Validate explicit section mappings and suggest nearby names |
| [example_test.go](https://github.com/kyleseneker/tinybpf/blob/main/example_test.go) | Go examples of the public API |

See [Building From Go](config-reference.md#building-from-go) for a complete function that reads a project's config.

## Supporting Public Packages

BPF programs import [`bpf`](https://github.com/kyleseneker/tinybpf/tree/main/bpf). Build tools can inspect
a [`*diag.Error`](https://github.com/kyleseneker/tinybpf/blob/main/diag/diag.go) with `errors.As` to get
the failing stage, command, stderr, and hint, or a `*diag.Errors` for the problems that one stage found together.

| In `bpf/` | Look Here For |
|-----------|---------------|
| `helpers.go`, `helpers_stub.go`, `maptypes.go`, `contexts.go` | Generated declarations, standard Go stubs, map type constants, and context structs with their constants |
| `map.go`, `mapdef.go`, `mapofmaps.go`, `progarray.go` | Typed maps, flags, nested maps, and tail calls |
| `spinlock.go`, `timer.go`, `work.go`, `kptr.go` | Kernel-managed state embedded in map values |
| `ptregs_amd64.go`, `ptregs_arm64.go`, `syscall.go` | Register layouts, Go and C calling conventions, and syscall arguments |
| `core.go`, `ksym.go`, `structops.go` | Relocatable reads, symbol checks, and struct_ops declarations |
| `iter.go`, `asm.go`, `printk.go`, `endian*.go` | Iteration, compiler barriers, formatted output, and byte order |

The `tinygo` build tag selects kernel helper declarations. Standard Go builds see stubs so the package can
be checked by editors and tests. Calling a helper stub panics. Use [kernel tests](#test-fixtures) for runtime behavior.

## CLI

[`cmd/tinybpf`](https://github.com/kyleseneker/tinybpf/tree/main/cmd/tinybpf) starts the command.
In [`internal/cli`](https://github.com/kyleseneker/tinybpf/tree/main/internal/cli), `root.go` registers
commands and handles usage. Each command has its own file. `settings.go` registers shared flags, discovers
the config, merges values, and translates diagnostics into flag or JSON key names.
[`internal/scaffold`](https://github.com/kyleseneker/tinybpf/tree/main/internal/scaffold) owns the files
written by `init`, including the Makefile and `go:generate` directives.

## Internal Implementation

### Core Pipeline

[`internal/pipeline`](https://github.com/kyleseneker/tinybpf/tree/main/internal/pipeline) has two input paths.
`tinygo.go` compiles a package and uses [`internal/gosrc`](https://github.com/kyleseneker/tinybpf/tree/main/internal/gosrc)
to recover source information. `normalize.go` handles IR, embedded bitcode, and archives.
`pipeline.go` joins both paths at `llvm-link` and manages the remaining stages, cache, and final output.

### IR Processing

[`internal/ir`](https://github.com/kyleseneker/tinybpf/tree/main/internal/ir) defines the module data structures
in `ast.go`. `parse.go`, `parse_inst.go`, and `parse_meta.go` read LLVM text. `serialize.go` writes it back.

In [`internal/transform`](https://github.com/kyleseneker/tinybpf/tree/main/internal/transform),
`transform.go` drives the two lists in `stages.go`. Each stage has a `pass_<name>.go` file. Use the
[pre-opt](architecture.md#pre-opt-stages) and [post-opt](architecture.md#post-opt-stages) tables to find one.
`describe.go`, `field_reads.go`, and `kfunc_prototype.go` supply source information before these rewrites.

### LLVM Tooling

[`internal/llvm`](https://github.com/kyleseneker/tinybpf/tree/main/internal/llvm) resolves and runs tools in
`runner.go`. `passes.go` defines optimization profiles. `tinygo.go` provides target information shared with
[`doctor`](https://github.com/kyleseneker/tinybpf/tree/main/internal/doctor).

### Other Internal Packages

| Package | Responsibility |
|---------|----------------|
| [object](https://github.com/kyleseneker/tinybpf/tree/main/internal/object) | Read and rewrite ELF, check BTF, and inspect the collection for `verify` and `generate` |
| [codegen](https://github.com/kyleseneker/tinybpf/tree/main/internal/codegen) | Generated names, types, and the `loader.go.tmpl` template |
| [progtype](https://github.com/kyleseneker/tinybpf/tree/main/internal/progtype) | Recognized ELF section names |
| [cache](https://github.com/kyleseneker/tinybpf/tree/main/internal/cache) and [files](https://github.com/kyleseneker/tinybpf/tree/main/internal/files) | Cached artifacts and atomic file replacement |
| [fail](https://github.com/kyleseneker/tinybpf/tree/main/internal/fail) and [suggest](https://github.com/kyleseneker/tinybpf/tree/main/internal/suggest) | Diagnostic construction and spelling suggestions |

## Test Fixtures

| Under [testdata](https://github.com/kyleseneker/tinybpf/tree/main/testdata) | What It Tests |
|-----------------|---------------|
| `minimal.ll` and `invalid.ll` | Small hand-written inputs for the parser and pipeline |
| `tinygo_*.ll` | Real TinyGo output regenerated by `make fixtures` |
| `kitchensink/` and `kitchensink.manifest` | The contents of a compiled object across many BPF features |
| `examples/` | Expected object manifests for example builds |
| `kernel/` | Go semantics, kernel features, and network hooks exercised by [internal/kerneltest](https://github.com/kyleseneker/tinybpf/tree/main/internal/kerneltest) |

`UPDATE=1` with `make test` or `make test-examples` rewrites expected manifests. Review the object changes
before accepting them. The [contributor guide](https://github.com/kyleseneker/tinybpf/blob/main/CONTRIBUTING.md)
covers prerequisites and CI checks.

## Examples

Each [example](https://github.com/kyleseneker/tinybpf#examples) is a module in
[go.work](https://github.com/kyleseneker/tinybpf/blob/main/go.work). Its local replacement uses this checkout
of tinybpf. Start in [minimal](https://github.com/kyleseneker/tinybpf/tree/main/examples/minimal).
The kernel program lives in `bpf/` and the command in `cmd/`. The generated code in `internal/loader/`
reads an external object from `build/`. The hand-written code alongside it attaches the program.

## Scripts

The [scripts directory](https://github.com/kyleseneker/tinybpf/tree/main/scripts) includes `setup.sh`
for the host toolchain, `create-vm.sh` for a Linux guest, and `check-doc-links.sh` for repository links.
`verify-examples.sh --build-only` checks example objects without loading them. On Linux,
`smoke-examples.sh` checks example output and `kernel-matrix.sh` runs smoke checks and kernel tests in guests.

## Key Files for Common Tasks

| Change | Start With | Check With |
|--------|------------|------------|
| A CLI flag or JSON field | `tinybpf.go`, `config.go`, `internal/cli/settings.go` | `go test . ./internal/cli` and the two references |
| A transform stage | `internal/transform/stages.go` and its pass file | `go test ./internal/transform` and [stage tables](architecture.md#ir-transformation-pipeline) |
| A loader field or API | `internal/codegen` and `internal/cli/generate.go` | `go test ./internal/codegen ./internal/cli` and regenerate example loaders |
| A program section | `internal/progtype`, and a program in `testdata/kernel` | `UPDATE=1 go test ./internal/progtype ./internal/kerneltest`, then `scripts/kernel-tests.sh` on Linux |
| The first probe or tutorial | `internal/scaffold` and [Tutorial](tutorial.md) | `scripts/scaffold-smoke.sh`, `scripts/tutorial-smoke.sh`, and `scripts/testing-smoke.sh` on Linux |
| A toolchain version | [toolchain.env](https://github.com/kyleseneker/tinybpf/blob/main/toolchain.env) | [Support Matrix](support-matrix.md), `make doctor`, and the compatibility workflow |
