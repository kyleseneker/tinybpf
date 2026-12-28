# CLI Reference

Examples use `tinybpf` on `PATH`. In a module that declares tinybpf as a tool, use `go tool tinybpf`
in its place. Run `tinybpf help` or `tinybpf <command> --help` for usage.

Put **flags before the positional argument**. For example, run `tinybpf build -v ./bpf`. For a boolean
flag, set the value with `=`, as in `--cache=false`.

| Exit Code | Meaning |
|-----------|---------|
| `0` | Success, including help on stdout |
| `1` | Command failed. Check the diagnostic on stderr. |
| `2` | Incorrect usage. The error and usage go to stderr. |

## Commands

| Command | Description |
|---------|-------------|
| [`build`](#build) | Compile Go source to a BPF ELF object |
| [`link`](#link) | Link pre-compiled LLVM IR into a BPF ELF object |
| [`init`](#init) | Scaffold a new BPF project |
| [`verify`](#verify) | Validate a BPF ELF object offline |
| [`generate`](#generate) | Generate Go loader code from a BPF ELF object |
| [`doctor`](#doctor) | Check toolchain installation |
| [`clean-cache`](#clean-cache) | Remove cached build artifacts |
| [`version`](#version) | Print version information |

---

## build

Compile a Go package through TinyGo and the full `tinybpf` pipeline to produce a BPF ELF object.

```
tinybpf build [flags] <package>
```

Pass one package such as `./bpf`. With the [first probe](getting-started.md#build-your-first-probe),
these commands build the same program. The second spells out the settings from `tinybpf.json`.

```bash
tinybpf build ./bpf
tinybpf build -o build/my_probe.bpf.o --section my_probe=tracepoint/syscalls/sys_enter_execve ./bpf
```

### Build-Specific Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--tinygo` | *(PATH lookup)* | Path to `tinygo` binary |
| `--arch` | `$GOARCH`, or the host's | Architecture of the kernels the object is for: `amd64` or `arm64` |

See [shared pipeline flags](#shared-pipeline-flags) and [tool path overrides](#tool-path-overrides).
`--tinygo` takes precedence over `toolchain.tinygo` and then `PATH`. A name like `tinygo-0.45` is resolved on `PATH`.

TinyGo always targets Linux. `--arch` selects the layout of `bpf.PtRegs` and syscall constants.
If omitted, tinybpf checks `build.arch`, `GOARCH`, then the host architecture. It records the result in the
object's `.comment` section for the generated loader. `--cpu` controls the [BPF instruction set](verifier-debugging.md#bpf-cpu-version)
independently. See [Cross-Compiling for Linux](getting-started.md#cross-compiling-for-linux).

---

## link

Link pre-compiled LLVM inputs into a BPF ELF object. Skips the TinyGo compilation step.

```
tinybpf link --input <file> [flags]
```

### Link-Specific Flags

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--input` | `-i` | *(required)* | Input file: `.ll`, `.bc`, `.o`, or `.a`. Repeatable. |
| `--jobs` | `-j` | `1` | Parallel input normalization workers |
| `--profile` | | | Base path for CPU + heap profiles |

Use `-i` once per input. An object must contain bitcode or a `.llvmbc` section. For an archive, each
member must be a supported input. `--jobs` parallelizes input preparation. `--profile probe` writes
`probe.cpu.prof` and `probe.mem.prof` for `go tool pprof`.

```bash
tinybpf link -i program.ll -i helpers.bc -j 2 --section count=tracepoint/sched/sched_process_exec -o count.bpf.o
```

Prefer `build` for Go packages. `link` sees only the supplied IR, so kfuncs need debug prototypes and some
[CO-RE](writing-go-for-ebpf.md#co-re) reads lose their type information. Use a typed variable
(`t := (*bpfCoreTaskStruct)(p)`, then `t.Tgid`) so the IR records which struct you meant. An inline conversion
may leave a field unrelocated.

See [shared pipeline flags](#shared-pipeline-flags) and [tool path overrides](#tool-path-overrides).

---

## init

Scaffold a new BPF project in the current directory.

```
tinybpf init <name>
```

Run this in an existing Go module. Choose a name like `my_probe` made of ASCII letters, digits, and underscores.
Start with a letter. Avoid Go keywords and predeclared names, names used by the scaffold (`main`, `events`,
`unsafe`, `bpf`), loader conflicts such as `Close`, and suffixes like `_test`, `_arm64`, and `_windows` that
exclude the file from one or both target builds.

`init` checks for collisions before writing any files. It creates `tinybpf.json`, `bpf/<name>.go`,
`bpf/<name>_stub.go`, `gen.go`, `main.go`, and a `Makefile`. The program reports the process ID of each
`execve` caller. To change hooks, update both `build.programs` and the attachment code in `main.go`.

| Scaffold Command | Effect |
|------------------|--------|
| `make build` | Compile `./bpf` into `build/<name>.bpf.o` |
| `make generate` or `go generate .` | Build the object and regenerate `<name>_bpf.go` |
| `make clean` | Remove the `build/` directory. Regenerate before compiling the command again. |

The Makefile uses `go tool tinybpf` by default. Use `make generate TINYBPF=tinybpf` for a standalone CLI.

---

## verify

Validate a BPF ELF object offline (without loading it into the kernel).

```
tinybpf verify <object.bpf.o>
```

Pass one object. A successful check prints `<path>: valid BPF ELF object`. The same checks run before
`build` and `link` publish an object and before `generate` writes a loader.

- Require ELF64 with machine type `EM_BPF`.
- Reject unsupported address relocations in data and invalid BTF names.
- Parse the collection with cilium/ebpf and check that each program has a recognized type.
- Require at least one program or a struct_ops map.

This command needs no Linux privileges. It cannot check instruction safety, helper availability, kernel type
matches, or whether an attachment will succeed. Test those on the target kernel. See
[Debugging Verifier Rejections](verifier-debugging.md).

---

## generate

Generate type-safe Go loader code from a compiled BPF ELF object.

```
tinybpf generate [flags] <object.bpf.o>
```

| Flag | Default | Description |
|------|---------|-------------|
| `--package` | See below | Package name for the generated file |
| `--output`, `-o` | `<basename>_bpf.go` in the working directory | Path for the generated file. The default strips `.bpf.o` or `.o`. |
| `--ident` | None | Prefix generated types and functions. `Probe` gives `ProbeObjects` and `LoadProbe`. `probe` gives `probeObjects` and `loadProbe`. |
| `--type` | None | Also declare a named struct, union, or enum present in the object's BTF. Repeat for multiple types. |

For output in the current directory, `generate` uses `GOPACKAGE` when set by `go generate`. Otherwise it
uses the output directory's name. Specify `--package main` for a command.

### Example

From the [first probe](getting-started.md#build-your-first-probe), choose one layout.

```bash
tinybpf build ./bpf
tinybpf generate --package main build/my_probe.bpf.o
```

The object sits below the generated file, so `my_probe_bpf.go` embeds it with `//go:embed`. If the object
records its architecture, the generated file gets the corresponding build constraint. Keep the object in
place until you compile your command. The executable then runs without a separate object.

To supply the object at runtime, place it outside the generated file's directory tree. Here the object
stays in `build/` while the generated file goes into a separate package.

```bash
tinybpf generate --package loader --output internal/loader/objects_bpf.go build/my_probe.bpf.o
```

The object is outside `internal/loader`, so import that package and call `loader.Load("build/my_probe.bpf.o")`.
The path is relative to the running command's working directory. Ship the matching object with the command.
See [minimal](https://github.com/kyleseneker/tinybpf/tree/main/examples/minimal) for this layout.

### Using the Loader

| Embedded Object | External Object | Purpose |
|-----------------|-----------------|---------|
| `Load()` | `loader.Load(path)` | Load the collection with its defaults |
| `LoadWith(configure)` | `loader.LoadWith(path, configure)` | Change the specs before loading |
| `LoadWithOptions(configure, opts)` | `loader.LoadWithOptions(path, configure, opts)` | Also supply `*ebpf.CollectionOptions`, such as [verifier log settings](verifier-debugging.md#get-the-log) |

For example, change the capacity of the [tutorial](tutorial.md) map by replacing the block from `objs, err := Load()`
through `defer objs.Close()` in `run` with this block.

```go
objs, err := LoadWith(func(specs *Specs) error {
	specs.Execs.MaxEntries = 4096
	return nil
})
if err != nil {
	return err
}
defer objs.Close()
```

`Specs` embeds `ProgramSpecs`, `MapSpecs`, and `VariableSpecs`. You can set a program's `AttachTo`, change a
map size, or [set a variable](writing-go-for-ebpf.md#global-variables). To skip a program, set its spec to
`nil`. Its loaded field stays nil, and any program array slots and struct_ops operations that referenced it
stay empty. See [fsdist](https://github.com/kyleseneker/tinybpf/tree/main/examples/fsdist) for choosing
between fentry and kprobe programs at runtime.

`Objects` embeds `Programs`, `Maps`, and `Variables`. Its fields are `*ebpf.Program`, `*ebpf.Map`, and
`*ebpf.Variable` handles. Loading creates kernel objects. Attach programs yourself with cilium/ebpf's `link`
package and close links and readers before closing `Objects`.

### Generated Names and Types

Names such as `my_probe` become `MyProbe`. `generate` rejects names that collide after conversion (`a_b` and
`aB`), different types of one name, such as the `Stat` of two packages named `flow`, a program or map named
`close`, and an object path that `//go:embed` can't take, such as one with a quote or `*`. Compile the generated package as part of your build.

The loader declares the top-level structs, unions, and enums used as map keys, values, or variables.
Nested types are inline and pointers become `uint64`. Use `--type` to request another type the object
actually contains. For a ring buffer record absent from BTF, [share a Go type](writing-go-for-ebpf.md#types-shared-with-user-space)
with the reader.

---

## doctor

Print tool paths and versions for the current project. This reads the same toolchain config as `build`.

```
tinybpf doctor [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--timeout` | `10s` | Timeout for each version check |
| `--config` | *(auto-discovered)* | Path to `tinybpf.json` project config |
| `--tinygo` | *(PATH lookup)* | Path to `tinygo` binary |

Also accepts [tool path overrides](#tool-path-overrides).

Missing `llvm-link`, `opt`, or `llc`, or an unusable explicitly configured tool, causes exit code 1.
Also read warnings. A missing auto-discovered TinyGo, a different TinyGo version, an older LLVM, or a Go
version TinyGo rejects can still leave package builds unavailable. See the [support matrix](support-matrix.md).

---

## clean-cache

Remove all cached build artifacts from the content-addressed build cache.

```
tinybpf clean-cache
```

This clears the shared `$XDG_CACHE_HOME/tinybpf/v1` cache, defaulting to `~/.cache/tinybpf/v1`.
It leaves project outputs alone. To bypass the cache for one build, use `tinybpf build --cache=false ./bpf`.

---

## version

Print version information.

```
tinybpf version
```

Aliases are `--version` and `-version`. Release binaries report the release and `make build` uses
`git describe` by default. Go tools and `go install` report the module version when available.
A local module replacement or missing version information can yield `(dev)`.

---

## Shared Pipeline Flags

These flags are accepted by both `build` and `link`. Every command also
accepts `-h` / `--help`.

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--config` | | *(auto-discovered)* | Path to `tinybpf.json` project config |
| `--output` | `-o` | `bpf.o` | Output ELF path |
| `--program` | | *(every exported function)* | Program function to keep. Repeatable. |
| `--section` | | | Program and its section, `name=section`. Repeatable. |
| `--cpu` | | `v3` | BPF CPU version for `llc -mcpu` |
| `--opt-profile` | | `default` | Optimization profile: `conservative`, `default`, `aggressive`, `verifier-safe` |
| `--pass-pipeline` | | | Explicit `opt` pass pipeline (overrides profile) |
| `--custom-pass` | | | LLVM function pass `opt` runs after the pipeline. Repeatable. |
| `--verbose` | `-v` | `false` | Log each tool's command and stderr, and each stage's cache hit or miss |
| `--timeout` | | `30s` | Timeout for each tool invocation |
| `--dump-ir` | | `false` | Write the IR after each transform stage, before and after opt, into `dump-ir/` in the intermediates directory, which is kept |
| `--cache` | | `true` | Enable content-addressed build cache |
| `--program-type` | | | Fail unless every program is of this type, such as `kprobe`, `xdp`, or `tc` |
| `--keep-temp` | | `false` | Preserve intermediate files |
| `--tmpdir` | | | Directory for intermediate files. Implies `--keep-temp`. |

### Flag Behavior Notes

- `--section name=section` both selects a program and assigns a section. `--program name` selects one without
  assigning a section. When either is present, their combined entries **replace** `build.programs`.
  Repeat `--section` for every mapping you want to keep. See [Programs](config-reference.md#programs).
- `--program-type` checks the section of every program in the object, whether a mapping, a struct_ops
  variable, or an IR input gives it. Omit the flag to combine program types.
- `--pass-pipeline` overrides the [optimization profile](config-reference.md#optimization-profiles).
  `--custom-pass` appends function passes to the selected pipeline.
- `--dump-ir` bypasses the transform cache and keeps snapshots in `dump-ir/` under the work directory.
  Use a fresh `--tmpdir` for each build you want to compare.

## Tool Path Overrides

Accepted by `build`, `link`, and `doctor`. Each overrides automatic tool discovery for a single binary, except `--llvm-dir`, which names the directory of all the LLVM tools.

| Flag | Description |
|------|-------------|
| `--llvm-dir` | Directory of the LLVM tools (e.g. `/usr/lib/llvm-22/bin`) |
| `--llvm-link` | Path to `llvm-link` binary |
| `--opt` | Path to `opt` binary |
| `--llc` | Path to `llc` binary |
| `--llvm-ar` | Path to `llvm-ar` binary |

## Precedence

CLI flags > `tinybpf.json` values > built-in defaults. See [Config Reference](config-reference.md#precedence) for the per-field merge table.
