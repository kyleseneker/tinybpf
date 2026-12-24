# CLI Reference

Run `tinybpf help` or `tinybpf <command> --help` for built-in help, which goes to stdout. A command given wrong flags or arguments prints the error and its usage to stderr and exits 2; one that fails exits 1.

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

**Positional argument:** Exactly one Go package path (e.g. `./bpf`).

### Build-specific flags

| Flag | Default | Description |
|------|---------|-------------|
| `--tinygo` | *(PATH lookup)* | Path to `tinygo` binary |
| `--arch` | `$GOARCH`, or the host's | Architecture of the kernels the object is for: `amd64` or `arm64` |

Also accepts all [shared pipeline flags](#shared-pipeline-flags) and [tool path overrides](#tool-path-overrides). For project-wide settings via `--config`, see the [shared pipeline flags](#shared-pipeline-flags) table.

TinyGo is resolved in order: `--tinygo` flag > `toolchain.tinygo` in config > `tinygo` on `PATH`. A name without a slash, such as `--tinygo tinygo-0.45`, is looked up on `PATH`.

TinyGo compiles the package for Linux on the architecture of the kernels the object is for, which sets the layout of `bpf.PtRegs` and the values of the `syscall` package's constants, so an object built on macOS or for another architecture reads what the kernel holds. The architecture is resolved in order: `--arch` flag > `build.arch` in config > `GOARCH`, which `go generate` sets to its build's target > the host's. The object records it in its `.comment` section, as `tinybpf arch=amd64`, where compilers name themselves; loaders ignore that section.

---

## link

Link pre-compiled LLVM inputs into a BPF ELF object. Skips the TinyGo compilation step.

```
tinybpf link --input <file> [flags]
```

### Link-specific flags

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--input` | `-i` | *(required)* | Input file: `.ll`, `.bc`, `.o`, or `.a`. Repeatable. |
| `--jobs` | `-j` | `1` | Parallel input normalization workers |
| `--profile` | | | Base path for CPU + heap profiles |

At least one `--input` is required. When multiple inputs are provided, they are normalized and linked together.

`link` has only the IR, where `build` also reads the Go source. In TinyGo's IR, read each [`bpfCore` struct](writing-go-for-ebpf.md#co-re) through a typed variable, as in `t := (*bpfCoreTaskStruct)(p)` then `t.Tgid`: the IR does not say what `(*bpfCoreTaskStruct)(p).Tgid` reads, so `link` may leave it unrelocated.

Also accepts all [shared pipeline flags](#shared-pipeline-flags) and [tool path overrides](#tool-path-overrides).

---

## init

Scaffold a new BPF project in the current directory.

```
tinybpf init <name>
```

**Positional argument:** Project name (e.g. `xdp_filter`). The program's Go function, BPF program, source file, and loader field are named after it, so it must be ASCII letters, digits, and underscores, not starting with a digit; none of Go's keywords and predeclared names or the names the project already has (`main`, `events`, `Close`); and no file name Go leaves out of a build for Linux (`_probe`, `probe_test`, `probe_windows`, `probe_arm64`).

Generates (in the current directory):

- `tinybpf.json` -- build config with output path and program-to-section mapping; the program is attached to the `tracepoint/syscalls/sys_enter_execve` tracepoint until you change it
- `bpf/<name>.go` -- BPF program, using the `bpf` package, with a ring buffer map and an exported entry point
- `bpf/<name>_stub.go` -- `//go:build !tinygo` stub for IDE compatibility
- `gen.go` -- `go:generate` directives that run `go tool tinybpf build` and `go tool tinybpf generate`
- `main.go` -- a command that loads the program with the generated loader, attaches it to the tracepoint, and prints the pid of each exec it reports
- `Makefile` -- defines `build`, `generate`, and `clean` targets that run `go tool tinybpf build` and `go tool tinybpf generate`; set `TINYBPF=tinybpf` to run a `tinybpf` on your `PATH` instead

`init` writes into the current directory and refuses to overwrite an existing file. No additional flags. Run it in a Go module that has tinybpf as a tool (`go mod init`, then `go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf`), as the [quick start](https://github.com/kyleseneker/tinybpf#quick-start) does.

---

## verify

Validate a BPF ELF object offline (without loading it into the kernel).

```
tinybpf verify <object.bpf.o>
```

**Positional argument:** Exactly one BPF ELF object path. No flags.

Checks: ELF64 format and `EM_BPF` machine type; no variable holds an address, which loaders don't relocate; every name in `.BTF` passes the BTF name checks of every supported kernel; cilium/ebpf's `LoadCollectionSpec`, which generated loaders load objects with, reads the object and gives every program a type, without which loaders skip the program; and it holds a program or a struct_ops map. So an object a loader or the kernel would reject at load fails here instead. `tinybpf build` runs the same checks on every object it writes.

---

## generate

Generate type-safe Go loader code from a compiled BPF ELF object.

```
tinybpf generate [flags] <object.bpf.o>
```

**Positional argument:** Exactly one BPF ELF object path.

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--package` | | *(`$GOPACKAGE`, which `go generate` sets, for a loader in the working directory; else the name of the output file's directory)* | Go package name for generated code |
| `--output` | `-o` | `<basename>_bpf.go` | Output file path |
| `--ident` | | *(none)* | Prefix of the generated types and functions, as bpf2go's identifier stem, so a package can hold the loaders of several objects: `Probe` gives `ProbeObjects` and `LoadProbe`, and `probe` keeps them unexported, as `probeObjects` and `loadProbe` |
| `--type` | | *(none)* | A BTF type to declare beyond those the loader declares itself, as bpf2go's `-type`; repeatable. The type must be a struct, union, or enum in the object's BTF, which holds only types a map, variable, or function uses |

It reads the object with cilium/ebpf's `LoadCollectionSpec`, as the loader it generates does, so the two agree on what the object holds: a function in `.text`, such as an exported one a program calls, is no program. It first runs the checks of [`verify`](#verify), so it generates no loader for an object a loader or the kernel would reject.

Generates a Go source file containing:

- The Go declaration of each struct, union, and enum type of a map's key or value or of a global variable, with the object's layout, as bpf2go declares them: `stat` in package `main` gives `Stat`, a type nested in one of them is declared inline, and a pointer is a `uint64`
- `Objects` struct with embedded `Programs`, `Maps`, and `Variables` sub-structs
- Each BPF program as `*ebpf.Program` with `ebpf:"symbol_name"` tag
- Each BPF map as `*ebpf.Map` with `ebpf:"symbol_name"` tag
- Each global variable as `*ebpf.Variable`, to read or write while the programs run, as a libbpf skeleton's `bss` and `data` allow
- `Specs` struct with embedded `ProgramSpecs`, `MapSpecs`, and `VariableSpecs`: each program as `*ebpf.ProgramSpec`, each map as `*ebpf.MapSpec`, and each global variable as `*ebpf.VariableSpec`
- `Load()` function, which loads every program and map into `Objects`. When the object is in or below the output file's directory, the loader embeds it with `//go:embed` and `Load`, `LoadWith`, and `LoadWithOptions` take no object path, and the loader builds only for the architecture the object records (`//go:build amd64`), so a binary can't embed an object for another; otherwise each takes the object's path as its first argument, as below. To embed an object for each architecture, run `go generate` with each `GOARCH`, with `${GOARCH}` in the object and output paths: `tinybpf build -o build/probe_${GOARCH}.bpf.o` and `tinybpf generate --output probe_${GOARCH}_bpf.go build/probe_${GOARCH}.bpf.o`
- `LoadWith(objectPath, configure)`, which calls `configure` with the `Specs` before loading, to set a variable (see [Global variables](writing-go-for-ebpf.md#global-variables)), retarget a program (`AttachTo`), resize a map (`MaxEntries`), or skip loading a program by setting its spec to `nil`, as libbpf's skeleton allows between open and load with `bpf_program__set_autoload`; a skipped program's `Objects` field is `nil`, and the program array slots and struct_ops operations that held it are empty
- `LoadWithOptions(objectPath, configure, opts)`, which is `LoadWith` with cilium/ebpf's `*ebpf.CollectionOptions`, such as the verifier log level (each program's `VerifierLog` then holds its log) or the kernel's BTF for CO-RE on kernels without `/sys/kernel/btf/vmlinux`, as libbpf's `bpf_object_open_opts` provides
- `Close()` methods for cleanup

A program, map, or variable whose field would not compile fails the generation: one whose field isn't an exported Go identifier (`_1st` gives `1st`), the field `Close` of a program or map, whose struct has the `Close` method, and two whose fields are the same (`a_b` and `aB`).

The generated code uses `cilium/ebpf` struct tags for type-safe loading. Attachment logic (e.g. `link.Kprobe`, `link.AttachXDP`) is not generated — write it yourself using the typed program references.

### Example

```bash
tinybpf build ./bpf
tinybpf generate build/probe.bpf.o --package loader --output internal/loader/objects_bpf.go
```

Or via Makefile (generated by `tinybpf init`):

```bash
make build
make generate
```

---

## doctor

Check toolchain installation: discovers LLVM tools and TinyGo, prints resolved paths and versions, and warns on issues. The tools are the ones a build in the working directory would use, so `tinybpf.json`'s toolchain settings apply. It reports every check, then exits 1 if `llvm-link`, `opt`, or `llc` can't be found or a tool given by a flag or the config, TinyGo among them, can't be used.

```
tinybpf doctor [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--timeout` | `10s` | Timeout for each version check |
| `--config` | *(auto-discovered)* | Path to `tinybpf.json` project config |
| `--tinygo` | *(PATH lookup)* | Path to `tinygo` binary |

Also accepts [tool path overrides](#tool-path-overrides).

Warns if `llvm-link`, `opt`, or `llc` is of an LLVM older than TinyGo's, which a package build refuses, if TinyGo is a release other than the one tinybpf supports (see [Support Matrix](support-matrix.md)), and if TinyGo can't build for Linux on the architecture a build would use (`build.arch`, `GOARCH`, or the host's), as when it refuses the Go on `PATH`.

---

## clean-cache

Remove all cached build artifacts from the content-addressed build cache.

```
tinybpf clean-cache
```

Cache location: `$XDG_CACHE_HOME/tinybpf/v1` (defaults to `~/.cache/tinybpf/v1`). The trailing `v1` is a cache-format-version segment; bumping it invalidates the entire cache when the on-disk layout changes. No additional flags.

---

## version

Print version information.

```
tinybpf version
```

Also available as `--version` or `-version`. No additional flags. Release binaries report their release; a CLI from `go install` or `go get -tool` reports the tinybpf module version; a build from a checkout reports `(dev)`.

---

## Shared pipeline flags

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
| `--timeout` | | `30s` | Per-stage timeout |
| `--dump-ir` | | `false` | Write the IR after each transform stage, before and after opt, into `dump-ir/` in the intermediates directory, which is kept |
| `--cache` | | `true` | Enable content-addressed build cache |
| `--program-type` | | | Validate sections match a BPF program type, named as in libbpf's section names (e.g. `kprobe`, `xdp`, `tc`) |
| `--keep-temp` | | `false` | Preserve intermediate files |
| `--tmpdir` | | | Directory for intermediate files |

### Flag behavior notes

- **`--program`** and **`--section`**: Repeatable. Each names a program; `--section` gives it its section, as `name=section` (e.g. `handle_connect=tracepoint/syscalls/sys_enter_connect`), which determines the program type and kernel attachment point. When neither is given, every exported function is a program. When either is, only the programs they name are kept in the output, and they replace `build.programs`. A section that isn't a BPF program type's, such as a misspelled one, fails the build.
- **`--program-type`**: Optional. When set, every section must belong to that type. When omitted, sections of different types, such as a `kprobe`/`kretprobe` or `fentry`/`fexit` pair, are allowed.
- **`--opt-profile`**: See [Config Reference](config-reference.md#optimization-profiles) for what each profile does.
- **`--pass-pipeline`**: Overrides `--opt-profile` entirely. Uses the raw `opt` pass pipeline string.

## Tool path overrides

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
