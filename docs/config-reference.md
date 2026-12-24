# Config Reference

`tinybpf.json` stores project-level build settings. The CLI auto-discovers this file by walking parent directories from the current working directory (like `go.mod`). CLI flags override config values for one-off invocations.

## Auto-Discovery

When `--config` is not set, `tinybpf` searches for `tinybpf.json` starting from the working directory and walking upward. If no file is found, built-in defaults and CLI flags apply.

To use a specific config file:

```bash
tinybpf build --config path/to/tinybpf.json ./bpf
```

## Schema

```json
{
  "build": {
    "output": "build/probe.bpf.o",
    "cpu": "v3",
    "arch": "amd64",
    "opt_profile": "verifier-safe",
    "cache": true,
    "timeout": "30s",
    "programs": {
      "handle_connect": "tracepoint/syscalls/sys_enter_connect"
    },
    "custom_passes": ["instcombine", "dce"]
  },
  "toolchain": {
    "llvm_dir": "/usr/lib/llvm-22/bin",
    "tinygo": "/usr/local/bin/tinygo"
  }
}
```

All fields are optional.

Relative paths are relative to the directory of `tinybpf.json`, not the working directory, so a build run from anywhere in the project writes the same file: `build.output`, `toolchain.llvm_dir`, and each tool path that has a `/`. A tool given by name alone, such as `"llc": "llc-22"`, is looked up on `PATH`.

## Build Fields

| Field | JSON key | Type | Default | Description |
|-------|----------|------|---------|-------------|
| Output | `output` | string | `"bpf.o"` | Output ELF path |
| CPU | `cpu` | string | `"v3"` | BPF CPU version for `llc -mcpu`: `generic`, `probe`, `v1`, `v2`, `v3`, or `v4` |
| Architecture | `arch` | string | `$GOARCH`, or the host's | Architecture of the kernels the object is for: `"amd64"` or `"arm64"`. Used by `tinybpf build` |
| Programs | `programs` | map[string]string | every exported function | Each program, an exported function, and its ELF section |
| Program type | `program_type` | string | | The BPF program type every program's section must be of, named as in libbpf (`kprobe`, `xdp`, `tc`) |
| Optimization profile | `opt_profile` | string | `"default"` | Named optimization profile |
| Pass pipeline | `pass_pipeline` | string | | `opt` pass pipeline to run in place of the profile's |
| Custom passes | `custom_passes` | []string | | LLVM function passes `opt` runs after the pipeline |
| Cache | `cache` | bool | `true` | Enable the content-addressed build cache |
| Timeout | `timeout` | string | `"30s"` | Per-stage timeout (Go duration format); `"0s"` is the default |

### Programs

Maps exported Go function names to ELF section names. The section name determines the BPF program type and kernel attachment point.

```json
{
  "build": {
    "programs": {
      "handle_connect": "tracepoint/syscalls/sys_enter_connect",
      "xdp_filter": "xdp"
    }
  }
}
```

When omitted, every exported function is a program. When given, the programs it names are the only ones, with those a `bpf.ProgArray` or `bpf.StructOps` variable holds. Every program needs a section, except one a `bpf.StructOps` variable holds, whose section is `struct_ops/<name>` unless `programs` maps it to a [sleepable](writing-go-for-ebpf.md#struct_ops) one, `struct_ops.s/<name>`. A program without a section, or a name that is neither an exported function of the package nor one such a variable holds, fails the build.

### Custom Passes

LLVM function passes `opt` runs after the optimization pipeline, each with
its parameters, if any, as in `simplifycfg<bonus-inst-threshold=4>`. A pass
of another kind, such as the call-graph pass `inline`, belongs in `pass_pipeline` instead.

```json
{
  "build": {
    "custom_passes": ["instcombine", "adce"]
  }
}
```

Custom passes run after the pipeline of `opt_profile` or `pass_pipeline`.
To replace the entire pipeline, use `pass_pipeline` instead.

### Optimization Profiles

| Profile | LLVM pipeline | Description |
|---------|--------------|-------------|
| `conservative` | `default<O1>` | Minimal optimization; preserves IR structure |
| `default` | `default<O2>` with `-unroll-threshold=300` | What clang -O2 does for C BPF programs, including fully unrolling the bounded loops that C programs rely on it to unroll to pass the verifier. TinyGo's loops cost LLVM more than C's, so the threshold is O3's |
| `aggressive` | `default<O3>` | Maximum optimization |
| `verifier-safe` | (see below) | Inlines functions as the others do, but excludes loop unrolling and vectorization |

Every pipeline also runs with `-disable-loop-idiom-memset` and `-disable-loop-idiom-memcpy`, as `-fno-builtin` does for clang, so a loop that fills or copies memory stays a loop instead of becoming a call that BPF can't make.

A program whose loops the verifier accepts only unrolled, such as [`examples/rdns`](https://github.com/kyleseneker/tinybpf/tree/main/examples/rdns), needs `default` or `aggressive`.

The `verifier-safe` pipeline is defined in `internal/llvm/passes.go` as:

```
default<O0>,
cgscc(inline),
function(sroa, early-cse<memssa>, instcombine<no-verify-fixpoint>,
         simplifycfg<bonus-inst-threshold=4>, loop(loop-rotate), gvn, memcpyopt, dse, mem2reg,
         adce, sccp, instcombine<no-verify-fixpoint>, simplifycfg<bonus-inst-threshold=4>, adce)
```

`default<O0>` optimizes nothing: it lowers CO-RE accesses, which LLVM does only in a `default<...>` pipeline, and inlines the functions that must be. `inline` inlines small functions, as the verifier restricts what a function called by a BPF call can do: it can't return a pointer to its caller's stack or, on older kernels, leave a spin lock held. `loop-rotate` moves a loop's condition to its end, as Linux 6.1 and older reject a loop whose body falls through to a condition at its start. `memcpyopt` removes a copy of an array through another, each of which takes stack. `opt` runs the pipeline with `-passes-ep-pipeline-start=always-inline`, which lets inlined functions share stack, and with `-bpf-disable-serialize-icmp` and `-bpf-disable-avoid-speculation`, which let it remove a bounds check that the program's own makes redundant. A `pass_pipeline` without a `default<...>` runs after a `default<O0>` with these flags.

## Toolchain Fields

| Field | JSON key | Type | Default | Description |
|-------|----------|------|---------|-------------|
| LLVM directory | `llvm_dir` | string | | Common directory for the LLVM tools |
| llvm-link | `llvm_link` | string | | Path to `llvm-link` |
| opt | `opt` | string | | Path to `opt` |
| llc | `llc` | string | | Path to `llc` |
| llvm-ar | `llvm_ar` | string | | Path to `llvm-ar` |
| TinyGo | `tinygo` | string | | Path to `tinygo` (not prefixed by `llvm_dir`) |

### Tool Resolution

For each LLVM tool, the resolution order is:

1. Explicit tool field (e.g. `toolchain.llvm_link`)
2. `toolchain.llvm_dir` + tool basename (e.g. `/usr/lib/llvm-22/bin/llvm-link`); for `llvm-ar`, which only archive inputs need, only if `llvm_dir` has it
3. `PATH` lookup
4. The newest LLVM installed off `PATH`: Homebrew's `llvm` or `llvm@N` (`/opt/homebrew/opt`, `/usr/local/opt`), apt.llvm.org's `/usr/lib/llvm-N/bin`, or Fedora's `/usr/lib64/llvmN/bin`

TinyGo is not an LLVM tool, so `llvm_dir` does not apply to it: `toolchain.tinygo` > `tinygo` on `PATH`.

## Precedence

A flag that is given overrides the config file's value, which overrides the default. A list or map, such as `programs`, is overridden whole.

| Config field | CLI flag |
|-------------|----------|
| `build.output` | `--output` / `-o` |
| `build.cpu` | `--cpu` |
| `build.arch` | `--arch` |
| `build.programs` | `--program` and `--section` |
| `build.program_type` | `--program-type` |
| `build.opt_profile` | `--opt-profile` |
| `build.pass_pipeline` | `--pass-pipeline` |
| `build.custom_passes` | `--custom-pass` |
| `build.cache` | `--cache` |
| `build.timeout` | `--timeout` |
| `toolchain.llvm_dir` | `--llvm-dir` |
| `toolchain.llvm_link`, `opt`, `llc`, `llvm_ar`, `tinygo` | `--llvm-link`, `--opt`, `--llc`, `--llvm-ar`, `--tinygo` |

## Validation

A build checks its settings before it runs any tool, and reports every one that is wrong at once.

- **Keys**: An unknown key, such as a misspelled one, fails the build.
- **CPU**: Must be one of the BPF CPU versions `llc` knows, which builds for `generic` on any other.
- **Optimization profile**: Must be one of the [profiles](#optimization-profiles), in `opt_profile` or `--opt-profile`.
- **Timeout**: Must be a valid Go duration string and non-negative.
- **Pass pipeline and custom passes**: `opt` must run them, which it checks on an empty module before the build's first stage.
- **Section format**: When using `--section` flags, the format must be `name=section` with both sides non-empty.
- **Section names**: A program's section must be the section of a BPF program type, named as in libbpf (`kprobe/<function>`, `xdp`, `tracepoint/<category>/<event>`), and of `program_type`, if given. A misspelled one fails the build, with the nearest type's section suggested.
