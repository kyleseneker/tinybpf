# Config Reference

`tinybpf.json` stores project-level build settings. The CLI auto-discovers this file by walking parent directories from the current working directory (like `go.mod`). CLI flags override config values for one-off invocations.

## Auto-discovery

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
    "btf": true,
    "cache": true,
    "timeout": "30s",
    "programs": {
      "handle_connect": "tracepoint/syscalls/sys_enter_connect"
    },
    "custom_passes": ["inline", "dce"]
  },
  "toolchain": {
    "llvm_dir": "/usr/lib/llvm-22/bin",
    "tinygo": "/usr/local/bin/tinygo"
  }
}
```

All fields are optional.

Relative paths are relative to the directory of `tinybpf.json`, not the working directory, so a build run from anywhere in the project writes the same file: `build.output`, `toolchain.llvm_dir`, and each tool path that has a `/`. A tool given by name alone, such as `"llc": "llc-22"`, is looked up on `PATH`.

## Build fields

| Field | JSON key | Type | Default | Description |
|-------|----------|------|---------|-------------|
| Output | `output` | string | `"bpf.o"` | Output ELF path |
| CPU | `cpu` | string | `"v3"` | BPF CPU version for `llc -mcpu` |
| Architecture | `arch` | string | `$GOARCH`, or the host's | Architecture of the kernels the object is for: `"amd64"` or `"arm64"`. Used by `tinybpf build` |
| Optimization profile | `opt_profile` | string | `"default"` | Named optimization profile |
| BTF | `btf` | bool (optional) | `false` | Generate `.BTF` with `pahole` when `llc` did not emit one. Omit to inherit CLI default. |
| Cache | `cache` | bool (optional) | `true` | Enable content-addressed build cache. Omit to inherit CLI default. |
| Timeout | `timeout` | string | `"30s"` | Per-stage timeout (Go duration format) |
| Programs | `programs` | map[string]string | | Program function name to ELF section mapping |
| Custom passes | `custom_passes` | []string | | Additional LLVM opt passes to append |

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

When omitted, programs are auto-detected from exported functions. Every program needs a section, from here or from `--section`, except a struct_ops program, whose section comes from the `bpf.StructOps` variable that holds it. A program without a section, or a section for a name that isn't a function of the package, fails the build.

### Custom passes

Additional LLVM opt passes appended to the optimization pipeline. Each pass
name is validated against `^-?[a-zA-Z][a-zA-Z0-9-]*(<[a-zA-Z0-9=,;-]*>)?$`
(see `internal/llvm/passes.go`). The "Prohibited characters" list in
[Validation](#validation) below applies to the top level only -- `;` *is*
allowed inside the angle brackets so multi-argument pass options work.

```json
{
  "build": {
    "custom_passes": ["inline", "instcombine"]
  }
}
```

Custom passes are appended regardless of `opt_profile`. `build.custom_passes`
is always applied from config when present; there is no flag-based override.
To replace the entire pipeline, use the `--pass-pipeline` CLI flag instead.

`pass_pipeline` is available only as a CLI flag (`--pass-pipeline`); it is
not a config field by design.

### Optimization profiles

| Profile | LLVM pipeline | Description |
|---------|--------------|-------------|
| `conservative` | `default<O1>` | Minimal optimization; preserves IR structure |
| `default` | `default<O2>` with `-unroll-threshold=300` | What clang -O2 does for C BPF programs, including fully unrolling the bounded loops that C programs rely on it to unroll to pass the verifier. TinyGo's loops cost LLVM more than C's, so the threshold is O3's |
| `aggressive` | `default<O3>` | Maximum optimization |
| `verifier-safe` | (see below) | Excludes loop unrolling and vectorization |

The `verifier-safe` pipeline is defined in `internal/llvm/passes.go` as:

```
function(sroa, early-cse<memssa>, instcombine<no-verify-fixpoint>,
         simplifycfg<bonus-inst-threshold=4>, gvn, dse, mem2reg, adce,
         sccp, instcombine<no-verify-fixpoint>, simplifycfg<bonus-inst-threshold=4>, adce)
```

## Toolchain fields

| Field | JSON key | Type | Default | Description |
|-------|----------|------|---------|-------------|
| LLVM directory | `llvm_dir` | string | | Common directory for the LLVM tools |
| llvm-link | `llvm_link` | string | | Path to `llvm-link` |
| opt | `opt` | string | | Path to `opt` |
| llc | `llc` | string | | Path to `llc` |
| llvm-ar | `llvm_ar` | string | | Path to `llvm-ar` |
| llvm-objcopy | `llvm_objcopy` | string | | Path to `llvm-objcopy` |
| pahole | `pahole` | string | | Path to `pahole` |
| TinyGo | `tinygo` | string | | Path to `tinygo` (not prefixed by `llvm_dir`) |

### Tool resolution

For each LLVM tool, the resolution order is:

1. Explicit tool field (e.g. `toolchain.llvm_link`)
2. `toolchain.llvm_dir` + tool basename (e.g. `/usr/lib/llvm-22/bin/llvm-link`); for `llvm-ar` and `llvm-objcopy`, which only some inputs need, only if `llvm_dir` has them
3. `PATH` lookup
4. The newest LLVM installed off `PATH`: Homebrew's `llvm` or `llvm@N` (`/opt/homebrew/opt`, `/usr/local/opt`), apt.llvm.org's `/usr/lib/llvm-N/bin`, or Fedora's `/usr/lib64/llvmN/bin`

`pahole` and TinyGo are not LLVM tools, so `llvm_dir` does not apply to them: `toolchain.pahole` > `pahole` on `PATH`, and `toolchain.tinygo` > `tinygo` on `PATH`.

## Precedence

CLI flags always override config file values. For each field, the config value is only used when the corresponding CLI flag is not set.

| Config field | CLI flag | Behavior |
|-------------|----------|----------|
| `build.output` | `--output` / `-o` | Flag wins if set |
| `build.cpu` | `--cpu` | Flag wins if set |
| `build.arch` | `--arch` | Flag wins if set |
| `build.opt_profile` | `--opt-profile` | Flag wins if set |
| `build.btf` | `--btf` | Flag wins if set |
| `build.cache` | `--cache` | Flag wins if set |
| `build.timeout` | `--timeout` | Flag wins if set |
| `build.programs` | `--program` + `--section` | Flags win if set |
| `build.custom_passes` | *(none)* | Always applied from config; no flag override |
| *(none)* | `--program-type` | CLI-only flag |
| *(none)* | `--pass-pipeline` | CLI-only flag |
| `toolchain.*` | `--llvm-link`, `--opt`, etc. | Flag wins if set |

## Validation

- **Keys**: An unknown key, such as a misspelled one, fails the build.
- **Optimization profile**: Must be one of the [profiles](#optimization-profiles), in `opt_profile` or `--opt-profile`.
- **Timeout**: Must be a valid Go duration string and non-negative.
- **Custom passes**: Each pass is validated against a strict pattern. Prohibited characters: `/ \ $ \` | ; & ( ) { } [ ] ! ~`.
- **Section format**: When using `--section` flags, the format must be `name=section` with both sides non-empty.
- **Section names**: A program's section must be the section of a BPF program type, named as in libbpf (`kprobe/<function>`, `xdp`, `tracepoint/<category>/<event>`). A misspelled one fails the build, with the nearest type's section suggested.
