# Config Reference

Store shared settings in `tinybpf.json`. The [CLI](cli-reference.md) supplies the input package or IR files
on each invocation. When building from Go, [load the file explicitly](#building-from-go).

## Auto-Discovery

`build`, `link`, and `doctor` look for `tinybpf.json` in the current working directory, then each parent up to the
one with the module's `go.mod`. Outside a module, they look only in the working directory. The first match wins.
Without a file, defaults and CLI flags apply. Use `--config` to select a file directly.

A config can name the programs these commands run, in its [toolchain fields](#toolchain-fields). In a repository you
don't trust, read its `tinybpf.json` first, as you would a Makefile.

```bash
tinybpf build --config configs/dev.json ./bpf
```

In that command, `./bpf` and `configs/dev.json` are relative to the working directory. If the file contains
`"output": "build/probe.bpf.o"`, the object goes to `configs/build/probe.bpf.o`. Passing `-o build/probe.bpf.o`
on the command line puts it in the working directory's `build/` instead.

## Schema

The [first probe](getting-started.md#build-your-first-probe) needs only an output path and a program mapping.

```json
{
  "build": {
    "output": "build/my_probe.bpf.o",
    "programs": {
      "my_probe": "tracepoint/syscalls/sys_enter_execve"
    }
  }
}
```

All keys are optional. For a typical Go program, supply its section here or with `--section`. Keep
machine-specific tool paths out of shared config unless the paths are the same for everyone.

## Build Fields

| Field | JSON key | Type | Default | Description |
|-------|----------|------|---------|-------------|
| Output | `output` | string | `"bpf.o"` | Output ELF path |
| CPU | `cpu` | string | `"v3"` | BPF CPU version for `llc -mcpu`: `generic`, `probe`, `v1`, `v2`, `v3`, or `v4` |
| Architecture | `arch` | string | `$GOARCH`, or the host's | Architecture of the kernels the object is for: `"amd64"` or `"arm64"`. Used by `tinybpf build` |
| Programs | `programs` | map[string]string | every exported function | Each program, an exported function, and its ELF section |
| Program type | `program_type` | string | | Fail unless every program is of this type, such as `kprobe`, `xdp`, or `tc` |
| Optimization profile | `opt_profile` | string | `"default"` | Named optimization profile |
| Pass pipeline | `pass_pipeline` | string | | `opt` pass pipeline to run in place of the profile's |
| Custom passes | `custom_passes` | []string | | LLVM function passes to append |
| Cache | `cache` | bool | `true` | Enable the content-addressed build cache |
| Timeout | `timeout` | string | `"30s"` | Timeout for each tool invocation as a Go duration. Zero leaves the default in effect. |

### Programs

Use the name from `//export` as the key and a libbpf-style ELF section as the value. The section tells a
loader which type of program to load. For many hooks the command must also supply the attachment target.

| Section | What to Attach |
|---------|----------------|
| `tracepoint/sched/sched_process_exec` | `link.Tracepoint("sched", "sched_process_exec", prog, nil)` |
| `kprobe/do_unlinkat` | A kprobe on `do_unlinkat` if the target kernel exposes it |
| `xdp` | An XDP link on a network interface selected by the loader |
| `fentry/do_unlinkat` | A tracing link targeting the function named in the section |

See [Program Sections](support-matrix.md#program-sections) for all of them.

One object can hold several program types. For example, a package with two entry points could use this file.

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

An explicit `programs` map selects the named entry points. Otherwise tinybpf starts from exported functions.
Programs referenced by `bpf.ProgArray` or `bpf.StructOps` are also kept. Each entry needs a section, which
can already be present in linked IR. A struct_ops member defaults to `struct_ops/<name>`. Use
`struct_ops.s/<name>` for a [sleepable operation](writing-go-for-ebpf.md#struct_ops).

To build just the second entry, pass `tinybpf build --section xdp_filter=xdp ./bpf`. Using `--program xdp_filter`
alone would also discard the file's mappings, leaving that entry without an assigned section.

### Custom Passes

`custom_passes` appends LLVM function passes after the selected pipeline, in order. For instance,
`simplifycfg<bonus-inst-threshold=4>` passes parameters to `simplifycfg`. Use `pass_pipeline` for passes
of other kinds, such as the call-graph pass `inline`.

```json
{
  "build": {
    "opt_profile": "conservative",
    "custom_passes": ["instcombine", "adce"]
  }
}
```

### Optimization Profiles

Start with `default`. If a kernel rejects a loop, inspect the [verifier log](verifier-debugging.md) and
compare the generated instructions before changing the profile. No profile guarantees acceptance.

| Profile | LLVM Pipeline | When to Use It |
|---------|---------------|----------------|
| `default` | `default<O2>` with `-unroll-threshold=300` | General use, including bounded loops that need full unrolling |
| `conservative` | `default<O1>` | Compare the output with fewer optimizations |
| `aggressive` | `default<O3>` | Try more aggressive optimization and check the resulting program size |
| `verifier-safe` | Selected passes after `default<O0>` | Keep loops intact and avoid vectorization |

The [rdns example](https://github.com/kyleseneker/tinybpf/tree/main/examples/rdns) relies on unrolling.
Use `default` or `aggressive` for it. The `verifier-safe` pipeline still inlines small functions, rotates
loops, and removes redundant copies to limit stack use.

A nonempty `pass_pipeline` takes precedence over `opt_profile`, even if you passed the profile on the
command line. When a custom pipeline lacks `default<...>` and `lto-pre-link<...>`, tinybpf first runs
`default<O0>` for BPF target passes such as CO-RE lowering. It disables loop idiom recognition for
`memset` and `memcpy` to keep variable-length copies and fills from turning into unsupported calls.
See [passes.go](https://github.com/kyleseneker/tinybpf/blob/main/internal/llvm/passes.go) for the exact flags and order.

## Toolchain Fields

Relative paths in `toolchain.llvm_dir` and tool paths that contain a slash resolve from the config file's
directory. A bare executable name such as `llc-22` is resolved on `PATH`.

```json
{
  "toolchain": {
    "llvm_dir": "/usr/lib/llvm-22/bin",
    "tinygo": "/usr/local/bin/tinygo"
  }
}
```

| Field | JSON key | Type | Default | Description |
|-------|----------|------|---------|-------------|
| LLVM directory | `llvm_dir` | string | | Common directory for the LLVM tools |
| llvm-link | `llvm_link` | string | | Path to `llvm-link` |
| opt | `opt` | string | | Path to `opt` |
| llc | `llc` | string | | Path to `llc` |
| llvm-ar | `llvm_ar` | string | | Path to `llvm-ar` |
| TinyGo | `tinygo` | string | | Path to `tinygo` (not prefixed by `llvm_dir`) |

### Tool Resolution

For each LLVM tool, tinybpf tries the specific tool setting first, then `llvm_dir`, then `PATH`, then
the newest installation it finds in Homebrew, apt.llvm.org, or Fedora LLVM directories. Setting `llvm_dir`
requires that directory to contain the required tools unless you override them individually. For `llvm-ar`,
discovery can continue if it is absent. TinyGo uses its own setting or `PATH`.

## Precedence

Flags override the matching fields in the file. Lists and maps are replaced in full. Fields are independent,
so `--llvm-dir` does not clear a configured `toolchain.llc`. Empty strings and zero durations leave prior
values in effect. `--cache=false` explicitly disables caching.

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

Unknown JSON keys and malformed durations fail while reading the file. The build checks the CPU, target
architecture for package builds, profile, explicit program sections, and nonnegative timeouts before running
any tools. It checks custom passes with `opt` on an empty module. Matching a section to a real entry point
requires the compiled program. A successful build still needs [kernel verification](verifier-debugging.md).

## Building from Go

`tinybpf.Build` uses its `Config` and the built-in defaults. To build the first probe with its JSON settings,
call this function from a build tool running in the project root.

```go
package buildtool

import (
	"context"
	"os"

	"github.com/kyleseneker/tinybpf"
)

func Compile(ctx context.Context) (*tinybpf.Result, error) {
	cfg, err := tinybpf.LoadConfig("tinybpf.json")
	if err != nil {
		return nil, err
	}
	cfg.Package = "./bpf"
	cfg.Stderr = os.Stderr
	return tinybpf.Build(ctx, cfg)
}
```

Use `tinybpf.FindConfig(".")` for the CLI's search. An empty path means it found no file.
Set exactly one of `Package` and `Inputs`. For a build without JSON, supply `Programs` in the
[Go config](https://github.com/kyleseneker/tinybpf#library-usage). `Config.Override` applies nonzero fields,
replacing whole slices and maps. Set `cfg.Cache = new(false)` to disable caching.

When `ctx` is done, `Build` stops the running tool and returns the context's error.

On success, `Result.Output` names the validated file and `Programs` and `Maps` list its contents.
`Result.TempDir` names the intermediate directory if you set `KeepTemp`, `DumpIR`, or `TempDir`.
For progress output, set `Verbose` and `Stdout`. Both output streams default to `io.Discard`.
