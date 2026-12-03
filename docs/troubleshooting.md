# Troubleshooting

## Setup issues

### LLVM version mismatch

**Symptom:** `tinybpf` fails at the `llvm-link` or `opt` stage with parse errors, or `tinybpf doctor` warns about version.

**Cause:** System LLVM must be >= TinyGo's bundled version (LLVM 22 for TinyGo 0.45). `tinygo version` prints the bundled LLVM.

**Fix:**

```bash
# Check your LLVM version:
llvm-link --version
```

On Ubuntu (which may default to an older LLVM), install a supported version from [apt.llvm.org](https://apt.llvm.org):

```bash
wget -qO- https://apt.llvm.org/llvm-snapshot.gpg.key | sudo tee /etc/apt/trusted.gpg.d/apt.llvm.org.asc > /dev/null
echo "deb http://apt.llvm.org/noble/ llvm-toolchain-noble-22 main" | sudo tee /etc/apt/sources.list.d/llvm-22.list
sudo apt-get update && sudo apt-get install -y llvm-22

# Point tinybpf to the versioned tools:
tinybpf build --llvm-link llvm-link-22 --opt opt-22 --llc llc-22 ./bpf
```

On macOS with Homebrew:

```bash
brew install llvm
```

Then add the LLVM bin directory to your `PATH` (the `make setup` script does this automatically).

### TinyGo rejects your Go version

**Symptom:** the `tinygo-compile` stage fails with `requires go version 1.19 through 1.25, got go1.26` (or similar).

**Cause:** each TinyGo release supports a fixed range of Go versions, and older TinyGo releases reject current Go.

**Fix:** upgrade to the latest TinyGo (0.45 accepts Go 1.26 through 1.27), or put a Go version the installed TinyGo supports first on `PATH`. See [Support Matrix](support-matrix.md) for tested versions.

### TinyGo not found

**Symptom:** `tinybpf doctor` reports `tinygo: (not found)`.

**Fix:** Install TinyGo from [tinygo.org/getting-started/install](https://tinygo.org/getting-started/install/). Verify with:

```bash
tinygo version
```

### `tinybpf doctor` reports failures

Run `tinybpf doctor`; each tool lists its resolved path and version. If a required tool (`llvm-link`, `opt`, `llc`) is missing, install LLVM or pass the path explicitly (`--llvm-link`, `--opt`, `--llc`).

## Build errors

`tinybpf` prints `error:` and what went wrong. When an external tool failed, it adds the command it ran and the tool's output, and most errors end with a `hint:` that says what to do. `--verbose` prints each step as it runs.

### A Go construct is not supported

```
error: Go maps are not supported in BPF programs (probe.go:20)
hint: BPF programs have no Go runtime: use a bpf.MapDef map for a Go map, ...
```

TinyGo compiles maps, `append`, `defer`, string comparison and conversion, `print`/`println`, channels, interfaces, and a `make` or `new` of a size known only at run time to calls into the Go runtime, which a BPF program does not have. The error names the construct and its line. A use inside a library function is reported at your call to it:

```
error: strings.HasPrefix is not supported in BPF programs: it needs internal/stringslite.HasPrefix at strings.go:521 (probe.go:22)
```

**Fix:** Use a `bpf.MapDef` map instead of a Go map, a fixed-size array instead of a slice that grows, and a `[N]byte` compared byte by byte instead of a string. See [Writing Go for eBPF](writing-go-for-ebpf.md#unsupported).

### Program sections

```
error: program prog has no section
```

Every program needs a section, from `build.programs` in `tinybpf.json` or from `--section prog=<section>`. A section that isn't a BPF program type's fails with the nearest one suggested, and a section for a name that isn't a function of the package fails too. See [Config Reference](config-reference.md#programs).

### `tinygo failed`

TinyGo could not compile the Go package. When TinyGo reports a Go error, such as a type error, its message has the file and line, and the hint says to fix it.

**Common causes:**
- Syntax or type errors in the Go source
- Missing build tags (`//go:build tinygo`)
- Package path is wrong or not a valid Go package
- A goroutine: a BPF program has no scheduler

**Fix:**
1. Verify the package compiles directly:
   ```bash
   tinygo build -gc=none -scheduler=none -panic=trap -opt=0 -o /dev/null ./bpf
   ```
2. If TinyGo is not on PATH, pass its location explicitly:
   ```bash
   tinybpf build --tinygo /path/to/tinygo ./bpf
   ```
3. Run `tinybpf doctor` to check your full toolchain.

### An LLVM tool is not found

```
error: finding llvm-link: exec: "llvm-link": executable file not found in $PATH
hint: install LLVM tools or pass --llvm-link explicitly
```

**Fix:** Install LLVM or provide explicit paths. See [LLVM version mismatch](#llvm-version-mismatch) above.

### Input files

`tinybpf link` could not read an input file: it extracts bitcode from a `.o`, expands a `.a` archive, or reads a `.ll` / `.bc` as it is.

**Common causes:**
- Unsupported input extension (only `.ll`, `.bc`, `.o`, `.a` are accepted).
- `.o` was produced without embedded bitcode, so it has no `.llvmbc` section.
- `.a` archive is empty or contains nothing `llvm-ar` can extract.

**Fix:** Pass IR-bearing inputs. For `.o` files compiled by Clang, use
`-flto=thin` or `-flto` so a `.llvmbc` section is present. For TinyGo
output, prefer `.ll` or `.bc` directly.

### `llvm-link failed`

The input IR modules could not be linked together.

**Common causes:**
- Input file is not valid LLVM IR (wrong file passed to `--input`)
- LLVM version mismatch (IR uses syntax the system LLVM cannot parse)
- Corrupt or truncated `.ll` / `.bc` file

**Fix:** Verify the input was produced by TinyGo (`tinygo build -o program.ll ...`), and check LLVM version compatibility.

### Errors from the IR transform

The transform turns TinyGo's IR into BPF IR. Most of its errors are about the program and say what to change, such as an unknown helper (with a "did you mean?" suggestion), a function that can panic marked `//go:noinline`, or a kernel struct field read that cannot be relocated. An error whose hint calls it a tinybpf bug is one: please report it with the Go source.

**Fix:**
1. Check that BPF helper declarations use recognized names (see [Writing Go for eBPF](writing-go-for-ebpf.md#supported-bpf-helpers)).
2. For `tinybpf link`, ensure the IR was compiled with the flags `tinybpf build` uses:
   ```bash
   tinygo build -gc=none -scheduler=none -panic=trap -opt=0 -o program.ll ./bpf
   ```
3. Use `--dump-ir` to see the IR after each transform pass.

### `opt failed`

The LLVM optimization pass failed.

**Fix:** Try a less aggressive optimization profile:

```bash
tinybpf build --opt-profile conservative ./bpf
```

Or inspect the intermediate IR with `--keep-temp` and `--tmpdir ./debug`.

### `llc failed`

BPF code generation failed. llc reports the Go file and line, and the hint says what BPF lacks:

- **Signed division or remainder** at the default `--cpu v3`: divide unsigned values, or build with `--cpu v4` (Linux 6.6 or later).
- **Floating point**: BPF has none; use integer arithmetic.
- **`memmove` or `memcpy`**: a `copy` of a length that isn't a constant, or of a large array, becomes a call BPF can't make. Copy a constant number of bytes, or copy in a bounded loop.
- **The 512-byte stack limit**: move large variables into a per-CPU array map.

**Fix:** For any other error, inspect the optimized IR (`03-optimized.ll` with `--keep-temp`) and file an issue if the IR looks correct but `llc` rejects it.

### Writing the output

`tinybpf` could not write the object to the output path.

**Common causes:**
- Output directory is not writable.
- Output path collides with a directory.

**Fix:** Check `--output` / `build.output`.

### BTF

`pahole -J` could not add BTF, or adding the BTF of the program's kfuncs failed.

**Common causes:**
- The program calls kfuncs but the object has no `.BTF` section. `llc` emits
  it from debug info, so this means debug info was stripped (for example
  TinyGo's `-no-debug`).
- `--btf` was passed, the object had no `.BTF`, and `pahole` is missing or
  older than the version that supports `-J`. Run `tinybpf doctor` to confirm.
- A kfunc is missing from the kernel's BTF, see
  [kfunc not found](#kfunc-not-found-in-kernel-btf).

On a host without kernel BTF, such as macOS, a program that calls kfuncs builds with a warning that the object has no BTF for them, which loaders need.

**Fix:** Keep debug info in the build, or build on a Linux host with
`CONFIG_DEBUG_INFO_BTF=y` if you need kfunc resolution at load time.

### ELF validation

The output file is not a valid BPF ELF object, or its BTF has names the kernel rejects.

**Fix:** This usually indicates a problem in an earlier step; an error that calls itself a tinybpf bug is one. Use `--keep-temp --verbose` and inspect each intermediate file. The output should be `ELF 64-bit LSB relocatable, eBPF`.

### kfunc not found in kernel BTF

When kfunc resolution fails, the build stops with an error like:

```
error: kfunc "bpf_task_from_pid" not found in kernel BTF: type name bpf_task_from_pid: not found
hint: ensure the kernel registers it (kernel >= 6.1 for task kfuncs)
```

**Common causes:**
- The kfunc name does not match a kernel BTF `FUNC` entry (typo, or the
  kfunc was added in a newer kernel than the build host runs).
- Kernel was built without `CONFIG_DEBUG_INFO_BTF=y`.

**Fix:**

- Confirm the kfunc name matches the kernel BTF entry exactly: the
  `bpfKfunc` Go prefix is stripped and the rest is converted to
  snake_case. `bpfKfuncBpfTaskFromPid` -> `bpf_task_from_pid`.
- Build on a Linux host with kernel BTF available, or downgrade to a kernel
  that registers the kfunc you need (task kfuncs require kernel >= 6.1).

## Verifier issues

After `tinybpf` produces a `.o` file, the Linux kernel's BPF verifier must accept it at load time. Verifier rejections are independent of `tinybpf` and depend on kernel version, program type, and the specific instructions in the program.

### Debugging verifier failures

1. **Load with verbose output:**
   ```bash
   bpftool prog load program.o /sys/fs/bpf/test 2>&1
   ```

2. **Inspect with detailed verifier log:**
   ```bash
   bpftool -d prog load program.o /sys/fs/bpf/test
   ```

3. **Inspect intermediates:** Use `--keep-temp --tmpdir ./debug` to preserve all pipeline artifacts and examine the IR at each stage.

### Common verifier rejections

Wording in the table below is approximate; exact strings vary across kernel
versions. Match on the keywords, not the punctuation.

| Rejection | Likely cause | Fix |
|-----------|-------------|-----|
| `unreachable insn` | Dead code after a return | Simplify control flow; avoid unreachable paths |
| `invalid mem access` | Dereferencing a pointer without null check | Add bounds/null checks before pointer use |
| `back-edge from insn` | Unbounded loop | Use bounded `for` loops with a fixed iteration count |
| `R0 !read_ok` | Missing return value | Ensure all paths return `int32` |
| `helper call is not allowed in probe` (or similar) | Helper requires a GPL-licensed program | tinybpf injects `license = "GPL"` by default; do not override unless you know your helpers permit it |

### BPF CPU version

If the verifier rejects instructions, try a different BPF CPU version. Each
level adds new instructions; the kernel must support them:

| `--cpu` | Adds | Minimum kernel |
|---------|------|----------------|
| `v1` | base BPF instruction set | 3.18 |
| `v2` | jump-with-immediate, signed compare | 4.14 |
| `v3` (default) | ALU32, JMP32, zero-extension | 5.1 |
| `v4` | bswap, sign-extension load/move, gotol | 6.6 |

```bash
tinybpf build --cpu v2 ./bpf   # more conservative instruction set
tinybpf build --cpu v3 ./bpf   # default
tinybpf build --cpu v4 ./bpf   # requires kernel 6.6+
```

## Platform-specific

### macOS

The `tinybpf` pipeline (through `llc`) works on macOS for development and compilation. Loading BPF programs into the kernel requires Linux. Use the QEMU VM workflow for end-to-end validation:

```bash
make vm          # create and boot Ubuntu VM
make sync        # sync repo into VM
# inside VM:
cd ~/tinybpf
sudo make setup  # install toolchain
sudo make e2e    # full validation
```

### Syscall entry tracepoint programs only run on CPU 0

**Symptom:** a program on a `syscalls/sys_enter_*` tracepoint (for example `sys_enter_execve`, `sys_enter_openat`, or `sys_enter_connect`) misses most events, while `sys_exit_*` programs see them all. Pinning the traced process to CPU 0 (`taskset -c 0 ...`) makes the events appear.

**Cause:** a kernel regression in some stable 7.0 kernels, including Ubuntu's 7.0 cloud kernels on GitHub-hosted runners ([Ubuntu LP#2170225](https://bugs.launchpad.net/bugs/2170225), [runner-images#15003](https://github.com/actions/runner-images/issues/15003)). For syscalls whose arguments include user pointers, the kernel only calls the BPF program on the CPU where the loader opened the tracepoint's perf event, which is CPU 0 for both libbpf and cilium/ebpf. It is not specific to tinybpf.

**Fix:** use a kernel without the bad backport. If you cannot, attach to the `raw_syscalls/sys_enter` raw tracepoint and filter by syscall number, or use a kprobe on the syscall wrapper.

### Ubuntu 24.04

Ubuntu 24.04 ships LLVM 18 by default. TinyGo 0.45.x requires LLVM 22+. See [LLVM version mismatch](#llvm-version-mismatch) for installation instructions.

## Debugging summary

### Debugging flags

| Flag | Purpose |
|------|---------|
| `--verbose` / `-v` | Print each pipeline stage with commands and timing |
| `--dump-ir` | Write numbered `.ll` file after each transform pass, into `dump-ir/` in the intermediates directory |
| `--keep-temp` | Preserve all intermediate files |
| `--tmpdir <dir>` | Set a specific directory for intermediates |

### Debugging commands

| Command | Purpose |
|---------|---------|
| `tinybpf doctor` | Diagnose toolchain installation |
| `tinybpf verify` | Validate a BPF ELF object offline |
