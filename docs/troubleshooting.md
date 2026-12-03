# Troubleshooting

## Setup issues

### LLVM version mismatch

**Symptom:** `tinybpf` fails at the `llvm-link` or `opt` stage with parse errors, or `tinybpf doctor` warns about version.

**Cause:** System LLVM must be >= TinyGo's bundled version (LLVM 22 for TinyGo 0.44). `tinygo version` prints the bundled LLVM.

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

**Fix:** upgrade to the latest TinyGo (0.44 accepts Go 1.25 through 1.27), or put a Go version the installed TinyGo supports first on `PATH`. See [Support Matrix](support-matrix.md) for tested versions.

### TinyGo not found

**Symptom:** `tinybpf doctor` reports `tinygo: (not found)`.

**Fix:** Install TinyGo from [tinygo.org/getting-started/install](https://tinygo.org/getting-started/install/). Verify with:

```bash
tinygo version
```

### `tinybpf doctor` reports failures

Run `tinybpf doctor`; each tool lists its resolved path and version. If a required tool (`llvm-link`, `opt`, `llc`) is missing, install LLVM or pass the path explicitly (`--llvm-link`, `--opt`, `--llc`).

## Build errors

### Stage `tinygo-compile` -- TOOL_EXECUTION_FAILED

TinyGo could not compile the Go package.

**Common causes:**
- Syntax or type errors in the Go source
- Missing build tags (`//go:build tinygo`)
- Package path is wrong or not a valid Go package
- TinyGo not found on PATH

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

## Pipeline errors

`tinybpf` reports errors as structured diagnostics with a stage name, error code, and remediation hint. The stage tells you where in the pipeline the failure occurred.

### Stage `discover-tools` -- TOOL_NOT_FOUND

One or more required LLVM binaries could not be found on `PATH`.

```
stage "discover-tools" failed [TOOL_NOT_FOUND]: llvm-link: ...
--- hint ---
install LLVM tools or pass --llvm-link explicitly
```

**Fix:** Install LLVM or provide explicit paths. See [LLVM version mismatch](#llvm-version-mismatch) above.

### Stage `input-normalization` -- INPUT_FAILED

`tinybpf` could not normalize an input file (extract bitcode from a `.o`,
expand a `.a` archive, or stage a raw `.ll` / `.bc`).

**Common causes:**
- Unsupported input extension (only `.ll`, `.bc`, `.o`, `.a` are accepted).
- `.o` was produced without embedded bitcode and `llvm-objcopy` cannot
  extract a `.llvmbc` section.
- `.a` archive is empty or contains nothing `llvm-ar` can extract.

**Fix:** Pass IR-bearing inputs. For `.o` files compiled by Clang, use
`-flto=thin` or `-flto` so a `.llvmbc` section is present. For TinyGo
output, prefer `.ll` or `.bc` directly.

### Stage `llvm-link` -- TOOL_EXECUTION_FAILED

The input IR modules could not be linked together.

**Common causes:**
- Input file is not valid LLVM IR (wrong file passed to `--input`)
- LLVM version mismatch (IR uses syntax the system LLVM cannot parse)
- Corrupt or truncated `.ll` / `.bc` file

**Fix:** Verify the input was produced by TinyGo (`tinygo build -o program.ll ...`), and check LLVM version compatibility.

### Stage `transform` -- TOOL_EXECUTION_FAILED

The IR rewrite step failed. This is the `tinybpf`-specific transformation that converts TinyGo IR to BPF-compatible IR.

**Common causes:**
- Input IR was not produced by TinyGo (or was compiled without `-gc=none -scheduler=none -panic=trap -opt=0`)
- Input uses an unrecognized BPF helper name (error includes "did you mean?" suggestions)
- A `bpfKfunc`-prefixed extern does not match any kernel BTF `FUNC` entry on the build host (see [kfunc not found](#kfunc-not-found-in-kernel-btf))
- IR structure does not match expected TinyGo output patterns

**Fix:**
1. Ensure your TinyGo compilation uses the correct flags:
   ```bash
   tinygo build -gc=none -scheduler=none -panic=trap -opt=0 -o program.ll ./bpf
   ```
2. Check that BPF helper declarations use recognized names (see [Writing Go for eBPF](writing-go-for-ebpf.md#supported-bpf-helpers)).
3. If using `bpfKfunc`-prefixed externs, ensure the name matches a kernel BTF `FUNC` entry (`bpfKfuncBpfTaskFromPid` resolves to `bpf_task_from_pid`).
4. Use `--keep-temp` to inspect the linked IR before transformation.
5. Use `--dump-ir` to see the IR after each transform pass and isolate which pass introduced the problem.

### Stage `opt` -- TOOL_EXECUTION_FAILED

The LLVM optimization pass failed.

**Fix:** Try a less aggressive optimization profile:

```bash
tinybpf build --opt-profile conservative ./bpf
```

Or inspect the intermediate IR with `--keep-temp` and `--tmpdir ./debug`.

### Stage `llc` -- TOOL_EXECUTION_FAILED

BPF code generation failed.

**Common causes:**
- The IR contains constructs the BPF backend cannot lower (floating point, unsupported instructions)
- The transform step did not fully clean up non-BPF constructs

**Fix:** Inspect the optimized IR (`03-optimized.ll` in the temp directory) and check for constructs listed in [unsupported features](writing-go-for-ebpf.md#unsupported). File an issue if the IR looks correct but `llc` rejects it.

### Stage `finalize` -- FINALIZE_FAILED

`tinybpf` could not write the codegen object to the output path.

**Common causes:**
- Output directory is not writable.
- Output path collides with a directory.

**Fix:** Check `--output` / `build.output`. Run with `--verbose` to see the
exact path being written.

### Stage `btf` -- BTF_FAILED

`pahole -J` could not inject BTF, or the kfunc BTF augmentation step
failed.

**Common causes:**
- The program calls kfuncs but the object has no `.BTF` section. `llc` emits
  it from debug info, so this means debug info was stripped (for example
  TinyGo's `-no-debug`).
- `--btf` was passed, the object had no `.BTF`, and `pahole` is missing or
  older than the version that supports `-J`. Run `tinybpf doctor` to confirm.
- A kfunc is missing from the kernel's BTF, see
  [kfunc not found](#kfunc-not-found-in-kernel-btf).
- Building on a host without `/sys/kernel/btf/vmlinux` (macOS): kfunc
  augmentation is skipped and produces a notice in `--verbose`.

**Fix:** Keep debug info in the build, or build on a Linux host with
`CONFIG_DEBUG_INFO_BTF=y` if you need kfunc resolution at load time.

### Stage `elf-validate` -- ELF_VALIDATION_FAILED

The output file is not a valid BPF ELF object.

**Fix:** This usually indicates a problem in an earlier stage. Use `--keep-temp --verbose` and inspect each intermediate file. The output should be `ELF 64-bit LSB relocatable, eBPF`.

### kfunc not found in kernel BTF

When kfunc resolution fails the BTF stage emits an error like:

```
stage "btf" failed: kfunc "bpf_task_from_pid" not found in kernel BTF
--- hint ---
ensure the kernel registers it (kernel >= 6.1 for task kfuncs)
```

**Common causes:**
- The kfunc name does not match a kernel BTF `FUNC` entry (typo, or the
  kfunc was added in a newer kernel than the build host runs).
- Building on a host without `/sys/kernel/btf/vmlinux` (e.g. macOS) -- the
  augmentation step is silently skipped, and the resulting object will not
  load on a Linux target that expects the kfunc.
- Kernel was built without `CONFIG_DEBUG_INFO_BTF=y`.

**Fix:**

- Confirm the kfunc name matches the kernel BTF entry exactly: the
  `bpfKfunc` Go prefix is stripped and the rest is converted to
  snake_case. `bpfKfuncBpfTaskFromPid` -> `bpf_task_from_pid`.
- Build on a Linux host with kernel BTF available, or downgrade to a kernel
  that registers the kfunc you need (task kfuncs require kernel >= 6.1).
- See `internal/pipeline/btf.go` for the augmentation logic.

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

Ubuntu 24.04 ships LLVM 18 by default. TinyGo 0.44.x requires LLVM 22+. See [LLVM version mismatch](#llvm-version-mismatch) for installation instructions.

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
