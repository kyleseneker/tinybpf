# Debugging Verifier Rejections

The Linux verifier runs during program load. It checks the possible paths through the BPF instructions,
including register types, bounds, stack use, and outstanding references. [`tinybpf verify`](cli-reference.md#verify)
checks the object offline. Both the working and broken versions of the [tutorial](tutorial.md#when-the-verifier-says-no)
pass that check.

First locate the failing operation. A missing object, a CO-RE relocation error, or a failed
`link.Tracepoint` call needs a [different diagnosis](troubleshooting.md#load-and-attach-errors).
A load failure that wraps `*ebpf.VerifierError` is the place to start reading the verifier log.

## Get the Log

### With cilium/ebpf or a Generated Loader

By default, cilium/ebpf retries a failed program load with logging enabled. The error message contains a
summary. Print the wrapped verifier error with `%+v` for the full log. In the scaffold's `run` function,
use this block, adding `"errors"` and `"github.com/cilium/ebpf"` to the imports if needed.

```go
objs, err := Load()
if err != nil {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		fmt.Fprintf(os.Stderr, "%+v\n", ve)
	}
	return err
}
defer objs.Close()
```

For a [loader that takes a path](cli-reference.md#using-the-loader), call `loader.Load(objectPath)`
instead. The same error handling works with either loader. Use `%-20v` to print just the last 20 lines.

To compare an accepted program with a rejected one, request a log on the first load. For the
[tutorial](tutorial.md) command, use this in place of the load block.

```go
objs, err := LoadWithOptions(nil, &ebpf.CollectionOptions{
	Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelBranch},
})
if err != nil {
	return err
}
defer objs.Close()
fmt.Fprintln(os.Stderr, objs.Execcount.VerifierLog)
```

The first argument is the optional configuration callback. An external loader takes the object path
before that callback. Use `ebpf.LogLevelInstruction` for more detail. The
[attach-types example](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types)
shows the logs for several hooks.

### With bpftool

On Linux with bpffs mounted at `/sys/fs/bpf`, test the tutorial object independently of the Go command.
`bpftool prog load` loads the programs and pins the first one on success. It does not attach the tracepoint.
Use a fresh pin path and remove it after inspection.

```bash
pin_dir=$(sudo mktemp -d /sys/fs/bpf/execcount_XXXXXX) || exit 1
if sudo bpftool -d prog load build/execcount.bpf.o "$pin_dir/prog"; then
    sudo bpftool prog dump xlated pinned "$pin_dir/prog" linum
    sudo rm "$pin_dir/prog"
fi
sudo rmdir "$pin_dir"
```

`-d` includes libbpf diagnostics, useful when loading fails before verification. If your Go loader skips
programs, sets variables, or chooses attach targets, reproduce the error with that loader first. Loading the
unmodified object can take a different path.

## Find the Go Line

Read the last failing instruction and work backwards to the operation that produced the register in the
error. Here is a shortened log from the tutorial without its nil check.

```text
11: (85) call bpf_map_lookup_elem#1   ; R0=map_value_or_null(id=1,map=execs,ks=16,vs=8)
12: (b7) r1 = 1
13: (db) lock *(u64 *)(r0 +0) += r1
R0 invalid mem access 'map_value_or_null'
```

1. Instruction 13 writes through `R0`. The verifier still considers that register nullable.
2. Instruction 11 put the result of `bpf_map_lookup_elem` into `R0`. It can return nil for a missing key.
3. Check the result of `execs.Lookup(&comm)` before passing it to `atomic.AddUint64`. Use that same checked
   pointer for the update. A second lookup would produce a new nullable value.

Rebuild with `make generate` and `go build -o execcount .`. Inspect the fixed object on either build host.

```bash
llvm-objdump -d -S --no-show-raw-insn build/execcount.bpf.o
```

Look for the conditional jump between the helper and the add. On one build the relevant instructions were
as follows.

```text
11: call 0x1
12: if r0 == 0x0 goto +0x4 <execcount+0x88>
13: r1 = 0x1
14: lock *(u64 *)(r0 + 0x0) += r1
```

The object's BTF carries Go line text and import paths, including inlined helpers. Instruction numbers can
change with optimization, relocation, and loading. Match the section, source, and operations. For a program
already loaded, use `sudo bpftool prog dump xlated id <id> linum` to see the kernel's instructions.

## Common Rejections

| Log Contains | What to Check |
|--------------|---------------|
| `map_value_or_null` | Branch on the lookup result before dereferencing it. |
| `Unreleased reference` | Release a kfunc reference or submit or discard a reserved record on every path, including early returns. Check bounds before acquiring it. |
| `unbounded memory access` or `min value is negative` | Check both [bounds](writing-go-for-ebpf.md#bounds) on the length or offset. A maximum alone cannot rule out a negative signed value. |
| `invalid access to packet` | Compare the end of the entire [header](writing-go-for-ebpf.md#packets) with `data_end` before the read. |
| `dereference of modified ctx ptr` | Read and write each field directly, such as `(*T)(ctx).Field`, and index the context's arrays with constants. A pointer set to one of several fields has no fixed offset. |
| `back-edge` or `infinite loop detected` | Give the loop a provable bound or use a supported [kernel iterator](writing-go-for-ebpf.md#kernel-iterators). |
| `too complex` or `BPF program is too large` | Reduce branches inside loops, cap iteration counts, or isolate repeated work in a [global function](writing-go-for-ebpf.md#global-functions). |
| `combined stack size` | Check stack use across the call chain. Move large buffers to per-CPU maps and access them through a checked pointer. |
| `unknown func` | Check kernel support and whether the program type may call the helper or kfunc. |
| `GPL-restricted function` | Inspect the [program license](writing-go-for-ebpf.md#program-license) and use helpers permitted for that license. |

## BPF CPU Version

`--cpu` selects the BPF instruction set. `--arch` selects the target's register layout and syscall constants.
Neither option enables missing kernel features.

| `--cpu` | Instruction Examples |
|---------|----------------------|
| `v1` | Base instruction set |
| `v2` | Additional comparison and branch instructions |
| `v3` (default) | 32-bit ALU operations and jumps |
| `v4` | Signed division and remainder, byte swapping, sign-extending loads and moves, long jumps |

For an unsupported instruction, try a lower target such as `go tool tinybpf build --cpu v2 ./bpf`.
If the program needs signed division, use unsigned values where appropriate or select `v4` on a suitable
kernel (Linux 6.6+ for signed division). A particular instruction can require a newer kernel.
Set [`build.cpu`](config-reference.md#build-fields) in the project before re-running `make generate` so
the Makefile keeps your choice.

## Inspect What tinybpf Produced

Use `go tool tinybpf build --dump-ir --tmpdir ./debug ./bpf` to keep the inputs to code generation and the
numbered IR snapshots. [Inspecting a Build](architecture.md#inspecting-a-build) explains which files to compare.
When reporting a rejection, include the kernel version, program section, exact build flags, and the relevant
log with sensitive values removed.
