# Debugging Verifier Rejections

The kernel's verifier checks every path through a program when it is loaded and rejects one it cannot prove safe. `tinybpf` checks what it can when it builds, but the verifier's checks depend on the kernel, the program type, and the values it can prove, so some problems show only at load. Every object `tinybpf` builds maps each instruction to the Go line it came from, so a rejection can be traced to the Go code.

## Get the Log

### With cilium/ebpf or a Generated Loader

cilium/ebpf loads a program without the verifier's log and, if the load fails, loads it again with the log, so the error carries it. The error's message has only the log's last lines; print all of it with `%+v`:

```go
objs, err := loader.Load(objectPath)
if err != nil {
    var ve *ebpf.VerifierError
    if errors.As(err, &ve) {
        fmt.Fprintf(os.Stderr, "%+v\n", ve) // the whole log; %-20v prints its last 20 lines
    }
    return err
}
```

To get the log of a program the verifier accepts, or more detail, set a log level with the `LoadWithOptions` that `tinybpf generate` emits. The program's log is then in its `VerifierLog` field:

```go
objs, err := loader.LoadWithOptions(objectPath, nil, &ebpf.CollectionOptions{
    Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelBranch}, // or ebpf.LogLevelInstruction for every instruction
})
```

The [`attach-types`](https://github.com/kyleseneker/tinybpf/tree/main/examples/attach-types) example prints its programs' logs this way.

### With bpftool

```bash
sudo bpftool prog load build/probe.bpf.o /sys/fs/bpf/probe     # prints the log if the verifier rejects a program
sudo bpftool -d prog load build/probe.bpf.o /sys/fs/bpf/probe  # adds libbpf's debug output
```

`bpftool prog load` loads every program in the object and pins the first.

## Find the Go Line

In the log, the kernel prints each Go line before the instructions it compiled to, after a `;`, and on recent kernels with its file and line. The rejection is at the last instruction the log shows.

To see the whole program the same way, disassemble the object with its source:

```bash
llvm-objdump -d -S --no-show-raw-insn build/minimal.bpf.o
```

```
0000000000000000 <handle_tp>:
; 	pid := int32(bpf.GetCurrentPidTgid() >> 32)
       0:	call 0xe
; 	if pid != myPid {
       1:	r1 = 0x0 ll
       3:	w1 = *(u32 *)(r1 + 0x0)
; 	pid := int32(bpf.GetCurrentPidTgid() >> 32)
       4:	r2 = r0
       5:	r2 >>= 0x20
       6:	if w1 == w2 goto +0x2 <handle_tp+0x48>
       7:	w0 = 0x0
       8:	exit
```

The object's BTF holds the text of each line, with its file named by import path, such as `github.com/x/y/bpf/prog.go`, so this needs neither the source nor the machine that built the object.

The numbers on the left are the instruction numbers the verifier uses for the program's own instructions. For a loaded program, `bpftool prog dump xlated id <id> linum` shows the instructions the kernel runs with their Go file and line.

## Common Rejections

The wording varies across kernel versions; match on the keywords.

| Rejection | Likely cause | Fix |
|-----------|--------------|-----|
| `invalid mem access 'map_value_or_null'` | A map lookup's result used without a nil check | `if p == nil { return 0 }` before using it |
| `Unreleased reference` | A reserved ring buffer record, or another reference, not released on some path, such as one where a panic or Go's index check ends the program | Submit or discard it on every path, and check indexes yourself before reserving |
| `unbounded memory access` or `min value is negative` | A length or an offset without a bound the verifier can prove | A [bound](writing-go-for-ebpf.md#bounds), such as `min(n, 64)` |
| `invalid access to packet` | An XDP or TC program reading the packet past what it compared against `data_end` | Compare the end of each read against `data_end` first |
| `dereference of modified ctx ptr` | The context read through a pointer computed from it | Read the context as a struct at its own address, as in `(*T)(ctx).Field` |
| `back-edge`, `infinite loop detected`, `The sequence of 8193 jumps is too complex`, or `BPF program is too large` | A loop whose bound the verifier cannot prove | A constant bound, a variable bound capped by one (`i < n && i < 64`), `bpf.For`, or `bpf.CanLoop` |
| `combined stack size of N calls is ... Too large` | Functions on one call path that together use over 512 bytes of stack | Move large variables into a per-CPU array map |
| `unknown func` | A helper the program type cannot call | Use a helper that program type allows, or another program type |
| `cannot call GPL-restricted function from non-GPL compatible program` | A license the helper does not allow | `tinybpf` adds a `GPL` license unless the program declares its own with `//go:section license`; keep it GPL-compatible |

## BPF CPU Version

If the verifier rejects an instruction the kernel does not have, build for an older BPF CPU version. Each adds instructions, and the kernel must support them:

| `--cpu` | Adds | Minimum kernel |
|---------|------|----------------|
| `v1` | base BPF instruction set | 3.18 |
| `v2` | jump-with-immediate, signed compare | 4.14 |
| `v3` (default) | ALU32, JMP32, zero-extension | 5.1 |
| `v4` | signed division, bswap, sign-extension load/move, gotol | 6.6 |

```bash
tinybpf build --cpu v2 ./bpf   # more conservative instruction set
tinybpf build --cpu v4 ./bpf   # signed division; requires kernel 6.6+
```

## Inspect What tinybpf Produced

`--keep-temp --tmpdir ./debug` keeps the IR after each step, and `--dump-ir` the IR after each transform pass; see the [CLI Reference](cli-reference.md#shared-pipeline-flags).
