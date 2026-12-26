# Tutorial: Count Successful Execs by Name

Build `execcount`, a Linux command that prints the five most frequent task names every two seconds. The BPF
program increments a hash map in the kernel. The userspace command reads the map, sorts the counts, and displays
them. At the end you'll remove a nil check and see why a valid object can still fail to load.

The [first probe](getting-started.md#build-your-first-probe) reports attempts to call `execve`. Here we'll use
`sched/sched_process_exec`, which fires after a successful exec, when the task has its new name.

Install the [toolchain](getting-started.md#prerequisites) first. Use a fresh directory outside the tinybpf
checkout. Building works on macOS too. Running the command needs Linux and privileges to trace system events.

## Create the Project

```bash
mkdir execcount && cd execcount
go mod init execcount
go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf@v0.13.1
go tool tinybpf init execcount
```

`init` creates the following files. Leave the stub, `gen.go`, and `Makefile` in place.

| File | Purpose |
|------|---------|
| `bpf/execcount.go` | The kernel program that TinyGo compiles |
| `bpf/execcount_stub.go` | An empty `main` for ordinary Go tooling |
| `tinybpf.json` | Object path and program section |
| `gen.go` and `Makefile` | Commands to build the object and generate the loader |
| `main.go` | The command that loads and attaches the program |

## Write the Program

Replace `bpf/execcount.go` with the following file.

```go
//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// execs counts successful execs by the kernel's task name.
var execs = bpf.Map[[16]byte, uint64]{Type: bpf.MapTypeHash, MaxEntries: 1024}

//export execcount
func execcount(ctx unsafe.Pointer) int32 {
	var comm [16]byte
	bpf.GetCurrentComm(unsafe.Pointer(&comm), uint32(len(comm)))
	if n := execs.Lookup(&comm); n != nil {
		atomic.AddUint64(n, 1)
		return 0
	}
	one := uint64(1)
	if execs.Update(&comm, &one, bpf.NoExist) != 0 {
		// Another CPU may have inserted the same name first.
		if n := execs.Lookup(&comm); n != nil {
			atomic.AddUint64(n, 1)
		}
	}
	return 0
}

func main() {}
```

`//export execcount` names the BPF entry point. `bpf.GetCurrentComm` copies the task name into the key.
The kernel's `comm` holds at most 15 bytes plus a terminating zero. Different paths or longer names can share
a key, so their counts are combined.

`Lookup` returns a pointer into the map or nil. Two CPUs can see the same name at once, so an existing entry
gets an atomic increment. For a new name, `bpf.NoExist` prevents one CPU from overwriting another's insertion.
If the insert fails, a second lookup finds the winning entry. If the map already has 1,024 distinct names
and the new name is still absent, this example drops that event.

Replace `tinybpf.json` to select the new tracepoint. The key under `programs` must match the `//export` name.

```json
{
  "build": {
    "output": "build/execcount.bpf.o",
    "programs": {
      "execcount": "tracepoint/sched/sched_process_exec"
    }
  }
}
```

## Generate the Loader

```bash
make generate
go tool tinybpf verify build/execcount.bpf.o
```

The Makefile builds the object first, then runs `tinybpf generate`. Look for these lines among the build messages.

```text
wrote build/execcount.bpf.o
wrote execcount_bpf.go (1 programs, 1 maps, 0 variables, 0 types)
build/execcount.bpf.o: valid BPF ELF object
```

`execcount_bpf.go` embeds the object. Its `Load()` returns `Execcount`, an `*ebpf.Program`, and `Execs`, an
`*ebpf.Map`, as fields of `Objects`. Run `make generate` again after changing the BPF code or configuration.

## Write the Command

Replace `main.go` with the following command. The `link.Tracepoint` call selects the live hook. Keep its
category and event in sync with the ELF section in `tinybpf.json`.

```go
// Command execcount prints the five most frequent task names every two seconds.
package main

import (
	"bytes"
	"cmp"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"time"

	"github.com/cilium/ebpf/link"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	objs, err := Load()
	if err != nil {
		return err
	}
	defer objs.Close()

	tp, err := link.Tracepoint("sched", "sched_process_exec", objs.Execcount, nil)
	if err != nil {
		return err
	}
	defer tp.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return nil
		case <-tick.C:
		}
		type count struct {
			name string
			n    uint64
		}
		var counts []count
		var comm [16]byte
		var n uint64
		it := objs.Execs.Iterate()
		for it.Next(&comm, &n) {
			counts = append(counts, count{string(bytes.TrimRight(comm[:], "\x00")), n})
		}
		if err := it.Err(); err != nil {
			return err
		}
		slices.SortFunc(counts, func(a, b count) int { return cmp.Compare(b.n, a.n) })
		fmt.Printf("%s\n", time.Now().Format(time.TimeOnly))
		for _, c := range counts[:min(len(counts), 5)] {
			fmt.Printf("  %-16s %d\n", c.name, c.n)
		}
	}
}
```

`Iterate` copies keys and values into the same types the BPF program used. The map stays live while you read
it. Each report shows cumulative counts since attachment, and new events can arrive during a scan.

## Run It

On Linux, compile the command and start it.

```bash
go mod tidy
go build -o execcount .
sudo ./execcount
```

On an Apple silicon Mac targeting arm64 Linux, use `GOOS=linux GOARCH=arm64 go build -o execcount .`
after `go mod tidy`. For a different target, follow [Cross-Compiling for Linux](getting-started.md#cross-compiling-for-linux)
with `execcount` in place of `my_probe`.

Wait for the first timestamp. In another Linux terminal, give `/bin/true` a distinctive name and run it 50 times.
Use a directory where you can execute files.

```bash
work=$(mktemp -d ./execs.XXXXXX)
cp /bin/true "$work/tutorialprobe"
for i in $(seq 1 50); do "$work/tutorialprobe"; done
rm "$work/tutorialprobe"
rmdir "$work"
```

On a quiet machine the next complete report should include this row. Other activity can change the top five.

```text
02:17:49
  tutorialprobe    50
```

Press Ctrl+C. The deferred calls close the tracepoint link, then the program and map. Running `execcount`
again starts with an empty map.

## When the Verifier Says No

Try an intentional error. In `bpf/execcount.go`, replace everything from the **first** `if n := execs.Lookup`
through the final `return 0` in `execcount` with these two lines.

```go
	atomic.AddUint64(execs.Lookup(&comm), 1)
	return 0
```

Rebuild the object **and** the command so the binary embeds the new program.

```bash
make generate
go tool tinybpf verify build/execcount.bpf.o
go build -o execcount .
sudo ./execcount
```

The offline checks still pass. At `Load()`, the kernel rejects the unchecked pointer. The exact instruction
number and wording vary by kernel.

```
load collection: program execcount: load program: permission denied: 13: (db) lock *(u64 *)(r0 +0) += r1: R0 invalid mem access 'map_value_or_null' (19 line(s) omitted)
```

`map_value_or_null` means that the lookup can return nil. To print the complete log, add `"errors"` and
`"github.com/cilium/ebpf"` to the imports in `main.go` and replace the body of `main` with this error handler.

```go
	if err := run(); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			fmt.Fprintf(os.Stderr, "%+v\n", ve)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
```

Rebuild and run the command again. Look for the lookup that produced register `R0` and the instruction that used it.

```
	; return (*V)(MapLookupElem(unsafe.Pointer(m), unsafe.Pointer(key))) //nolint:gosec // helpers take maps and keys by address @ map.go:26
	8: (18) r1 = 0xffff4270e3e4cc00       ; R1_w=map_ptr(map=execs,ks=16,vs=8)
	10: (bf) r2 = r6                      ; R2_w=fp-16 R6_w=fp-16
	11: (85) call bpf_map_lookup_elem#1   ; R0=map_value_or_null(id=1,map=execs,ks=16,vs=8)
	12: (b7) r1 = 1                       ; R1_w=1
	; func AddUint64(addr *uint64, delta uint64) (new uint64) @ doc_64.go:51
	13: (db) lock *(u64 *)(r0 +0) += r1
	R0 invalid mem access 'map_value_or_null'
```

The helper leaves a possibly nil pointer in `R0`. Instruction 13 adds through that pointer without a branch
to rule out nil. The source lines may point inside `bpf.Map.Lookup` and `atomic.AddUint64` because the compiler
inlined those calls. Restore the original lookup and insertion code, run `make generate` and `go build -o execcount .`,
and repeat the workload. See [Debugging Verifier Rejections](verifier-debugging.md) for other errors.

## Next

- [Test the program](testing.md#attach-the-others) with `go test`.
- [Configure a generated loader](cli-reference.md#using-the-loader) to change map capacity before loading.
- [Choose a map](writing-go-for-ebpf.md#maps) or send individual events through a ring buffer.
- [bootstrap](https://github.com/kyleseneker/tinybpf/tree/main/examples/bootstrap) pairs exec and exit events to measure process lifetimes.
