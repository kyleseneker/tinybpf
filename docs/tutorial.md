# Tutorial: count the programs a machine starts

This tutorial builds `execcount`, a command that counts the programs started on a Linux machine, by name, and prints
the most started every two seconds. Its BPF program runs in the kernel each time a program starts, and counts it in a
map that its loader, in ordinary Go, reads. Both are Go. Along the way it shows a typed map, the generated loader, and
what a verifier rejection looks like.

You need the toolchain from [Toolchain Install](getting-started.md), or its [container](getting-started.md#container).
Every step up to running the program works on macOS, building the command with `GOOS=linux go build`; running it needs
Linux and root.

## Create the project

```bash
mkdir execcount && cd execcount
go mod init execcount
go get -tool github.com/kyleseneker/tinybpf/cmd/tinybpf@latest
go tool tinybpf init execcount
```

`init` writes a project that already builds and runs: a program that reports each exec's pid, and a command that
loads it and prints them.

```
  create tinybpf.json
  create bpf/execcount.go
  create bpf/execcount_stub.go
  create gen.go
  create main.go
  create Makefile
```

`bpf/` is the BPF program, a `main` package that TinyGo compiles. `bpf/execcount_stub.go` gives the standard Go tools
an empty `main` to load. The rest is the command that loads the program.

## Write the program

Replace `bpf/execcount.go` with a program that counts each program started:

```go
//go:build tinygo

package main

import (
	"sync/atomic"
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

// execs counts the programs started, by name.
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
	execs.Update(&comm, &one, bpf.NoExist)
	return 0
}

func main() {}
```

- `execs` is a hash map from a program's name, the kernel's 16-byte `comm`, to a count. Its type parameters give the
  map its key and value types, as `__type(key, ...)` and `__type(value, ...)` do in C.
- `//export execcount` makes `execcount` a program. It takes its context as an `unsafe.Pointer` and returns an
  `int32`.
- `bpf.GetCurrentComm` is the `bpf_get_current_comm` helper: it copies the running task's name into `comm`.
- `Lookup` returns a pointer into the map, or nil when the name isn't in it. The kernel runs the program on every CPU
  at once, so the count is added atomically. A name seen for the first time is added with `Update`; `bpf.NoExist`
  adds it only if no other CPU has since, so a count another CPU has started is never reset to 1. (The exec that loses
  that race goes uncounted.)

Then attach it where a program has just started, the `sched_process_exec` tracepoint, whose task already has the new
program's name. Set its section in `tinybpf.json`:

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

Build it:

```bash
make build
```

The build ends with:

```
wrote build/execcount.bpf.o
```

`build/execcount.bpf.o` is a BPF object that cilium/ebpf, libbpf, and bpftool all load.

## Generate the loader

```bash
make generate
```

```
go tool tinybpf generate --package main build/execcount.bpf.o
wrote execcount_bpf.go (1 programs, 1 maps, 0 variables, 0 types)
```

`execcount_bpf.go` embeds the object, and its `Load` loads it into the kernel and returns the program and the map as
fields named after them: `Execcount`, an `*ebpf.Program`, and `Execs`, an `*ebpf.Map`.

## Write the command

Replace `main.go` with a command that attaches the program and prints the map:

```go
// Command execcount counts the programs started on this machine, by name, and prints the most started every two
// seconds.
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

The map's keys and values are the Go types the program declared, `[16]byte` and `uint64`, so the command reads them
as they are.

## Run it

```bash
go mod tidy   # the loader imports cilium/ebpf
go build -o execcount .
sudo ./execcount
```

Start some programs in another terminal, such as `ls` eight times, `sh -c true` five times, and `date` three times,
and `execcount` prints the most started:

```
02:17:49
  ls               8
  sh               5
  date             3
  sleep            1
```

Press Ctrl+C to stop it. The program and the map go away when `execcount` exits.

## When the verifier says no

The kernel's verifier checks every program before it runs. Drop the nil check, so the program adds to whatever
`Lookup` returns:

```go
	atomic.AddUint64(execs.Lookup(&comm), 1)
	return 0
```

It builds, but the kernel refuses to load it:

```
load collection: program execcount: load program: permission denied: 13: (db) lock *(u64 *)(r0 +0) += r1: R0 invalid mem access 'map_value_or_null' (19 line(s) omitted)
```

`map_value_or_null` is what `Lookup` returned: a pointer to the value, or nil. The program used it without checking.
cilium/ebpf's error holds the verifier's whole log; print it with `%+v` in `main`:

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

The log gives the Go line each instruction came from, ending at the rejected one:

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

`map.go:26` is `Lookup`, in the `bpf` package, and `doc_64.go:51` is `atomic.AddUint64`: the add went through the
pointer `Lookup` returned without a nil check. Put the check back and it loads. [Verifier
Debugging](verifier-debugging.md) covers reading the log and the common rejections.

## Next

- [Writing Go for eBPF](writing-go-for-ebpf.md) covers each part of a program, with the C it replaces.
- The [examples](https://github.com/kyleseneker/tinybpf#examples) are ports of libbpf-bootstrap, libbpf-tools, and
  other C programs, each run on real kernels in CI.
