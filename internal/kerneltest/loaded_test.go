package kerneltest

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/kyleseneker/tinybpf/testdata/kernel/shared"
)

// texts are what records' lines hold.
var texts = []string{"GET /index.html HTTP/1.1\r\n", "POST / HTTP/1.1\r\n", "PRI * HTTP/2.0\r\n", "main.go", "GET "}

// record returns a record for the functions to read, whose line is one of texts.
func record(k uint32) shared.Record {
	r := shared.Record{MAC: [6]byte{1, 2, 3, 4, 5, 6}, Kind: 1, Key: shared.Key{ID: 1, Port: 2, Next: 3}}
	copy(r.Line[:], texts[k%uint32(len(texts))])
	for i := range r.Path {
		r.Path[i] = byte(255 - 3*i)
	}
	for i := range r.Data {
		r.Data[i] = byte(7*i + 1)
	}
	for i := range r.Words {
		r.Words[i] = uint32(i+1) * 1_000_003
	}
	for i := range r.Longs {
		r.Longs[i] = uint64(i+1) * 1_000_000_000_039
	}
	copy(r.Odd[:], r.Data[:])
	copy(r.Key.MAC[:], r.Data[:])
	copy(r.Key.IP[:], r.Path[:])
	return r
}

// packetSize is the size of the packets that tc programs are run on.
const packetSize = 64

// built returns the programs that TestBuild built under profile.
func built(t *testing.T, profile string) *ebpf.CollectionSpec {
	t.Helper()
	if os.Getenv("TINYBPF_KERNEL") != "run" {
		t.Skip("scripts/kernel-tests.sh runs it")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(object(profile))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// loaded is a program that runs in the kernel, with what it uses.
type loaded struct {
	*ebpf.Collection
	name string
	t    *testing.T
	spec *ebpf.CollectionSpec // of every program
}

// load loads the program that name names, with the one that with names, if any, and only the maps and programs that they
// use, as the kernel may lack others'.
func load(t *testing.T, spec *ebpf.CollectionSpec, name, with string) *loaded {
	t.Helper()
	l := &loaded{name: name, t: t, spec: spec}
	l.Collection = l.load(name, with, func(*ebpf.ProgramSpec) {})
	return l
}

// load loads the program that name names, and the one that with names, if any, after change changes their specs.
func (l *loaded) load(name, with string, change func(p *ebpf.ProgramSpec)) *ebpf.Collection {
	l.t.Helper()
	spec, used := l.spec.Copy(), map[string]bool{}
	use(spec, name, used)
	if with != "" {
		use(spec, with, used)
	}
	for name, p := range spec.Programs {
		if !used[name] {
			delete(spec.Programs, name)
		} else {
			change(p)
		}
	}
	for name := range spec.Maps {
		// Those whose names start with a period hold the variables, but .kconfig the kernel's configuration.
		if !used[name] && (name == ".kconfig" || !strings.HasPrefix(name, ".")) {
			delete(spec.Maps, name)
		}
	}
	c, err := ebpf.NewCollection(spec)
	if err != nil {
		if verifier := (*ebpf.VerifierError)(nil); errors.As(err, &verifier) {
			l.t.Fatalf("loading %s: %-40v", name, verifier) // the last lines of the verifier's log
		}
		l.t.Fatalf("loading %s: %v", name, err)
	}
	l.t.Cleanup(c.Close)
	return c
}

// use adds the program that name names to used, with the maps that it uses, and the programs and maps that those do.
func use(spec *ebpf.CollectionSpec, name string, used map[string]bool) {
	if used[name] {
		return
	}
	used[name] = true
	program := spec.Programs[name]
	for name, m := range spec.Maps {
		if m.Type == ebpf.StructOpsMap && program.Type == ebpf.StructOps {
			used[name] = true
		}
	}
	for _, inst := range program.Instructions {
		m := spec.Maps[inst.Reference()]
		if !inst.IsLoadFromMap() || m == nil {
			continue
		}
		used[m.Name] = true
		for _, element := range m.Contents {
			if called, ok := element.Value.(string); ok && m.Type == ebpf.ProgramArray {
				use(spec, called, used)
			}
		}
	}
}

// replace has the program that name names replace the function that a program calls.
func (l *loaded) replace(name, program, function string) {
	l.t.Helper()
	c := l.load(name, "", func(p *ebpf.ProgramSpec) { p.AttachTarget, p.AttachTo = l.Programs[program], function })
	replaced, err := link.AttachFreplace(nil, "", c.Programs[name])
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { replaced.Close() })
}

// run runs the program that name names, which is to return want.
func (l *loaded) run(name string, want uint32) {
	l.t.Helper()
	p, opts := l.Programs[name], &ebpf.RunOptions{}
	if p.Type() == ebpf.RawTracepoint {
		opts.Context = [2]uint64{}
	} else {
		opts.Data = make([]byte, packetSize)
	}
	if got, err := p.Run(opts); err != nil || got != want {
		l.t.Fatalf("%s returned %d, %v, want %d", name, got, err, want)
	}
}

// inverse returns r with every byte inverted.
func inverse(r shared.Record) shared.Record {
	bytes := unsafe.Slice((*byte)(unsafe.Pointer(&r)), unsafe.Sizeof(r))
	for i := range bytes {
		bytes[i] ^= 0xff
	}
	return r
}

// compare runs the program that name names, which runs f, and checks that it gives and writes what f does here, to a
// record like the one it reads and to one of which every byte is another.
func (l *loaded) compare(name string, f func(in, out *shared.Record, k, n uint32) uint32, k, n uint32) {
	l.t.Helper()
	for _, out := range []shared.Record{record(k), inverse(record(k))} {
		in := record(k)
		l.set("in", in)
		l.set("out", out)
		l.give(k, n)
		l.run(name, 0)
		want := f(&in, &out, k, n)
		var got uint32
		var gotIn, gotOut shared.Record
		l.get("result", &got)
		l.get("in", &gotIn)
		l.get("out", &gotOut)
		if got != want || gotIn != in || gotOut != out {
			l.t.Fatalf("for k = %d and n = %d, it returns %d and leaves\n%v\n%v\nwant %d and\n%v\n%v", k, n, got, gotIn,
				gotOut, want, in, out)
		}
	}
}

// set sets a variable of the programs.
func (l *loaded) set(name string, value any) {
	l.t.Helper()
	if err := l.Variables[name].Set(value); err != nil {
		l.t.Fatalf("setting %s: %v", name, err)
	}
}

// put sets the value of a key of the map that name names.
func (l *loaded) put(name string, key, value any) {
	l.t.Helper()
	if err := l.Maps[name].Put(key, value); err != nil {
		l.t.Fatalf("setting %v of %s: %v", key, name, err)
	}
}

// give sets the variables k and n.
func (l *loaded) give(k, n uint32) {
	l.t.Helper()
	l.set("k", k)
	l.set("n", n)
}

// get reads a variable of the programs.
func (l *loaded) get(name string, value any) {
	l.t.Helper()
	if err := l.Variables[name].Get(value); err != nil {
		l.t.Fatalf("reading %s: %v", name, err)
	}
}

// want checks what the program left in the variable result.
func (l *loaded) want(want uint32) {
	l.t.Helper()
	var got uint32
	if l.get("result", &got); got != want {
		l.t.Errorf("result = %d, want %d", got, want)
	}
}

// wantSoon checks the variable result once it is want, or after 5 seconds, for a callback that runs later.
func (l *loaded) wantSoon(want uint32) {
	l.t.Helper()
	var got uint32
	for deadline := time.Now().Add(5 * time.Second); got != want && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
		l.get("result", &got)
	}
	l.want(want)
}
