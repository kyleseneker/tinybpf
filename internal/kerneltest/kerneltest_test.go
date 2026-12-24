// Package kerneltest builds the programs in testdata/kernel with tinybpf, under every optimization profile, and runs them
// in the running kernel: those that use Go's language, against what Go gives, and those that use the kernel.
//
// scripts/kernel-tests.sh runs it, in two steps that TINYBPF_KERNEL names, build and run, since a VM that boots another
// kernel only runs what was built outside.
package kerneltest

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/testdata/kernel/shared"
)

var profiles = []string{"default", "conservative", "aggressive", "verifier-safe"}

// rawTracepoint is the section of the programs that need no other type.
const rawTracepoint = "raw_tp/sys_enter"

// object returns the path of the object of the programs built under profile.
func object(profile string) string {
	return filepath.Join("..", "..", "build", "kernel-tests", profile+".bpf.o")
}

// language is what each program that runs a function of shared runs.
var language = map[string]func(in, out *shared.Record, k, n uint32) uint32{
	"array_index":       shared.ArrayIndex,
	"array_small_index": shared.ArraySmallIndex,
	"array_checked":     shared.ArrayChecked,
	"array_digits":      shared.ArrayDigits,
	"array_odd":         shared.ArrayOdd,
	"array_grid":        shared.ArrayGrid,
	"array_field":       shared.ArrayField,
	"index_remainder":   shared.IndexRemainder,
	"index_signed":      shared.IndexSigned,
	"index_digits":      shared.IndexDigits,
	"index_quotient":    shared.IndexQuotient,
	"index_bits":        shared.IndexBits,
	"index_from_end":    shared.IndexFromEnd,
	"length_remainder":  shared.LengthRemainder,
	"copy_length":       shared.CopyLength,
	"copy_rest":         shared.CopyRest,
	"copy_line":         shared.CopyLine,
	"copy_overlap":      shared.CopyOverlap,
	"copy_elements":     shared.CopyElements,
	"copy_string":       shared.CopyString,
	"copy_array":        shared.CopyArray,
	"copy_large":        shared.CopyLarge,
	"clear_length":      shared.ClearLength,
	"fill_large":        shared.FillLarge,
	"fill_local":        shared.FillLocal,
	"loop_fill":         shared.LoopFill,
	"compare_arrays":    shared.CompareArrays,
	"compare_structs":   shared.CompareStructs,
	"string_switch":     shared.StringSwitch,
	"string_prefix":     shared.StringPrefix,
	"string_length":     shared.StringLength,
	"string_kept":       shared.StringKept,
	"bound_min":         shared.BoundMin,
	"bound_range":       shared.BoundRange,
	"allocate_array":    shared.AllocateArray,
	"allocate_list":     shared.AllocateList,
	"allocate_returned": shared.AllocateReturned,
	"closures":          shared.Closures,
	"arithmetic":        shared.Arithmetic,
	"atomics":           shared.Atomics,
}

// program is a program that uses the kernel, on the kernels since one version and, if there is one, before another.
type program struct {
	section       string
	since, before uint32
	needs         string // a function that the kernel's BTF must have, if any
	check         func(l *loaded)
}

// version returns the code of a kernel version.
func version(major, minor uint32) uint32 {
	return major<<16 | minor<<8
}

var programs = map[string]program{
	"global_functions": {section: "tc", check: func(l *loaded) {
		l.give(6, 100)
		l.run("global_functions", 0)
		l.want(6*100 + packetSize)

		l.replace("replace_scale", "global_functions", "scale")
		l.run("global_functions", 0)
		l.want(6 + 100 + packetSize)
	}},
	"global_trusted": {section: rawTracepoint, since: version(6, 9), check: func(l *loaded) {
		l.run("global_trusted", 0)
		l.want(uint32(os.Getpid()))
	}},
	"iterate_numbers": {section: rawTracepoint, since: version(6, 4), check: func(l *loaded) {
		in := record(0)
		l.set("in", in)
		l.give(0, 13)
		sum := uint32(0)
		for i := range 13 {
			if i != 9 {
				sum += in.Words[i]
			}
		}
		l.run("iterate_numbers", 0)
		l.want(sum)
	}},
	"iterate_tasks": {section: rawTracepoint, since: version(6, 7), check: func(l *loaded) {
		l.give(uint32(os.Getpid()), 0)
		l.run("iterate_tasks", 0)
		l.want(uint32(os.Getpid()))
	}},
	"can_loop": {section: rawTracepoint, since: version(6, 9), check: func(l *loaded) {
		l.give(0, 27)
		l.run("can_loop", 0)
		l.want(111)
	}},
	"barrier_var": {section: rawTracepoint, check: func(l *loaded) {
		for n, want := range map[uint32]uint32{7: 0, 8: 8, 64: 64, 65: 0} {
			l.set("result", uint32(0))
			l.give(0, n)
			l.run("barrier_var", 0)
			l.want(want)
		}
	}},
	"callbacks": {section: rawTracepoint, check: func(l *loaded) {
		l.give(0, 10)
		l.run("callbacks", 0)
		l.want(45)
		var out, want shared.Record
		for i := range 32 {
			want.Line[2*i] = byte(i)
		}
		l.get("out", &out)
		if out != want {
			l.t.Errorf("line = %v, want %v", out.Line, want.Line)
		}
	}},
	"each_element": {section: rawTracepoint, check: func(l *loaded) {
		in := record(0)
		l.set("in", in)
		sum := uint32(0)
		for i, word := range in.Words {
			sum += uint32(i) * word
		}
		l.run("each_element", 0)
		l.want(sum)
	}},
	"timer": {section: "tc", check: func(l *loaded) {
		l.run("timer", 0)
		l.wantSoon(3)
	}},
	// The verifier looks up a kfunc that hides a parameter as the function with _impl, which Ubuntu 24.04's Linux 7.0 lacks.
	"work_queue": {section: "tc", since: version(7, 0), needs: "bpf_wq_set_callback_impl", check: func(l *loaded) {
		l.run("work_queue", 0)
		l.wantSoon(41)
	}},
	"work_queue_impl": {section: "tc", since: version(6, 10), before: version(7, 0), check: func(l *loaded) {
		l.run("work_queue_impl", 0)
		l.wantSoon(41)
	}},
	"task_work": {section: "tc", since: version(7, 0), needs: "bpf_task_work_schedule_signal_impl", check: func(l *loaded) {
		l.run("task_work", 0)
		l.wantSoon(uint32(os.Getpid()))
	}},
	"task_work_impl": {section: "tc", since: version(6, 18), before: version(7, 0), check: func(l *loaded) {
		l.run("task_work_impl", 0)
		l.wantSoon(uint32(os.Getpid()))
	}},
	"tail_calls": {section: rawTracepoint, check: func(l *loaded) {
		for n, want := range map[uint32]uint32{6: 1, 17: 2, 0: 3} {
			l.give(0, n)
			l.run("tail_calls", 0)
			l.want(want)
		}
	}},
	"panics": {section: rawTracepoint, check: func(l *loaded) {
		l.set("in", record(0))
		for _, tt := range []struct{ k, n, want, wantResult uint32 }{
			{k: 1, n: 3, want: 1, wantResult: record(0).Words[3]},
			{k: 1, n: 16, wantResult: 1},
			{k: 0, n: 3, wantResult: 1},
		} {
			l.give(tt.k, tt.n)
			l.run("panics", tt.want)
			l.want(tt.wantResult)
		}
	}},
	"start": {section: "struct_ops.s/init", since: version(6, 12), check: func(l *loaded) {
		ops, err := link.AttachStructOps(link.StructOpsOptions{Map: l.Maps["scheduler"]})
		if err != nil {
			l.t.Fatal(err)
		}
		defer ops.Close()
		l.want(1)
	}},
}

// parts are the sections of the programs that those in programs call or are replaced by.
var parts = map[string]string{
	"call_first": rawTracepoint, "call_second": rawTracepoint, "replace_scale": "freplace/scale",
}

func TestBuild(t *testing.T) {
	if os.Getenv("TINYBPF_KERNEL") != "build" {
		t.Skip("scripts/kernel-tests.sh runs it")
	}
	sections := make(map[string]string)
	for name := range language {
		sections[name] = rawTracepoint
	}
	for name, p := range programs {
		sections[name] = p.section
	}
	for name, section := range parts {
		sections[name] = section
	}
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			t.Parallel()
			if err := os.MkdirAll(filepath.Dir(object(profile)), 0o755); err != nil {
				t.Fatal(err)
			}
			_, err := tinybpf.Build(context.Background(), tinybpf.Config{
				Package:    filepath.Join("..", "..", "testdata", "kernel"),
				Output:     object(profile),
				OptProfile: profile,
				Programs:   sections,
				Cache:      new(false),
				Timeout:    time.Minute,
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLanguage(t *testing.T) {
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			spec := built(t, profile)
			for _, name := range slices.Sorted(maps.Keys(language)) {
				t.Run(name, func(t *testing.T) {
					l := load(t, spec, name)
					for k := range uint32(11) {
						for n := range uint32(72) {
							l.compare(name, language[name], 7*k, n)
						}
					}
				})
			}
		})
	}
}

func TestPrograms(t *testing.T) {
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			spec := built(t, profile)
			kernel, err := features.LinuxVersionCode()
			if err != nil {
				t.Fatal(err)
			}
			types, err := btf.LoadKernelSpec()
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range slices.Sorted(maps.Keys(programs)) {
				p := programs[name]
				t.Run(name, func(t *testing.T) {
					if kernel < p.since || p.before != 0 && kernel >= p.before {
						t.Skipf("not on Linux %d.%d", kernel>>16, kernel>>8&0xff)
					}
					if _, err := types.AnyTypesByName(p.needs); p.needs != "" && err != nil {
						t.Skipf("the kernel's BTF: %s: %v", p.needs, err)
					}
					if _, err := os.Stat("/sys/kernel/sched_ext"); spec.Programs[name].Type == ebpf.StructOps && err != nil {
						t.Skip("the kernel is built without sched_ext")
					}
					p.check(load(t, spec, name))
				})
			}
		})
	}
}
