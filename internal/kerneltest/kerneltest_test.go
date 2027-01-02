// Package kerneltest builds the programs in testdata/kernel with tinybpf, under every optimization profile, and runs them
// in the running kernel: those that use Go's language, against what Go gives, those that use the kernel, and those that
// network hooks run. It also keeps the table of program sections in docs/support-matrix.md.
//
// scripts/kernel-tests.sh runs it, in two steps that TINYBPF_KERNEL names, build and run, since a VM that boots another
// kernel only runs what was built outside.
package kerneltest

import (
	"context"
	"encoding/binary"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"

	"github.com/kyleseneker/tinybpf"
	"github.com/kyleseneker/tinybpf/bpf"
	"github.com/kyleseneker/tinybpf/internal/progtype"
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
	"array_words":       shared.ArrayWords,
	"index_remainder":   shared.IndexRemainder,
	"index_signed":      shared.IndexSigned,
	"index_digits":      shared.IndexDigits,
	"index_quotient":    shared.IndexQuotient,
	"index_bits":        shared.IndexBits,
	"index_from_end":    shared.IndexFromEnd,
	"index_narrow":      shared.IndexNarrow,
	"length_remainder":  shared.LengthRemainder,
	"copy_length":       shared.CopyLength,
	"copy_rest":         shared.CopyRest,
	"copy_line":         shared.CopyLine,
	"copy_overlap":      shared.CopyOverlap,
	"copy_within":       shared.CopyWithin,
	"copy_elements":     shared.CopyElements,
	"copy_string":       shared.CopyString,
	"copy_array":        shared.CopyArray,
	"copy_large":        shared.CopyLarge,
	"clear_length":      shared.ClearLength,
	"fill_large":        shared.FillLarge,
	"fill_length":       shared.FillLength,
	"fill_local":        shared.FillLocal,
	"loop_fill":         shared.LoopFill,
	"compare_arrays":    shared.CompareArrays,
	"compare_before":    shared.CompareBefore,
	"compare_constant":  shared.CompareConstant,
	"compare_structs":   shared.CompareStructs,
	"string_switch":     shared.StringSwitch,
	"string_prefix":     shared.StringPrefix,
	"string_length":     shared.StringLength,
	"string_kept":       shared.StringKept,
	"bound_min":         shared.BoundMin,
	"bound_sum":         shared.BoundSum,
	"bound_range":       shared.BoundRange,
	"bound_loop":        shared.BoundLoop,
	"bound_length":      shared.BoundLength,
	"allocate_array":    shared.AllocateArray,
	"allocate_list":     shared.AllocateList,
	"allocate_returned": shared.AllocateReturned,
	"closures":          shared.Closures,
	"arithmetic":        shared.Arithmetic,
	"compare_times":     shared.CompareTimes,
	"multiply_wide":     shared.MultiplyWide,
	"atomics":           shared.Atomics,
}

// program is a program that uses the kernel, on the kernels since one version and, if there is one, before another.
type program struct {
	section       string
	since, before uint32
	needs         string          // a function that the kernel's BTF must have, if any
	with          string          // another program that it shares maps with, if any
	check         func(l *loaded) // nil if the kernel only loads it
}

// version returns the code of a kernel version.
func version(major, minor uint32) uint32 {
	return major<<16 | minor<<8
}

// Linux's RLIMIT_NOFILE and TCP_USER_TIMEOUT, which are other numbers where the test is built.
const (
	rlimitNofile   = 7
	tcpUserTimeout = 18
)

// openFiles returns the most files that this process may raise its limit of open files to.
func openFiles(t *testing.T) uint32 {
	t.Helper()
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(rlimitNofile, &limit); err != nil {
		t.Fatal(err)
	}
	return uint32(limit.Max)
}

var programs = map[string]program{
	"core_two_views": {section: rawTracepoint, check: func(l *loaded) {
		priority, err := syscall.Getpriority(syscall.PRIO_PROCESS, 0) // which Linux returns as 20 less the nice value
		if err != nil {
			l.t.Fatal(err)
		}
		l.run("core_two_views", 0)
		l.want(uint32(os.Getpid())<<8 | uint32(140-priority))
	}},
	"core_no_size": {section: rawTracepoint, check: func(l *loaded) {
		l.run("core_no_size", 0)
		l.want(uint32(os.Getpid()))
	}},
	"core_enum": {section: rawTracepoint, check: func(l *loaded) {
		l.run("core_enum", 0)
		l.want(uint32(ebpf.Array))
	}},
	"core_element": {section: rawTracepoint, check: func(l *loaded) {
		l.run("core_element", 0)
		l.want(openFiles(l.t))
	}},
	"core_element_at": {section: rawTracepoint, check: func(l *loaded) {
		l.give(rlimitNofile, 0)
		l.run("core_element_at", 0)
		l.want(openFiles(l.t))
	}},
	"core_element_offset": {section: rawTracepoint, check: func(l *loaded) {
		l.give(rlimitNofile, 0)
		l.run("core_element_offset", 0)
		l.want(openFiles(l.t))
	}},
	"core_element_row": {section: rawTracepoint, needs: "ptp_sys_offset_extended", check: func(l *loaded) {
		l.give(7, 1)
		l.run("core_element_row", 0)
		// The times start at 16, and are 16 bytes each, with the nanoseconds at 8.
		l.want((16+(7*3+1)*16+8)<<16 | (16 + (24*3+2)*16 + 8))
	}},
	"core_element_unnamed": {section: rawTracepoint, check: func(l *loaded) {
		l.run("core_element_unnamed", 0)
		l.want(openFiles(l.t))
	}},
	"core_symbol": {section: rawTracepoint, check: func(l *loaded) {
		l.run("core_symbol", 0)
		l.want(binary.LittleEndian.Uint32([]byte("swapper/0")))
	}},
	"kernel_config": {section: rawTracepoint, check: func(l *loaded) {
		kernel, err := features.LinuxVersionCode()
		if err != nil {
			l.t.Fatal(err)
		}
		l.run("kernel_config", 0)
		l.want(kernel)
	}},
	"syscall_arguments": {section: "kprobe", check: func(l *loaded) {
		attached, err := link.Kprobe("sys_setsockopt", l.Programs["syscall_arguments"], nil)
		if err != nil {
			l.t.Fatal(err)
		}
		defer attached.Close()
		socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			l.t.Fatal(err)
		}
		defer syscall.Close(socket)
		l.give(uint32(socket), uint32(os.Getpid()))
		if err := syscall.SetsockoptInt(socket, syscall.IPPROTO_TCP, tcpUserTimeout, 5); err != nil {
			l.t.Fatal(err)
		}
		l.want(syscall.IPPROTO_TCP<<24 | tcpUserTimeout<<16 | 5<<8 | 4)
	}},
	"global_functions": {section: "tc", check: func(l *loaded) {
		l.give(6, 100)
		l.run("global_functions", 0)
		l.want(6*100 + packetSize)

		l.replace("replace_scale", "global_functions", "scale")
		l.run("global_functions", 0)
		l.want(6 + 100 + packetSize)

		l.replace("replace_length", "global_functions", "length")
		l.run("global_functions", 0)
		l.want(6 + 100 + 2*packetSize)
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
	"last_flow": {section: rawTracepoint, check: func(l *loaded) {
		l.give(30, 12)
		l.run("last_flow", 0)
		l.want(42)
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
	// Each runs twice, to release the task that the first run keeps.
	"kptr_field": {section: "tc", since: version(6, 4), check: func(l *loaded) {
		l.give(uint32(os.Getpid()), 0)
		for range 2 {
			l.run("kptr_field", 0)
			l.want(uint32(os.Getpid()))
		}
	}},
	"kptr_keep": {section: "tc", since: version(6, 4), with: "kptr_take", check: func(l *loaded) {
		l.give(uint32(os.Getpid()), 0)
		for range 2 {
			l.run("kptr_keep", 0)
			l.want(uint32(os.Getpid()))
		}
		l.run("kptr_take", 0)
		l.want(uint32(os.Getpid()))
		l.run("kptr_take", ^uint32(0)) // the map holds nothing now
	}},
	"kptr_take": {section: "tc", since: version(6, 4)},
	"kptr_nested": {section: "tc", since: version(6, 11), check: func(l *loaded) {
		l.give(uint32(os.Getpid()), 0)
		for range 2 {
			l.run("kptr_nested", 0)
			l.want(3 * uint32(os.Getpid()))
		}
	}},
	"tail_calls": {section: rawTracepoint, check: func(l *loaded) {
		for n, want := range map[uint32]uint32{6: 1, 17: 2, 0: 3} {
			l.give(0, n)
			l.run("tail_calls", 0)
			l.want(want)
		}
	}},
	"program_calls": {section: rawTracepoint, check: func(l *loaded) {
		l.set("in", record(0))
		sum := uint32(0)
		for i := range uint32(16) {
			sum += record(0).Words[(i*5+3)&15] ^ i
		}
		l.give(7, 5)
		l.run("program_calls", 2)
		l.want(2*(sum+100/7) + 1)
		l.give(0, 5) // the first call ends the program
		l.run("program_calls", 0)
		l.want(sum)
	}},
	"context_fields": {section: "classifier", check: func(l *loaded) {
		for k, want := range []uint32{5, 0, 0, 5} {
			l.give(uint32(k), 5)
			l.run("context_fields", 0)
			l.want(want)
		}
	}},
	"panics": {section: "raw_tracepoint/sys_enter", check: func(l *loaded) {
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

	"see_kprobe_multi":      {section: "kprobe.multi/bpf_fentry_test1"},
	"see_kretprobe_multi":   {section: "kretprobe.multi/bpf_fentry_test1"},
	"see_kprobe_session":    {section: "kprobe.session/bpf_fentry_test1"},
	"see_kretsyscall":       {section: "kretsyscall/kill"},
	"see_uretprobe":         {section: "uretprobe"},
	"see_uprobe_s":          {section: "uprobe.s", since: version(6, 0)},
	"see_uretprobe_s":       {section: "uretprobe.s", since: version(6, 0)},
	"see_uprobe_multi":      {section: "uprobe.multi"},
	"see_uretprobe_multi":   {section: "uretprobe.multi"},
	"see_uprobe_multi_s":    {section: "uprobe.multi.s", since: version(6, 0)},
	"see_uretprobe_multi_s": {section: "uretprobe.multi.s", since: version(6, 0)},
	"see_uprobe_session":    {section: "uprobe.session"},
	"see_uprobe_session_s":  {section: "uprobe.session.s", since: version(6, 0)},
	"see_usdt":              {section: "usdt"},
	"see_usdt_s":            {section: "usdt.s", since: version(6, 0)},
	"see_raw_tp_w":          {section: "raw_tp.w/sys_enter"},
	"see_raw_tracepoint_w":  {section: "raw_tracepoint.w/sys_enter"},
	"see_fmod_ret":          {section: "fmod_ret/bpf_modify_return_test"},
	"see_fmod_ret_s":        {section: "fmod_ret.s/bpf_fentry_test1", since: version(6, 1)},
	"see_fentry_s":          {section: "fentry.s/bpf_fentry_test1", since: version(6, 1)},
	"see_fexit_s":           {section: "fexit.s/bpf_fentry_test1", since: version(6, 1)},
	"see_lsm_s":             {section: "lsm.s/bpf"},
	"see_iter_s":            {section: "iter.s/task"},
	"see_syscall":           {section: "syscall"},
	"see_action":            {section: "action"},
	"see_sk_skb":            {section: "sk_skb"},
	// Linux 6.15 to 7.3.6 lose the packets that a frags program on loopback redirects to a CPU, so nothing checks more.
	"see_xdp_frags_cpumap": {section: "xdp.frags/cpumap", since: version(5, 18)},
}

// parts are the sections of the programs that others call, are replaced by, or share maps with.
var parts = map[string]string{
	"call_first": rawTracepoint, "call_second": rawTracepoint, "call_sum": rawTracepoint, "replace_scale": "freplace/scale",
	"replace_length": "freplace/length", "add_ends": "sockops", "count_texts": "tcx/ingress",
	"redirect_to_devices": "xdp", "redirect_frags_to_devices": "xdp.frags", "redirect_to_cpu": "xdp",
	"close_socket": "cgroup/sock_release", "hash_packet": "tc",
}

func TestBuild(t *testing.T) {
	if os.Getenv("TINYBPF_KERNEL") != "build" {
		t.Skip("scripts/kernel-tests.sh runs it")
	}
	sections := make(map[string]string)
	for name := range language {
		sections[name] = rawTracepoint
	}
	for _, programs := range []map[string]program{programs, hooks} {
		for name, p := range programs {
			sections[name] = p.section
		}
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
					l := load(t, spec, name, "")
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

func TestPrograms(t *testing.T) { testPrograms(t, programs) }

func TestHooks(t *testing.T) { testPrograms(t, hooks) }

// testPrograms checks each of programs that this kernel can run.
func testPrograms(t *testing.T, programs map[string]program) {
	t.Helper()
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
					if l := load(t, spec, name, p.with); p.check != nil {
						p.check(l)
					}
				})
			}
		})
	}
}

// contexts are the bpf package's contexts, and what they and helpers point to, by the kernel's names.
var contexts = map[string]reflect.Type{
	"__sk_buff":          reflect.TypeFor[bpf.SkBuff](),
	"bpf_cgroup_dev_ctx": reflect.TypeFor[bpf.BpfCgroupDevCtx](),
	"bpf_flow_keys":      reflect.TypeFor[bpf.BpfFlowKeys](),
	"bpf_sk_lookup":      reflect.TypeFor[bpf.BpfSkLookup](),
	"bpf_sock":           reflect.TypeFor[bpf.BpfSock](),
	"bpf_sock_addr":      reflect.TypeFor[bpf.BpfSockAddr](),
	"bpf_sock_ops":       reflect.TypeFor[bpf.BpfSockOps](),
	"bpf_sockopt":        reflect.TypeFor[bpf.BpfSockopt](),
	"bpf_sysctl":         reflect.TypeFor[bpf.BpfSysctl](),
	"bpf_tcp_sock":       reflect.TypeFor[bpf.BpfTCPSock](),
	"sk_msg_md":          reflect.TypeFor[bpf.SkMsgMd](),
	"sk_reuseport_md":    reflect.TypeFor[bpf.SkReuseportMd](),
	"xdp_md":             reflect.TypeFor[bpf.XDPMd](),
}

// otherContexts are the contexts the bpf package has no struct for, or, as PtRegs, one of the architecture's.
var otherContexts = []string{"", "bpf_nf_ctx", "bpf_perf_event_data", "bpf_raw_tracepoint_args", "bpf_user_pt_regs_t"}

// contextsVersion is the kernel whose header the contexts are generated from, so later ones can have more members.
var contextsVersion = version(6, 18)

func TestContexts(t *testing.T) {
	if os.Getenv("TINYBPF_KERNEL") != "run" {
		t.Skip("scripts/kernel-tests.sh runs it")
	}
	kernel, err := features.LinuxVersionCode()
	if err != nil {
		t.Fatal(err)
	}
	types, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatal(err)
	}
	for section, typ := range progtype.Types {
		if contexts[typ.Context] == nil && !slices.Contains(otherContexts, typ.Context) {
			t.Errorf("contexts has no %s, the context of %s programs", typ.Context, section)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(contexts)) {
		t.Run(name, func(t *testing.T) {
			var s *btf.Struct
			if err := types.TypeByName(name, &s); err != nil {
				t.Fatal(err)
			}
			for member, want := range layout(t, s.Members, 0) {
				got, ok := goMember(contexts[name], member)
				if !ok && kernel>>8 > contextsVersion>>8 {
					t.Logf("%s, which this kernel has, is not in %s", member, contexts[name])
				} else if got != want {
					t.Errorf("%s of %s is %+v, want the kernel's %+v", member, contexts[name], got, want)
				}
			}
		})
	}
}

// place is where a struct holds a member.
type place struct{ offset, size int }

// layout returns the place of each member of a kernel struct, whose anonymous structs and unions are at offset, by name.
func layout(t *testing.T, members []btf.Member, offset int) map[string]place {
	t.Helper()
	places := make(map[string]place)
	for _, m := range members {
		at := offset + int(m.Offset.Bytes())
		var inner []btf.Member
		switch typ := btf.UnderlyingType(m.Type).(type) {
		case *btf.Struct:
			inner = typ.Members
		case *btf.Union:
			inner = typ.Members
		}
		if m.Name == "" {
			maps.Copy(places, layout(t, inner, at))
			continue
		}
		size, err := btf.Sizeof(m.Type)
		if err != nil {
			t.Fatal(err)
		}
		places[m.Name] = place{at, size}
	}
	return places
}

// goMember returns the place in the Go struct typ of the kernel's member name, which a field holds, or a method returns
// a pointer to, and whether typ has it.
func goMember(typ reflect.Type, name string) (place, bool) {
	matches := func(ident string) bool { return strings.EqualFold(ident, strings.ReplaceAll(name, "_", "")) }
	if f, ok := typ.FieldByNameFunc(matches); ok {
		return place{int(f.Offset), int(f.Type.Size())}, true
	}
	v := reflect.New(typ)
	for i := range v.NumMethod() {
		if matches(v.Type().Method(i).Name) {
			member := v.Method(i).Call(nil)[0]
			return place{int(uintptr(member.UnsafePointer()) - uintptr(v.UnsafePointer())), int(member.Type().Elem().Size())}, true
		}
	}
	return place{}, false
}
