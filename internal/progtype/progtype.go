// Package progtype holds the BPF program types tinybpf builds, which a program's section names.
package progtype

import "strings"

// Arguments says where a program finds the arguments of the function it runs on, which it can declare as parameters
// after its context.
type Arguments int

const (
	// NoArguments is a program's that has only its context.
	NoArguments Arguments = iota
	// Slots are 8 bytes each in the array that is the context, as C's BPF_PROG reads them.
	Slots
	// Registers are those a C function's arguments are passed in, which the context holds, as BPF_KPROBE reads them.
	Registers
	// SyscallRegisters are those a system call was made with, to which the only argument of the function a kprobe on
	// it runs on points, as BPF_KSYSCALL reads them.
	SyscallRegisters
	// Result is the one argument of a program that runs as the function returns: the register of its result, which
	// the context holds, as BPF_KRETPROBE reads it.
	Result
	// Parameters are the program's own, all of them: those of the function it replaces, of which one may be a context.
	Parameters
)

// Type is a BPF program type.
type Type struct {
	// Context names the struct of its context, by which the kernel recognizes the context among a global function's
	// parameters, or is "" if it has none. The structs are those of the kernel's include/linux/bpf_types.h, and a
	// kprobe's bpf_user_pt_regs_t is its typedef of the architecture's registers.
	Context   string
	Arguments Arguments
	// Target is whether a "/" and a target, such as the function a kprobe is on, can follow the type's name.
	Target bool
}

// Types holds the BPF program types tinybpf builds, by name. The names are libbpf's section names, without a target (a
// section "kprobe/do_unlinkat" has type "kprobe"), and only those cilium/ebpf, which generated loaders load objects with,
// gives a type: it skips a program of no type.
var Types = map[string]Type{
	"socket":                  {Context: "__sk_buff"},
	"sk_reuseport":            {Context: "sk_reuseport_md"},
	"sk_reuseport/migrate":    {Context: "sk_reuseport_md"},
	"kprobe":                  {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"kretprobe":               {Context: "bpf_user_pt_regs_t", Arguments: Result, Target: true},
	"kprobe.multi":            {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"kretprobe.multi":         {Context: "bpf_user_pt_regs_t", Arguments: Result, Target: true},
	"kprobe.session":          {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"ksyscall":                {Context: "bpf_user_pt_regs_t", Arguments: SyscallRegisters, Target: true},
	"kretsyscall":             {Context: "bpf_user_pt_regs_t", Arguments: Result, Target: true},
	"uprobe":                  {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"uretprobe":               {Context: "bpf_user_pt_regs_t", Arguments: Result, Target: true},
	"uprobe.s":                {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"uretprobe.s":             {Context: "bpf_user_pt_regs_t", Arguments: Result, Target: true},
	"uprobe.multi":            {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"uretprobe.multi":         {Context: "bpf_user_pt_regs_t", Arguments: Result, Target: true},
	"uprobe.multi.s":          {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"uretprobe.multi.s":       {Context: "bpf_user_pt_regs_t", Arguments: Result, Target: true},
	"uprobe.session":          {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"uprobe.session.s":        {Context: "bpf_user_pt_regs_t", Arguments: Registers, Target: true},
	"usdt":                    {Context: "bpf_user_pt_regs_t", Target: true},
	"usdt.s":                  {Context: "bpf_user_pt_regs_t", Target: true},
	"tracepoint":              {Target: true},
	"tp":                      {Target: true},
	"raw_tracepoint":          {Context: "bpf_raw_tracepoint_args", Arguments: Slots, Target: true},
	"raw_tp":                  {Context: "bpf_raw_tracepoint_args", Arguments: Slots, Target: true},
	"raw_tracepoint.w":        {Context: "bpf_raw_tracepoint_args", Arguments: Slots, Target: true},
	"raw_tp.w":                {Context: "bpf_raw_tracepoint_args", Arguments: Slots, Target: true},
	"tp_btf":                  {Arguments: Slots, Target: true},
	"fentry":                  {Arguments: Slots, Target: true},
	"fexit":                   {Arguments: Slots, Target: true},
	"fmod_ret":                {Arguments: Slots, Target: true},
	"fentry.s":                {Arguments: Slots, Target: true},
	"fexit.s":                 {Arguments: Slots, Target: true},
	"fmod_ret.s":              {Arguments: Slots, Target: true},
	"fsession":                {Arguments: Slots, Target: true},
	"fsession.s":              {Arguments: Slots, Target: true},
	"freplace":                {Arguments: Parameters, Target: true},
	"lsm":                     {Arguments: Slots, Target: true},
	"lsm.s":                   {Arguments: Slots, Target: true},
	"lsm_cgroup":              {Arguments: Slots, Target: true},
	"iter":                    {Arguments: Slots, Target: true},
	"iter.s":                  {Arguments: Slots, Target: true},
	"struct_ops":              {Arguments: Slots, Target: true},
	"struct_ops.s":            {Arguments: Slots, Target: true},
	"syscall":                 {},
	"xdp":                     {Context: "xdp_md"},
	"xdp/devmap":              {Context: "xdp_md"},
	"xdp/cpumap":              {Context: "xdp_md"},
	"xdp.frags":               {Context: "xdp_md"},
	"xdp.frags/devmap":        {Context: "xdp_md"},
	"xdp.frags/cpumap":        {Context: "xdp_md"},
	"perf_event":              {Context: "bpf_perf_event_data"},
	"tc":                      {Context: "__sk_buff"},
	"tc/ingress":              {Context: "__sk_buff"},
	"tc/egress":               {Context: "__sk_buff"},
	"classifier":              {Context: "__sk_buff"},
	"action":                  {Context: "__sk_buff"},
	"tcx/ingress":             {Context: "__sk_buff"},
	"tcx/egress":              {Context: "__sk_buff"},
	"netkit/primary":          {Context: "__sk_buff"},
	"netkit/peer":             {Context: "__sk_buff"},
	"lwt_in":                  {Context: "__sk_buff"},
	"lwt_out":                 {Context: "__sk_buff"},
	"lwt_xmit":                {Context: "__sk_buff"},
	"lwt_seg6local":           {Context: "__sk_buff"},
	"sockops":                 {Context: "bpf_sock_ops"},
	"sk_skb":                  {Context: "__sk_buff"},
	"sk_skb/stream_parser":    {Context: "__sk_buff"},
	"sk_skb/stream_verdict":   {Context: "__sk_buff"},
	"sk_skb/verdict":          {Context: "__sk_buff"},
	"sk_msg":                  {Context: "sk_msg_md"},
	"sk_lookup":               {Context: "bpf_sk_lookup"},
	"lirc_mode2":              {},
	"flow_dissector":          {Context: "__sk_buff"},
	"netfilter":               {Context: "bpf_nf_ctx"},
	"cgroup_skb/ingress":      {Context: "__sk_buff"},
	"cgroup_skb/egress":       {Context: "__sk_buff"},
	"cgroup/skb":              {Context: "__sk_buff"},
	"cgroup/sock":             {Context: "bpf_sock"},
	"cgroup/sock_create":      {Context: "bpf_sock"},
	"cgroup/sock_release":     {Context: "bpf_sock"},
	"cgroup/post_bind4":       {Context: "bpf_sock"},
	"cgroup/post_bind6":       {Context: "bpf_sock"},
	"cgroup/bind4":            {Context: "bpf_sock_addr"},
	"cgroup/bind6":            {Context: "bpf_sock_addr"},
	"cgroup/connect4":         {Context: "bpf_sock_addr"},
	"cgroup/connect6":         {Context: "bpf_sock_addr"},
	"cgroup/connect_unix":     {Context: "bpf_sock_addr"},
	"cgroup/sendmsg4":         {Context: "bpf_sock_addr"},
	"cgroup/sendmsg6":         {Context: "bpf_sock_addr"},
	"cgroup/sendmsg_unix":     {Context: "bpf_sock_addr"},
	"cgroup/recvmsg4":         {Context: "bpf_sock_addr"},
	"cgroup/recvmsg6":         {Context: "bpf_sock_addr"},
	"cgroup/recvmsg_unix":     {Context: "bpf_sock_addr"},
	"cgroup/getpeername4":     {Context: "bpf_sock_addr"},
	"cgroup/getpeername6":     {Context: "bpf_sock_addr"},
	"cgroup/getpeername_unix": {Context: "bpf_sock_addr"},
	"cgroup/getsockname4":     {Context: "bpf_sock_addr"},
	"cgroup/getsockname6":     {Context: "bpf_sock_addr"},
	"cgroup/getsockname_unix": {Context: "bpf_sock_addr"},
	"cgroup/sysctl":           {Context: "bpf_sysctl"},
	"cgroup/getsockopt":       {Context: "bpf_sockopt"},
	"cgroup/setsockopt":       {Context: "bpf_sockopt"},
	"cgroup/dev":              {Context: "bpf_cgroup_dev_ctx"},
}

// Of returns the program type section names, such as "kprobe" for "kprobe/sys_open", or "" if it names none, as libbpf
// takes it: "xdp/devmp" names none, though cilium/ebpf takes it for "xdp".
func Of(section string) string {
	if _, ok := Types[section]; ok {
		return section
	}
	if name, _, ok := strings.Cut(section, "/"); ok && Types[name].Target {
		return name
	}
	return ""
}

// Matches reports whether section is programType's, or below it, as "xdp/devmap" is below "xdp".
func Matches(section, programType string) bool {
	return section == programType || strings.HasPrefix(section, programType+"/")
}

// ContextOf returns the name of the struct of the context of a program in section, or "" if it has none: its type's, or,
// for an iterator program, that of what it iterates over, such as bpf_iter__task for iter/task. The kernel does not
// recognize an iterator's context by it among a global function's parameters, so it is not its type's Context.
func ContextOf(section string) string {
	typ := Of(section)
	if target, ok := strings.CutPrefix(section, typ+"/"); ok && (typ == "iter" || typ == "iter.s") {
		return "bpf_iter__" + target
	}
	return Types[typ].Context
}

// ArgumentsOf returns where a program in section, one of a type tinybpf builds, finds its arguments.
func ArgumentsOf(section string) Arguments {
	return Types[Of(section)].Arguments
}

// IsStructOps reports whether section is a struct_ops program's, which may be sleepable.
func IsStructOps(section string) bool {
	typ := Of(section)
	return typ == "struct_ops" || typ == "struct_ops.s"
}
