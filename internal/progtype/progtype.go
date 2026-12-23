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
}

// Types holds the BPF program types tinybpf builds, by name. The names are libbpf's section names, without what
// follows a "/" (a section "kprobe/do_unlinkat" has type "kprobe"), except where libbpf's name includes it, and only
// those cilium/ebpf, which generated loaders load objects with, gives a type: it skips a program of no type.
var Types = map[string]Type{
	"socket":                  {Context: "__sk_buff"},
	"sk_reuseport":            {Context: "sk_reuseport_md"},
	"kprobe":                  {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"kretprobe":               {Context: "bpf_user_pt_regs_t", Arguments: Result},
	"kprobe.multi":            {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"kretprobe.multi":         {Context: "bpf_user_pt_regs_t", Arguments: Result},
	"kprobe.session":          {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"ksyscall":                {Context: "bpf_user_pt_regs_t", Arguments: SyscallRegisters},
	"kretsyscall":             {Context: "bpf_user_pt_regs_t", Arguments: Result},
	"uprobe":                  {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"uretprobe":               {Context: "bpf_user_pt_regs_t", Arguments: Result},
	"uprobe.s":                {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"uretprobe.s":             {Context: "bpf_user_pt_regs_t", Arguments: Result},
	"uprobe.multi":            {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"uretprobe.multi":         {Context: "bpf_user_pt_regs_t", Arguments: Result},
	"uprobe.multi.s":          {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"uretprobe.multi.s":       {Context: "bpf_user_pt_regs_t", Arguments: Result},
	"uprobe.session":          {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"uprobe.session.s":        {Context: "bpf_user_pt_regs_t", Arguments: Registers},
	"usdt":                    {Context: "bpf_user_pt_regs_t"},
	"usdt.s":                  {Context: "bpf_user_pt_regs_t"},
	"tracepoint":              {},
	"tp":                      {},
	"raw_tracepoint":          {Context: "bpf_raw_tracepoint_args", Arguments: Slots},
	"raw_tp":                  {Context: "bpf_raw_tracepoint_args", Arguments: Slots},
	"raw_tracepoint.w":        {Context: "bpf_raw_tracepoint_args", Arguments: Slots},
	"raw_tp.w":                {Context: "bpf_raw_tracepoint_args", Arguments: Slots},
	"tp_btf":                  {Arguments: Slots},
	"fentry":                  {Arguments: Slots},
	"fexit":                   {Arguments: Slots},
	"fmod_ret":                {Arguments: Slots},
	"fentry.s":                {Arguments: Slots},
	"fexit.s":                 {Arguments: Slots},
	"fmod_ret.s":              {Arguments: Slots},
	"fsession":                {Arguments: Slots},
	"fsession.s":              {Arguments: Slots},
	"freplace":                {Arguments: Parameters},
	"lsm":                     {Arguments: Slots},
	"lsm.s":                   {Arguments: Slots},
	"lsm_cgroup":              {Arguments: Slots},
	"iter":                    {Arguments: Slots},
	"iter.s":                  {Arguments: Slots},
	"struct_ops":              {Arguments: Slots},
	"struct_ops.s":            {Arguments: Slots},
	"syscall":                 {},
	"xdp":                     {Context: "xdp_md"},
	"xdp.frags":               {Context: "xdp_md"},
	"perf_event":              {Context: "bpf_perf_event_data"},
	"tc":                      {Context: "__sk_buff"},
	"classifier":              {Context: "__sk_buff"},
	"action":                  {Context: "__sk_buff"},
	"tcx":                     {Context: "__sk_buff"},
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

// Of returns the program type section names, such as "kprobe" for "kprobe/sys_open", preferring the longest
// ("sk_skb/stream_parser" over "sk_skb"), or "" if it names none.
func Of(section string) string {
	best := ""
	for name := range Types {
		if Matches(section, name) && len(name) > len(best) {
			best = name
		}
	}
	return best
}

// Matches reports whether section is programType's, or a child of it.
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
