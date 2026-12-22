// Package progtype holds the BPF program types tinybpf builds, which a program's section names.
package progtype

import "strings"

// Contexts maps each BPF program type tinybpf builds to the name of its context's struct, by which the kernel
// recognizes the context among a global function's parameters, or to "" for a type whose context has none. The types'
// names are libbpf's section names, without what follows a "/" (a section "kprobe/do_unlinkat" has type "kprobe"),
// except where libbpf's name includes it, and only those cilium/ebpf, which generated loaders load objects with, gives
// a type: it skips a program of no type. The structs are those of the kernel's include/linux/bpf_types.h, and a
// kprobe's bpf_user_pt_regs_t is its typedef of the architecture's registers.
var Contexts = map[string]string{
	"socket":                  "__sk_buff",
	"sk_reuseport":            "sk_reuseport_md",
	"kprobe":                  "bpf_user_pt_regs_t",
	"kretprobe":               "bpf_user_pt_regs_t",
	"kprobe.multi":            "bpf_user_pt_regs_t",
	"kretprobe.multi":         "bpf_user_pt_regs_t",
	"kprobe.session":          "bpf_user_pt_regs_t",
	"ksyscall":                "bpf_user_pt_regs_t",
	"kretsyscall":             "bpf_user_pt_regs_t",
	"uprobe":                  "bpf_user_pt_regs_t",
	"uretprobe":               "bpf_user_pt_regs_t",
	"uprobe.s":                "bpf_user_pt_regs_t",
	"uretprobe.s":             "bpf_user_pt_regs_t",
	"uprobe.multi":            "bpf_user_pt_regs_t",
	"uretprobe.multi":         "bpf_user_pt_regs_t",
	"uprobe.multi.s":          "bpf_user_pt_regs_t",
	"uretprobe.multi.s":       "bpf_user_pt_regs_t",
	"uprobe.session":          "bpf_user_pt_regs_t",
	"uprobe.session.s":        "bpf_user_pt_regs_t",
	"usdt":                    "bpf_user_pt_regs_t",
	"usdt.s":                  "bpf_user_pt_regs_t",
	"tracepoint":              "",
	"tp":                      "",
	"raw_tracepoint":          "bpf_raw_tracepoint_args",
	"raw_tp":                  "bpf_raw_tracepoint_args",
	"raw_tracepoint.w":        "bpf_raw_tracepoint_args",
	"raw_tp.w":                "bpf_raw_tracepoint_args",
	"tp_btf":                  "",
	"fentry":                  "",
	"fexit":                   "",
	"fmod_ret":                "",
	"fentry.s":                "",
	"fexit.s":                 "",
	"fmod_ret.s":              "",
	"fsession":                "",
	"fsession.s":              "",
	"freplace":                "",
	"lsm":                     "",
	"lsm.s":                   "",
	"lsm_cgroup":              "",
	"syscall":                 "",
	"xdp":                     "xdp_md",
	"xdp.frags":               "xdp_md",
	"perf_event":              "bpf_perf_event_data",
	"tc":                      "__sk_buff",
	"classifier":              "__sk_buff",
	"action":                  "__sk_buff",
	"tcx":                     "__sk_buff",
	"netkit/primary":          "__sk_buff",
	"netkit/peer":             "__sk_buff",
	"lwt_in":                  "__sk_buff",
	"lwt_out":                 "__sk_buff",
	"lwt_xmit":                "__sk_buff",
	"lwt_seg6local":           "__sk_buff",
	"sockops":                 "bpf_sock_ops",
	"sk_skb":                  "__sk_buff",
	"sk_skb/stream_parser":    "__sk_buff",
	"sk_skb/stream_verdict":   "__sk_buff",
	"sk_skb/verdict":          "__sk_buff",
	"sk_msg":                  "sk_msg_md",
	"sk_lookup":               "bpf_sk_lookup",
	"lirc_mode2":              "",
	"flow_dissector":          "__sk_buff",
	"netfilter":               "bpf_nf_ctx",
	"cgroup_skb/ingress":      "__sk_buff",
	"cgroup_skb/egress":       "__sk_buff",
	"cgroup/skb":              "__sk_buff",
	"cgroup/sock":             "bpf_sock",
	"cgroup/sock_create":      "bpf_sock",
	"cgroup/sock_release":     "bpf_sock",
	"cgroup/post_bind4":       "bpf_sock",
	"cgroup/post_bind6":       "bpf_sock",
	"cgroup/bind4":            "bpf_sock_addr",
	"cgroup/bind6":            "bpf_sock_addr",
	"cgroup/connect4":         "bpf_sock_addr",
	"cgroup/connect6":         "bpf_sock_addr",
	"cgroup/connect_unix":     "bpf_sock_addr",
	"cgroup/sendmsg4":         "bpf_sock_addr",
	"cgroup/sendmsg6":         "bpf_sock_addr",
	"cgroup/sendmsg_unix":     "bpf_sock_addr",
	"cgroup/recvmsg4":         "bpf_sock_addr",
	"cgroup/recvmsg6":         "bpf_sock_addr",
	"cgroup/recvmsg_unix":     "bpf_sock_addr",
	"cgroup/getpeername4":     "bpf_sock_addr",
	"cgroup/getpeername6":     "bpf_sock_addr",
	"cgroup/getpeername_unix": "bpf_sock_addr",
	"cgroup/getsockname4":     "bpf_sock_addr",
	"cgroup/getsockname6":     "bpf_sock_addr",
	"cgroup/getsockname_unix": "bpf_sock_addr",
	"cgroup/sysctl":           "bpf_sysctl",
	"cgroup/getsockopt":       "bpf_sockopt",
	"cgroup/setsockopt":       "bpf_sockopt",
	"cgroup/dev":              "bpf_cgroup_dev_ctx",
}

// Of returns the program type section names, such as "kprobe" for "kprobe/sys_open", preferring the longest
// ("sk_skb/stream_parser" over "sk_skb"), or "" if it names none.
func Of(section string) string {
	best := ""
	for name := range Contexts {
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
