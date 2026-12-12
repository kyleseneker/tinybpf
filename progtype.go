package tinybpf

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/suggest"
)

// knownProgramTypes holds the BPF program types tinybpf builds. The names are libbpf's section names, without
// what follows a "/" (a section "kprobe/do_unlinkat" has type "kprobe"), except where libbpf's name includes it, and
// only those cilium/ebpf, which generated loaders load objects with, gives a type: it skips a program of no type.
var knownProgramTypes = map[string]bool{
	"socket":                  true,
	"sk_reuseport":            true,
	"kprobe":                  true,
	"kretprobe":               true,
	"kprobe.multi":            true,
	"kretprobe.multi":         true,
	"kprobe.session":          true,
	"ksyscall":                true,
	"kretsyscall":             true,
	"uprobe":                  true,
	"uretprobe":               true,
	"uprobe.s":                true,
	"uretprobe.s":             true,
	"uprobe.multi":            true,
	"uretprobe.multi":         true,
	"uprobe.multi.s":          true,
	"uretprobe.multi.s":       true,
	"uprobe.session":          true,
	"uprobe.session.s":        true,
	"usdt":                    true,
	"usdt.s":                  true,
	"tracepoint":              true,
	"tp":                      true,
	"raw_tracepoint":          true,
	"raw_tp":                  true,
	"raw_tracepoint.w":        true,
	"raw_tp.w":                true,
	"tp_btf":                  true,
	"fentry":                  true,
	"fexit":                   true,
	"fmod_ret":                true,
	"fentry.s":                true,
	"fexit.s":                 true,
	"fmod_ret.s":              true,
	"fsession":                true,
	"fsession.s":              true,
	"freplace":                true,
	"lsm":                     true,
	"lsm.s":                   true,
	"lsm_cgroup":              true,
	"syscall":                 true,
	"xdp":                     true,
	"xdp.frags":               true,
	"perf_event":              true,
	"tc":                      true,
	"classifier":              true,
	"action":                  true,
	"tcx":                     true,
	"netkit/primary":          true,
	"netkit/peer":             true,
	"lwt_in":                  true,
	"lwt_out":                 true,
	"lwt_xmit":                true,
	"lwt_seg6local":           true,
	"sockops":                 true,
	"sk_skb":                  true,
	"sk_skb/stream_parser":    true,
	"sk_skb/stream_verdict":   true,
	"sk_skb/verdict":          true,
	"sk_msg":                  true,
	"sk_lookup":               true,
	"lirc_mode2":              true,
	"flow_dissector":          true,
	"netfilter":               true,
	"cgroup_skb/ingress":      true,
	"cgroup_skb/egress":       true,
	"cgroup/skb":              true,
	"cgroup/sock":             true,
	"cgroup/sock_create":      true,
	"cgroup/sock_release":     true,
	"cgroup/post_bind4":       true,
	"cgroup/post_bind6":       true,
	"cgroup/bind4":            true,
	"cgroup/bind6":            true,
	"cgroup/connect4":         true,
	"cgroup/connect6":         true,
	"cgroup/connect_unix":     true,
	"cgroup/sendmsg4":         true,
	"cgroup/sendmsg6":         true,
	"cgroup/sendmsg_unix":     true,
	"cgroup/recvmsg4":         true,
	"cgroup/recvmsg6":         true,
	"cgroup/recvmsg_unix":     true,
	"cgroup/getpeername4":     true,
	"cgroup/getpeername6":     true,
	"cgroup/getpeername_unix": true,
	"cgroup/getsockname4":     true,
	"cgroup/getsockname6":     true,
	"cgroup/getsockname_unix": true,
	"cgroup/sysctl":           true,
	"cgroup/getsockopt":       true,
	"cgroup/setsockopt":       true,
	"cgroup/dev":              true,
}

// programTypeFromSection extracts the BPF program type from a section name
// by matching against known type prefixes (e.g. "kprobe/sys_open" -> "kprobe"),
// preferring the longest ("sk_skb/stream_parser" over "sk_skb").
func programTypeFromSection(section string) string {
	best := ""
	for name := range knownProgramTypes {
		if matchesProgramType(section, name) && len(name) > len(best) {
			best = name
		}
	}
	return best
}

// iterReason is why tinybpf rejects iterator programs.
const iterReason = "iterator programs are not supported by tinybpf (require iterator-specific context handling and " +
	"bpf_iter_* kfunc sequencing)"

// rejectedSections maps prefixes of sections that tinybpf rejects to the reason, so users know the boundary rather
// than hitting an obscure failure later. A struct_ops program's section comes from the bpf.StructOps variable that
// holds it, not from a mapping.
var rejectedSections = map[string]string{
	"iter/":         iterReason,
	"iter.s/":       iterReason,
	"struct_ops/":   "a struct_ops program's section comes from the bpf.StructOps variable that holds it, so it takes no mapping",
	"struct_ops.s/": "sleepable struct_ops programs are not supported",
}

// checkPrograms returns an error for programType, if it is not a program type tinybpf builds, and for each program of
// programs whose section is not the section of one, or not of programType, if it is set.
func checkPrograms(programs map[string]string, programType string) []error {
	var errs []error
	if reason, ok := rejectedSectionReason(programType); ok {
		errs = append(errs, fmt.Errorf("Config.ProgramType %q: %s", programType, reason))
		programType = ""
	} else if programType != "" && !isKnownType(programType) {
		errs = append(errs, fmt.Errorf("Config.ProgramType %q is not a BPF program type; the types are %s", programType,
			knownTypeList()))
		programType = ""
	}
	for _, fn := range slices.Sorted(maps.Keys(programs)) {
		if err := checkSection(fn, programs[fn], programType); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// checkSection returns an error unless section, program fn's, is "", or is the section of a program type tinybpf
// builds, and of programType, if it is set, other than fn, which llc cannot emit.
func checkSection(fn, section, programType string) error {
	if section == "" {
		return nil
	}
	if section == fn {
		return fmt.Errorf("program %q is placed in a section of the same name, which llc cannot emit; use the section "+
			"of its BPF type, such as kprobe/<function> or tracepoint/<category>/<event>", fn)
	}
	if reason, ok := rejectedSectionReason(section); ok {
		return fmt.Errorf("section %q for program %q: %s", section, fn, reason)
	}
	if programTypeFromSection(section) == "" {
		return fmt.Errorf("section %q for program %q is not the section of a BPF program type%s",
			section, fn, suggestSection(section))
	}
	if programType != "" && !matchesProgramType(section, programType) {
		return fmt.Errorf("section %q for program %q is not of Config.ProgramType %q", section, fn, programType)
	}
	return nil
}

// suggestSection returns a question suggesting section with the nearest program type's name in place of its own, or
// "" when no name is near enough to be a misspelling of it.
func suggestSection(section string) string {
	segments := strings.Split(section, "/")
	best, bestDist := "", 0
	for _, name := range slices.Sorted(maps.Keys(knownProgramTypes)) {
		n := strings.Count(name, "/") + 1
		if n > len(segments) {
			continue
		}
		d := suggest.Distance(strings.Join(segments[:n], "/"), name)
		if d <= max(1, len(name)/3) && (best == "" || d < bestDist) {
			best, bestDist = strings.Join(append([]string{name}, segments[n:]...), "/"), d
		}
	}
	if best == "" {
		return ""
	}
	return fmt.Sprintf("; did you mean %q?", best)
}

// rejectedSectionReason reports whether s is a section, or program type, that tinybpf rejects, returning the reason.
func rejectedSectionReason(s string) (string, bool) {
	for prefix, reason := range rejectedSections {
		bare := strings.TrimSuffix(prefix, "/")
		if s == bare || strings.HasPrefix(s, prefix) {
			return reason, true
		}
	}
	return "", false
}

// isKnownType reports whether pt matches a recognized BPF program type.
func isKnownType(pt string) bool {
	_, ok := knownProgramTypes[pt]
	return ok
}

// matchesProgramType reports whether section matches or is a child of programType.
func matchesProgramType(section, programType string) bool {
	return section == programType || strings.HasPrefix(section, programType+"/")
}

// knownTypeList returns a comma-separated list of all recognized program types.
func knownTypeList() string {
	types := make([]string, 0, len(knownProgramTypes))
	for name := range knownProgramTypes {
		types = append(types, name)
	}
	slices.Sort(types)
	return strings.Join(types, ", ")
}
