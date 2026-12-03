package pipeline

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// knownProgramTypes maps BPF program type names to their descriptions. The names are libbpf's section names, without
// what follows a "/" (a section "kprobe/do_unlinkat" has type "kprobe"), except where libbpf's name includes it.
var knownProgramTypes = map[string]string{
	"socket":                  "Socket filter",
	"sk_reuseport":            "SK reuseport",
	"kprobe":                  "Kprobe",
	"kretprobe":               "Kretprobe",
	"kprobe.multi":            "Kprobe multi",
	"kretprobe.multi":         "Kretprobe multi",
	"kprobe.session":          "Kprobe session",
	"ksyscall":                "Syscall kprobe",
	"kretsyscall":             "Syscall kretprobe",
	"uprobe":                  "Uprobe",
	"uretprobe":               "Uretprobe",
	"uprobe.s":                "Uprobe sleepable",
	"uretprobe.s":             "Uretprobe sleepable",
	"uprobe.multi":            "Uprobe multi",
	"uretprobe.multi":         "Uretprobe multi",
	"uprobe.multi.s":          "Uprobe multi sleepable",
	"uretprobe.multi.s":       "Uretprobe multi sleepable",
	"uprobe.session":          "Uprobe session",
	"uprobe.session.s":        "Uprobe session sleepable",
	"usdt":                    "USDT",
	"usdt.s":                  "USDT sleepable",
	"tracepoint":              "Tracepoint",
	"tp":                      "Tracepoint",
	"tracepoint.s":            "Tracepoint sleepable",
	"tp.s":                    "Tracepoint sleepable",
	"raw_tracepoint":          "Raw tracepoint",
	"raw_tp":                  "Raw tracepoint",
	"raw_tracepoint.s":        "Raw tracepoint sleepable",
	"raw_tp.s":                "Raw tracepoint sleepable",
	"raw_tracepoint.w":        "Writable raw tracepoint",
	"raw_tp.w":                "Writable raw tracepoint",
	"tp_btf":                  "BTF-enabled tracepoint",
	"tp_btf.s":                "BTF-enabled tracepoint sleepable",
	"fentry":                  "Fentry",
	"fexit":                   "Fexit",
	"fmod_ret":                "Fmod ret",
	"fentry.s":                "Fentry sleepable",
	"fexit.s":                 "Fexit sleepable",
	"fmod_ret.s":              "Fmod ret sleepable",
	"fentry.multi":            "Fentry multi",
	"fexit.multi":             "Fexit multi",
	"fentry.multi.s":          "Fentry multi sleepable",
	"fexit.multi.s":           "Fexit multi sleepable",
	"fsession":                "Fsession",
	"fsession.s":              "Fsession sleepable",
	"fsession.multi":          "Fsession multi",
	"fsession.multi.s":        "Fsession multi sleepable",
	"freplace":                "Freplace",
	"lsm":                     "LSM",
	"lsm.s":                   "LSM sleepable",
	"lsm_cgroup":              "LSM cgroup",
	"syscall":                 "Syscall",
	"xdp":                     "XDP",
	"xdp.frags":               "XDP with fragments",
	"perf_event":              "Perf event",
	"tc":                      "TC",
	"classifier":              "TC classifier",
	"action":                  "TC action",
	"tcx":                     "TCX",
	"netkit":                  "Netkit",
	"lwt_in":                  "LWT in",
	"lwt_out":                 "LWT out",
	"lwt_xmit":                "LWT xmit",
	"lwt_seg6local":           "LWT seg6local",
	"sockops":                 "Sock ops",
	"sk_skb":                  "SK SKB",
	"sk_skb/stream_parser":    "SK SKB stream parser",
	"sk_skb/stream_verdict":   "SK SKB stream verdict",
	"sk_skb/verdict":          "SK SKB verdict",
	"sk_msg":                  "SK msg",
	"sk_lookup":               "SK lookup",
	"lirc_mode2":              "LIRC mode2",
	"flow_dissector":          "Flow dissector",
	"netfilter":               "Netfilter",
	"cgroup_skb":              "Cgroup SKB",
	"cgroup/skb":              "Cgroup SKB",
	"cgroup/sock":             "Cgroup sock",
	"cgroup/sock_create":      "Cgroup sock create",
	"cgroup/sock_release":     "Cgroup sock release",
	"cgroup/post_bind4":       "Cgroup post-bind4",
	"cgroup/post_bind6":       "Cgroup post-bind6",
	"cgroup/bind4":            "Cgroup bind4",
	"cgroup/bind6":            "Cgroup bind6",
	"cgroup/connect4":         "Cgroup connect4",
	"cgroup/connect6":         "Cgroup connect6",
	"cgroup/connect_unix":     "Cgroup connect unix",
	"cgroup/sendmsg4":         "Cgroup sendmsg4",
	"cgroup/sendmsg6":         "Cgroup sendmsg6",
	"cgroup/sendmsg_unix":     "Cgroup sendmsg unix",
	"cgroup/recvmsg4":         "Cgroup recvmsg4",
	"cgroup/recvmsg6":         "Cgroup recvmsg6",
	"cgroup/recvmsg_unix":     "Cgroup recvmsg unix",
	"cgroup/getpeername4":     "Cgroup getpeername4",
	"cgroup/getpeername6":     "Cgroup getpeername6",
	"cgroup/getpeername_unix": "Cgroup getpeername unix",
	"cgroup/getsockname4":     "Cgroup getsockname4",
	"cgroup/getsockname6":     "Cgroup getsockname6",
	"cgroup/getsockname_unix": "Cgroup getsockname unix",
	"cgroup/sysctl":           "Cgroup sysctl",
	"cgroup/getsockopt":       "Cgroup getsockopt",
	"cgroup/setsockopt":       "Cgroup setsockopt",
	"cgroup/dev":              "Cgroup device",
}

// InferProgramType returns the BPF program type shared by all section names,
// or "" if there are none or they span more than one type, as in a probe pair.
func InferProgramType(sections map[string]string) string {
	inferred := ""
	for _, section := range sections {
		pt := programTypeFromSection(section)
		if pt == "" {
			continue
		}
		if inferred != "" && inferred != pt {
			return ""
		}
		inferred = pt
	}
	return inferred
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

// ValidateProgramType checks that each section is the section of a BPF program type that tinybpf builds, and of
// programType, if set.
func ValidateProgramType(programType string, sections map[string]string) error {
	if reason, ok := rejectedSectionReason(programType); ok {
		return fmt.Errorf("--program-type %q: %s", programType, reason)
	}
	programs := slices.Sorted(maps.Keys(sections))
	for _, fn := range programs {
		if err := validateSection(fn, sections[fn]); err != nil {
			return err
		}
	}

	if programType == "" {
		return nil
	}

	if !isKnownType(programType) {
		return fmt.Errorf("unknown --program-type %q; known types: %s",
			programType, knownTypeList())
	}

	for _, fn := range programs {
		if !matchesProgramType(sections[fn], programType) {
			return fmt.Errorf("section %q for program %q does not match --program-type %q",
				sections[fn], fn, programType)
		}
	}
	return nil
}

// validateSection returns an error unless section, program fn's, is the section of a program type tinybpf builds.
func validateSection(fn, section string) error {
	if reason, ok := rejectedSectionReason(section); ok {
		return fmt.Errorf("section %q for program %q: %s", section, fn, reason)
	}
	if programTypeFromSection(section) == "" {
		return fmt.Errorf("section %q for program %q is not the section of a BPF program type%s",
			section, fn, suggestSection(section))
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
		d := editDistance(strings.Join(segments[:n], "/"), name)
		if d <= max(1, len(name)/3) && (best == "" || d < bestDist) {
			best, bestDist = strings.Join(append([]string{name}, segments[n:]...), "/"), d
		}
	}
	if best == "" {
		return ""
	}
	return fmt.Sprintf("; did you mean %q?", best)
}

// editDistance returns the optimal string alignment distance between a and b: the number of insertions, deletions,
// substitutions, and swaps of adjacent characters that turn a into b.
func editDistance(a, b string) int {
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(a)][len(b)]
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
