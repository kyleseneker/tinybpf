package transform

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestSnakeToCamel(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"bpf_map_lookup_elem", "bpfMapLookupElem"},
		{"bpf_get_current_pid_tgid", "bpfGetCurrentPidTgid"},
		{"bpf_l3_csum_replace", "bpfL3CsumReplace"},
		{"bpf_skc_to_tcp6_sock", "bpfSkcToTcp6Sock"},
		{"bpf_tcp_raw_gen_syncookie_ipv4", "bpfTcpRawGenSyncookieIpv4"},
		{"bpf_jiffies64", "bpfJiffies64"},
		{"bpf_d_path", "bpfDPath"},
		{"bpf_redirect", "bpfRedirect"},
		{"bpf_bind", "bpfBind"},
		{"bpf_loop", "bpfLoop"},
		{"trailing_", "trailing"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := snakeToCamel(tt.in); got != tt.want {
				t.Errorf("snakeToCamel(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestStripTrailingUndef(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"ptr undef", ""},
		{"ptr nonnull %sa, i32 16, ptr %5, ptr undef", "ptr nonnull %sa, i32 16, ptr %5"},
		{
			"ptr nonnull @main.events, ptr nonnull %ev, i64 16, i64 0, ptr undef",
			"ptr nonnull @main.events, ptr nonnull %ev, i64 16, i64 0",
		},
		{"i32 42", "i32 42"},
		{"ptr undef, i64 1", "ptr undef, i64 1"},
		{"i64 1, ptr undef, i32 2", "i64 1, ptr undef, i32 2"},
		{"", ""},
	}
	operands := func(s string) []ir.Operand {
		var ops []ir.Operand
		for _, a := range ir.SplitOperands(s) {
			ops = append(ops, ir.ParseOperand(a))
		}
		return ops
	}
	for _, tt := range tests {
		if got := stripTrailingUndef(operands(tt.in)); !slices.Equal(got, operands(tt.want)) {
			t.Errorf("stripTrailingUndef(%q) = %v, want %q", tt.in, got, tt.want)
		}
	}
}

func TestBPFPackageMatchesHelperTable(t *testing.T) {
	src, err := os.ReadFile("../../bpf/helpers.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := make(map[string]bool)
	for _, m := range regexp.MustCompile(`(?m)^func (\w+)\(`).FindAllStringSubmatch(string(src), -1) {
		declared[helperKey("main.bpf"+m[1])] = true
	}
	for id, name := range bpfHelperNames {
		if name != "" && !declared[helperKey("main."+snakeToCamel("bpf_"+name))] {
			t.Errorf("helper %d (bpf_%s) has no declaration in bpf/helpers.go; run go generate in internal/transform", id, name)
		}
	}
	if len(declared) != len(helperIDsByKey) {
		t.Errorf("bpf/helpers.go declares %d helpers, the table has %d", len(declared), len(helperIDsByKey))
	}
}
