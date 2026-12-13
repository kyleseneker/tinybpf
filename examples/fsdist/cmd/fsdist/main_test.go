package main

import (
	"strings"
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/examples/fsdist/internal/loader"
)

func TestAliasFS(t *testing.T) {
	tests := []struct {
		name string
		prog string
		want string
	}{
		{name: "an alias", prog: "ext4dist", want: "ext4"},
		{name: "an alias by path", prog: "/usr/sbin/btrfsdist", want: "btrfs"},
		{name: "the command itself", prog: "./fsdist", want: ""},
		{name: "an unknown file system", prog: "ntfsdist", want: ""},
		{name: "another name", prog: "ext4", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := aliasFS(tt.prog); got != tt.want {
				t.Errorf("aliasFS(%q) = %q, want %q", tt.prog, got, tt.want)
			}
		})
	}
}

func TestFsNames(t *testing.T) {
	want := "bcachefs/btrfs/ext4/f2fs/fuse/nfs/xfs/zfs"
	if got := strings.Join(fsNames(), "/"); got != want {
		t.Errorf("fsNames() = %s, want %s", got, want)
	}
}

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name         string
		args         []string
		wantInterval time.Duration
		wantCount    int
		wantErr      string
	}{
		{name: "none", wantInterval: forever * time.Second, wantCount: forever},
		{name: "an interval", args: []string{"5"}, wantInterval: 5 * time.Second, wantCount: forever},
		{name: "an interval and count", args: []string{"1", "10"}, wantInterval: time.Second, wantCount: 10},
		{name: "a zero interval", args: []string{"0"}, wantErr: "invalid interval: 0"},
		{name: "a negative count", args: []string{"1", "-1"}, wantErr: "invalid count: -1"},
		{name: "a word", args: []string{"often"}, wantErr: "invalid interval: often"},
		{name: "a third", args: []string{"1", "2", "3"}, wantErr: "unrecognized positional argument: 3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			interval, count, err := parseArgs(tt.args)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("parseArgs(%q) error = %v, want %q", tt.args, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseArgs(%q): %v", tt.args, err)
			}
			if interval != tt.wantInterval || count != tt.wantCount {
				t.Errorf("parseArgs(%q) = %v, %d, want %v, %d", tt.args, interval, count, tt.wantInterval, tt.wantCount)
			}
		})
	}
}

func TestPrintHists(t *testing.T) {
	var some, both [loader.NumOps][loader.Slots]uint32
	some[loader.Fsync][1] = 2
	both[loader.Read][0] = 1
	both[loader.Getattr][2] = 4
	tests := []struct {
		name  string
		hists [loader.NumOps][loader.Slots]uint32
		unit  string
		want  string
	}{
		{name: "none", unit: "usecs", want: ""},
		{
			name:  "one operation",
			hists: some,
			unit:  "msecs",
			want: "operation = 'fsync'\n" +
				"     msecs               : count    distribution\n" +
				"         0 -> 1          : 0        |                                        |\n" +
				"         2 -> 3          : 2        |****************************************|\n" +
				"\n",
		},
		{
			name:  "two operations",
			hists: both,
			unit:  "usecs",
			want: "operation = 'read'\n" +
				"     usecs               : count    distribution\n" +
				"         0 -> 1          : 1        |****************************************|\n" +
				"\n" +
				"operation = 'getattr'\n" +
				"     usecs               : count    distribution\n" +
				"         0 -> 1          : 0        |                                        |\n" +
				"         2 -> 3          : 0        |                                        |\n" +
				"         4 -> 7          : 4        |****************************************|\n" +
				"\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b strings.Builder
			printHists(&b, tt.hists, tt.unit)
			if b.String() != tt.want {
				t.Errorf("printHists() =\n%s\nwant\n%s", b.String(), tt.want)
			}
		})
	}
}
