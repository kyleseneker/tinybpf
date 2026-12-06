package main

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/examples/rdns/internal/dns"
)

func TestMessage(t *testing.T) {
	ip1, ip2 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	tests := []struct {
		name    string
		host    string
		ips     []netip.Addr
		query   bool
		want    *dns.Entry
		wantErr string
	}{
		{name: "response", host: "v4.tinybpf.test", ips: []netip.Addr{ip1, ip2},
			want: &dns.Entry{HostName: "v4.tinybpf.test", IPs: []string{"192.0.2.1", "192.0.2.2"}}},
		{name: "query", host: "query.tinybpf.test", ips: []netip.Addr{ip1}, query: true,
			want: &dns.Entry{HostName: "query.tinybpf.test", IPs: []string{"192.0.2.1"}}},
		{name: "no addresses", host: "a.test", wantErr: "give 1 to 8 addresses"},
		{name: "too many addresses", host: "a.test", ips: slices.Repeat([]netip.Addr{ip1}, 9), wantErr: "give 1 to 8 addresses"},
		{name: "empty label", host: "a..test", ips: []netip.Addr{ip1}, wantErr: `"a..test" is not a host name`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := message(tt.host, tt.ips, tt.query)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("message() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// The parser reads the question and records alike for a query; the BPF program checks the flags.
			entry := dns.Parse(got)
			if entry == nil || entry.HostName != tt.want.HostName || len(entry.IPs) != len(tt.want.IPs) {
				t.Fatalf("message() parses as %+v, want %+v", entry, tt.want)
			}
			wantFlags := []byte{0x81, 0x80}
			if tt.query {
				wantFlags = []byte{0x01, 0x00}
			}
			if !bytes.Equal(got[2:4], wantFlags) {
				t.Errorf("message() flags = %x, want %x", got[2:4], wantFlags)
			}
		})
	}
}
