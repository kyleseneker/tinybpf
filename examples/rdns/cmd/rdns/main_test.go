package main

import (
	"testing"
	"time"

	"github.com/kyleseneker/tinybpf/examples/rdns/internal/dns"
)

func TestFormatEntry(t *testing.T) {
	at := time.Date(2026, 12, 6, 10, 12, 1, 0, time.UTC)
	tests := []struct {
		name  string
		entry dns.Entry
		want  string
	}{
		{"one address", dns.Entry{HostName: "example.com", IPs: []string{"192.0.2.1"}},
			"10:12:01 example.com                    192.0.2.1"},
		{"two addresses", dns.Entry{HostName: "v4.tinybpf.test", IPs: []string{"192.0.2.1", "192.0.2.2"}},
			"10:12:01 v4.tinybpf.test                192.0.2.1,192.0.2.2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatEntry(at, &tt.entry); got != tt.want {
				t.Errorf("formatEntry() = %q, want %q", got, tt.want)
			}
		})
	}
}
