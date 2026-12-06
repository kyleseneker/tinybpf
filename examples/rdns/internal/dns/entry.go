// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
//
// Changed from the original: handleDNSMessage of package xdp, which takes a ring buffer record and returns OBI's
// store.DNSEntry, as Parse of package dns, which takes the record's bytes and returns an Entry (see LICENSE in this
// directory).

// Package dns parses the DNS responses the rdns BPF program sends to userspace, as OBI's reverse DNS does.
package dns

import "net"

// typeA is the type of a DNS record that holds an IPv4 address.
const typeA = 1

// Entry is a host name and the IPv4 addresses a DNS response gives it.
type Entry struct {
	HostName string
	IPs      []string
}

// Parse returns the name of the first question of the DNS response in raw, and the addresses of its A records, or
// nil if raw is not a valid response or has no A records.
func Parse(raw []byte) *Entry {
	dnsMessage := parseDNSMessage(raw)

	if dnsMessage == nil || len(dnsMessage.questions) == 0 {
		return nil
	}

	entry := Entry{
		HostName: dnsMessage.questions[0].qName,
		IPs:      make([]string, 0, len(dnsMessage.answers)),
	}

	for _, answer := range dnsMessage.answers {
		if answer.typ != typeA {
			continue
		}

		ipStr := net.IP(answer.data).String()
		entry.IPs = append(entry.IPs, ipStr)
	}

	if len(entry.IPs) == 0 {
		return nil
	}

	return &entry
}
