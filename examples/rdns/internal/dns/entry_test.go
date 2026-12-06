// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
//
// Changed from the original: tests of Parse, ported from the tests of package xdp (see LICENSE in this directory).

package dns

import (
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	twoA := compressedResponse(typeA, typeA, aData)
	twoA[7] = 2 // ancount
	twoA = append(twoA, compressedRecord(12, []byte{192, 0, 2, 2})...)
	// The BPF program sends a response in a record of 256 bytes, zeroed after the response.
	padded := append(compressedResponse(typeA, typeA, aData), make([]byte, 200)...)
	tests := []struct {
		name string
		raw  []byte
		want *Entry
	}{
		{"A record", compressedResponse(typeA, typeA, aData), &Entry{HostName: "example.com", IPs: []string{"192.0.2.1"}}},
		{"two A records", twoA, &Entry{HostName: "example.com", IPs: []string{"192.0.2.1", "192.0.2.2"}}},
		{"record padded with zeros", padded, &Entry{HostName: "example.com", IPs: []string{"192.0.2.1"}}},
		{"AAAA record", compressedResponse(typeAAAA, typeAAAA, aaaaData), nil},
		{"CNAME record", compressedResponse(typeA, typeCNAME, cnameData), nil},
		{"not a response", []byte{0, 1}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Parse(tt.raw); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Parse() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
