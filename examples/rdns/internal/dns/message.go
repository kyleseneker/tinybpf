// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
//
// Changed from the original: moved from package xdp to package dns, without the accessors of the header's flags,
// which nothing uses (see LICENSE in this directory).

package dns

type question struct {
	qName  string
	qType  uint16
	qClass uint16
}

type record struct {
	name  string
	typ   uint16
	class uint16
	ttl   uint32
	data  []byte
}

type dnsMessage struct {
	id      uint16
	flagsHi uint8
	flagsLo uint8

	questions []*question

	answers []*record
}
