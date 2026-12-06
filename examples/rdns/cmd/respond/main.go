// Command respond sends a DNS response from UDP port 53 over loopback, as a DNS server does, for the smoke test to
// check what rdns prints: a response to a query for -name, with an A record for each address in -a, to -to. With
// -query, it sends a query with the same records instead, which rdns must not print.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
)

// maxAddresses bounds the A records of a message, so that a response fits in the 256 bytes of a packet rdns sends to
// userspace.
const maxAddresses = 8

func main() {
	name := flag.String("name", "", "Host name of the question.")
	addrs := flag.String("a", "", "Comma-separated IPv4 addresses of the A records.")
	to := flag.String("to", "127.0.0.1:5353", "Address to send the response to, over loopback.")
	query := flag.Bool("query", false, "Send a query, not a response.")
	flag.Parse()

	if err := run(*name, *addrs, *to, *query); err != nil {
		log.Fatal(err)
	}
}

// run sends the message from port 53 of the loopback address of to's family.
func run(name, addrs, to string, query bool) error {
	dst, err := netip.ParseAddrPort(to)
	if err != nil {
		return fmt.Errorf("parse -to: %w", err)
	}
	var ips []netip.Addr
	for s := range strings.SplitSeq(addrs, ",") {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("-a: %q is not an IPv4 address", s)
		}
		ips = append(ips, ip)
	}
	msg, err := message(name, ips, query)
	if err != nil {
		return err
	}
	src := netip.IPv6Loopback()
	if dst.Addr().Is4() {
		src = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	conn, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 53)), net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	fmt.Printf("sent %d bytes from %s to %s\n", len(msg), conn.LocalAddr(), dst)
	return nil
}

// message returns a DNS response, or a query if query is set, to a query for the A records of name, with an A record
// for each of ips whose name points to the question's.
func message(name string, ips []netip.Addr, query bool) ([]byte, error) {
	if len(ips) == 0 || len(ips) > maxAddresses {
		return nil, fmt.Errorf("give 1 to %d addresses", maxAddresses)
	}
	flags := uint16(0x8180) // a response, recursion desired and available
	if query {
		flags = 0x0100 // a query, recursion desired
	}
	msg := binary.BigEndian.AppendUint16(nil, 0x1234) // ID
	msg = binary.BigEndian.AppendUint16(msg, flags)
	msg = binary.BigEndian.AppendUint16(msg, 1)                // QDCOUNT
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(ips))) //nolint:gosec // ANCOUNT, at most maxAddresses
	msg = binary.BigEndian.AppendUint32(msg, 0)                // NSCOUNT, ARCOUNT
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("%q is not a host name", name)
		}
		msg = append(msg, byte(len(label))) //nolint:gosec // at most 63, checked above
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 1) // QTYPE A
	msg = binary.BigEndian.AppendUint16(msg, 1) // QCLASS IN
	for _, ip := range ips {
		msg = append(msg, 0xc0, 12)                  // the question's name, at offset 12
		msg = binary.BigEndian.AppendUint16(msg, 1)  // TYPE A
		msg = binary.BigEndian.AppendUint16(msg, 1)  // CLASS IN
		msg = binary.BigEndian.AppendUint32(msg, 60) // TTL
		msg = binary.BigEndian.AppendUint16(msg, 4)  // RDLENGTH
		msg = append(msg, ip.AsSlice()...)
	}
	return msg, nil
}
