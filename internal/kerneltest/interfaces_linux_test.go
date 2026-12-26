package kerneltest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// newNetwork gives the test a network of its own, where nothing else sends and the host's settings don't apply.
func newNetwork(t *testing.T) {
	t.Helper()
	runtime.LockOSThread() // and never unlock it: the network ends with the thread, which ends with the test's goroutine
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
}

// loopback returns the loopback interface of a new network.
func loopback(t *testing.T) *net.Interface {
	t.Helper()
	newNetwork(t)
	start(t, "lo")
	return interfaceNamed(t, "lo")
}

// interfaces returns the two ends of a new netkit device, its primary interface and its peer, in a new network.
func interfaces(t *testing.T) (primary, peer *net.Interface) {
	t.Helper()
	newNetwork(t)
	const infoKind, infoData, peerInfo = 1, 2, 1 // IFLA_INFO_KIND, IFLA_INFO_DATA, and IFLA_NETKIT_PEER_INFO
	peerName := attribute(syscall.IFLA_IFNAME, []byte("peer\x00"))
	request(t, syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, syscall.IfInfomsg{},
		attribute(syscall.IFLA_IFNAME, []byte("primary\x00")),
		attribute(syscall.IFLA_LINKINFO, attribute(infoKind, []byte("netkit")),
			attribute(infoData, attribute(peerInfo, make([]byte, syscall.SizeofIfInfomsg), peerName))))
	start(t, "primary")
	start(t, "peer")
	primary, peer = interfaceNamed(t, "primary"), interfaceNamed(t, "peer")
	const port = 7000 // interfaces that are up drop what they are to send until their queues start too
	awaitPath(t, dialOn(t, primary, port), listenOn(t, peer, port))
	awaitPath(t, dialOn(t, peer, port), listenOn(t, primary, port))
	return primary, peer
}

// awaitPath waits until what one socket sends reaches another.
func awaitPath(t *testing.T, sender, receiver net.Conn) {
	t.Helper()
	for began := time.Now(); time.Since(began) < 5*time.Second; {
		write(t, sender, "ready")
		if err := receiver.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := receiver.Read(make([]byte, 5)); err == nil {
			return
		}
	}
	t.Fatalf("nothing from %s reaches %s", sender.LocalAddr(), receiver.LocalAddr())
}

// start has the interface that name names send and receive.
func start(t *testing.T, name string) {
	t.Helper()
	index := int32(interfaceNamed(t, name).Index)
	request(t, syscall.RTM_NEWLINK, 0, syscall.IfInfomsg{Index: index, Flags: syscall.IFF_UP, Change: syscall.IFF_UP})
}

// interfaceNamed returns the interface that name names.
func interfaceNamed(t *testing.T, name string) *net.Interface {
	t.Helper()
	i, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// route runs the program at a hook of the route to an address of a new network, which it returns with a port of 0.
func (l *loaded) route(hook uint16) (at string) {
	l.t.Helper()
	const tunnelBPF = 6 // LWTUNNEL_ENCAP_BPF
	to := netip.MustParseAddr("192.0.2.1")
	addRoute(l.t, loopback(l.t), to, tunnelBPF, attribute(hook, l.attribute()))
	return netip.AddrPortFrom(to, 0).String()
}

// segment runs the program for what goes to one address of a new network by way of another, and has it send that on from
// one interface to another, and so not through the loopback one, which the kernel refuses.
func (l *loaded) segment() (by netip.Addr, at string) {
	l.t.Helper()
	const tunnelSeg6Local, action, actionBPF, bpfAttribute = 7, 1, 15, 8 // LWTUNNEL_ENCAP_SEG6_LOCAL, and its attributes
	primary, _ := interfaces(l.t)
	start(l.t, "lo")
	for _, setting := range []string{"all/forwarding", "all/seg6_enabled", "peer/seg6_enabled"} {
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+setting, []byte("1"), 0); err != nil {
			l.t.Fatal(err)
		}
	}
	by, to := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8:1::1")
	const noDetection = 2 // IFA_F_NODAD: use the address at once
	request(l.t, syscall.RTM_NEWADDR, syscall.NLM_F_CREATE, syscall.IfAddrmsg{
		Family: syscall.AF_INET6, Prefixlen: 64, Flags: noDetection, Index: uint32(primary.Index),
	}, attribute(syscall.IFA_ADDRESS, to.AsSlice()))
	at = netip.AddrPortFrom(to, 0).String()
	receiver := listenPacket(l.t, "udp6", at).(*net.UDPConn)
	awaitPath(l.t, dial(l.t, "udp6", receiver.LocalAddr().String()), receiver) // the kernel adds the address's route later
	addRoute(l.t, interfaceNamed(l.t, "lo"), by, tunnelSeg6Local, attribute(action, number(actionBPF)), attribute(bpfAttribute, l.attribute()))
	l.set("to", address(netip.AddrPortFrom(to.Next(), 0).String())) // which primary reaches
	return by, at
}

// attribute returns the attributes that name the program in a request for a route.
func (l *loaded) attribute() []byte {
	return append(attribute(1, number(l.Programs[l.name].FD())), attribute(2, []byte(l.name+"\x00"))...)
}

// addRoute adds a route to an address of the test's network by way of a tunnel.
func addRoute(t *testing.T, i *net.Interface, to netip.Addr, tunnel uint16, tunnelAttributes ...[]byte) {
	t.Helper()
	const encapType, encap = 21, 22 // RTA_ENCAP_TYPE and RTA_ENCAP
	family := uint8(syscall.AF_INET)
	if to.Is6() {
		family = syscall.AF_INET6
	}
	request(t, syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, syscall.RtMsg{
		Family: family, Dst_len: uint8(to.BitLen()), Table: syscall.RT_TABLE_LOCAL, Protocol: syscall.RTPROT_BOOT,
		Scope: syscall.RT_SCOPE_HOST, Type: syscall.RTN_LOCAL,
	}, attribute(syscall.RTA_DST, to.AsSlice()), attribute(syscall.RTA_OIF, number(i.Index)),
		attribute(encapType, binary.NativeEndian.AppendUint16(nil, tunnel)), attribute(encap, tunnelAttributes...))
}

// number returns the value of an attribute that is a number.
func number(n int) []byte { return binary.NativeEndian.AppendUint32(nil, uint32(n)) }

// request has the kernel make or change the interface or route that info and attributes describe.
func request(t *testing.T, kind, flags uint16, info any, attributes ...[]byte) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	var request bytes.Buffer
	header := syscall.NlMsghdr{Type: kind, Flags: syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | flags}
	body := bytes.Join(attributes, nil)
	header.Len = uint32(syscall.SizeofNlMsghdr + binary.Size(info) + len(body))
	for _, part := range []any{header, info, body} {
		if err := binary.Write(&request, binary.NativeEndian, part); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Sendto(fd, request.Bytes(), 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4096)
	if _, _, err := syscall.Recvfrom(fd, reply, 0); err != nil {
		t.Fatal(err)
	}
	if errno := -int32(binary.NativeEndian.Uint32(reply[syscall.SizeofNlMsghdr:])); errno != 0 {
		t.Fatalf("making or changing an interface or route: %v", syscall.Errno(errno))
	}
}

// attribute returns a netlink attribute of a kind that holds values.
func attribute(kind uint16, values ...[]byte) []byte {
	value := bytes.Join(values, nil)
	b := binary.NativeEndian.AppendUint16(nil, uint16(syscall.SizeofRtAttr+len(value)))
	b = binary.NativeEndian.AppendUint16(b, kind)
	return append(append(b, value...), make([]byte, -len(value)&3)...)
}

// on has a socket send and receive only at the interface i, and not receive what it sends itself.
func on(i *net.Interface) func(network, address string, conn syscall.RawConn) error {
	return func(_, _ string, conn syscall.RawConn) error {
		var err error
		if err := conn.Control(func(fd uintptr) {
			err = errors.Join(syscall.BindToDevice(int(fd), i.Name),
				syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 0))
		}); err != nil {
			return err
		}
		return err
	}
}
