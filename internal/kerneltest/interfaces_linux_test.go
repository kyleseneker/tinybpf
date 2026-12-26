package kerneltest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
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
	setInterface(t, syscall.IfInfomsg{}, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL,
		attribute(syscall.IFLA_IFNAME, []byte("primary\x00")),
		attribute(syscall.IFLA_LINKINFO, attribute(infoKind, []byte("netkit")),
			attribute(infoData, attribute(peerInfo, make([]byte, syscall.SizeofIfInfomsg), peerName))))
	start(t, "primary")
	start(t, "peer")
	primary, peer = interfaceNamed(t, "primary"), interfaceNamed(t, "peer")
	awaitPath(t, primary, peer)
	awaitPath(t, peer, primary)
	return primary, peer
}

// awaitPath waits until what one interface sends reaches another: one that is up drops it until its queue starts too.
func awaitPath(t *testing.T, from, to *net.Interface) {
	t.Helper()
	const port = 7000
	sender, receiver := dialOn(t, from, port), listenOn(t, to, port)
	for began := time.Now(); time.Since(began) < 5*time.Second; {
		write(t, sender, "ready")
		if err := receiver.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := receiver.Read(make([]byte, 5)); err == nil {
			return
		}
	}
	t.Fatalf("nothing that %s sends reaches %s", from.Name, to.Name)
}

// start has the interface that name names send and receive.
func start(t *testing.T, name string) {
	t.Helper()
	index := int32(interfaceNamed(t, name).Index)
	setInterface(t, syscall.IfInfomsg{Index: index, Flags: syscall.IFF_UP, Change: syscall.IFF_UP}, 0)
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

// setInterface has the kernel make or change the interface that info and attributes describe.
func setInterface(t *testing.T, info syscall.IfInfomsg, flags uint16, attributes ...[]byte) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	var request bytes.Buffer
	header := syscall.NlMsghdr{Type: syscall.RTM_NEWLINK, Flags: syscall.NLM_F_REQUEST | syscall.NLM_F_ACK | flags}
	body := bytes.Join(attributes, nil)
	header.Len = uint32(syscall.SizeofNlMsghdr + syscall.SizeofIfInfomsg + len(body))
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
		t.Fatalf("setting an interface: %v", syscall.Errno(errno))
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
