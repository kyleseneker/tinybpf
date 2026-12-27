package kerneltest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/kyleseneker/tinybpf/bpf"
	"github.com/kyleseneker/tinybpf/testdata/kernel/shared"
)

// hooks are the programs that a network hook runs.
var hooks = map[string]program{
	"bind4":            {section: "cgroup/bind4", check: binds("tcp4")},
	"bind6":            {section: "cgroup/bind6", check: binds("tcp6")},
	"connect4":         {section: "cgroup/connect4", check: connects("tcp4")},
	"connect6":         {section: "cgroup/connect6", check: connects("tcp6")},
	"connect_unix":     {section: "cgroup/connect_unix", since: version(6, 7), check: connects("unix")},
	"sendmsg4":         {section: "cgroup/sendmsg4", check: sends("udp4")},
	"sendmsg6":         {section: "cgroup/sendmsg6", check: sends("udp6")},
	"sendmsg_unix":     {section: "cgroup/sendmsg_unix", since: version(6, 7), check: sends("unixgram")},
	"recvmsg4":         {section: "cgroup/recvmsg4", check: receives("udp4")},
	"recvmsg6":         {section: "cgroup/recvmsg6", check: receives("udp6")},
	"recvmsg_unix":     {section: "cgroup/recvmsg_unix", since: version(6, 7), check: receives("unixgram")},
	"getpeername4":     {section: "cgroup/getpeername4", check: namesPeer("tcp4")},
	"getpeername6":     {section: "cgroup/getpeername6", check: namesPeer("tcp6")},
	"getpeername_unix": {section: "cgroup/getpeername_unix", since: version(6, 7), check: namesPeer("unix")},
	"getsockname4":     {section: "cgroup/getsockname4", check: namesSocket("tcp4")},
	"getsockname6":     {section: "cgroup/getsockname6", check: namesSocket("tcp6")},
	"getsockname_unix": {section: "cgroup/getsockname_unix", since: version(6, 7), check: namesSocket("unix")},
	"sock_ops_states": {section: "sockops", check: func(l *loaded) {
		l.attach("sock_ops_states")
		for k, want := range map[uint32]uint32{
			0: bpf.TCPEstablished<<12 | bpf.TCPFinWait1<<8 | bpf.TCPFinWait2<<4 | bpf.TCPClose,
			1: bpf.TCPEstablished<<12 | bpf.TCPCloseWait<<8 | bpf.TCPLastAck<<4 | bpf.TCPClose,
		} {
			l.set("result", uint32(0))
			client, server := l.connect(k)
			client.Close()
			if _, err := read(l.t, server, 1); !errors.Is(err, io.EOF) {
				l.t.Fatalf("reading from a closed connection gives %v", err)
			}
			server.Close()
			l.wantSoon(want)
		}
	}},
	"sock_ops_bytes": {section: "sockops", check: func(l *loaded) {
		l.attach("sock_ops_bytes")
		text := strings.Repeat("a", 1000)
		for k, want := range map[uint32]uint32{0: 1002, 1: 1001} { // TCP counts a SYN and a FIN as a byte each
			l.set("result", uint32(0))
			client, server := l.connect(k)
			write(l.t, client, text)
			wantRead(l.t, server, text)
			client.Close()
			l.wantSoon(want)
		}
	}},
	"sock_ops_settings": {section: "sockops", check: func(l *loaded) {
		l.attach("sock_ops_settings")
		const timeout = 12_345
		client, _ := l.connect(timeout)
		l.want(1)
		raw, err := client.(*net.TCPConn).SyscallConn()
		if err != nil {
			l.t.Fatal(err)
		}
		if err := raw.Control(func(fd uintptr) {
			const tcpUserTimeout = 18
			if got, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout); err != nil || got != timeout {
				l.t.Errorf("TCP_USER_TIMEOUT is %d, %v, want %d", got, err, timeout)
			}
		}); err != nil {
			l.t.Fatal(err)
		}
	}},
	"sock_ops_header": {section: "sockops", check: func(l *loaded) {
		l.attach("sock_ops_header")
		l.connect(0xcafe_f00d)
		l.want(0xcafe_f00d)
	}},
	"msg_verdict": {section: "sk_msg", check: func(l *loaded) {
		l.attachSockets("msg_verdict", "sockets")
		client, server := l.connect(0)
		other, _ := l.connect(0)
		l.putSockets("sockets", client.(*net.TCPConn), other.(*net.TCPConn))
		write(l.t, client, "redirected")
		wantRead(l.t, other, "redirected")
		write(l.t, client, "passed")
		wantRead(l.t, server, "passed")
		_, err := client.Write([]byte("dropped"))
		wantError(l.t, err, syscall.EACCES)
	}},
	"msg_redirect": {section: "sk_msg", with: "add_ends", check: func(l *loaded) {
		l.attachSockets("msg_redirect", "ends")
		l.attach("add_ends")
		listener := listen(l.t, "tcp4", anyAddress("tcp4"))
		l.give(0, port(listener.Addr()))
		client, server := l.accept(listener)
		other, otherServer := l.accept(listener)
		write(l.t, client, "passed")
		wantRead(l.t, server, "passed")
		l.set("k", port(other.LocalAddr()))
		write(l.t, client, "redirected")
		wantRead(l.t, otherServer, "redirected")
	}},
	"stream_verdict": {section: "sk_skb/stream_verdict", check: func(l *loaded) {
		l.attachSockets("stream_verdict", "sockets")
		client, proxy := l.connect(0)
		upstream, server := l.connect(0)
		l.putSockets("sockets", proxy.(*net.TCPConn), upstream.(*net.TCPConn))
		for i, text := range []string{"redirected", "dropped", "passed"} {
			write(l.t, client, text)
			l.wantSoon(uint32(i + 1))
		}
		wantRead(l.t, server, "redirected")
		wantRead(l.t, proxy, "passed")
	}},
	"stream_parser": {section: "sk_skb/stream_parser", with: "stream_verdict", check: func(l *loaded) {
		l.attachSockets("stream_parser", "sockets")
		l.attachSockets("stream_verdict", "sockets")
		client, proxy := l.connect(0)
		upstream, server := l.connect(0)
		l.give(0, uint32(len("redirected")))
		l.putSockets("sockets", proxy.(*net.TCPConn), upstream.(*net.TCPConn))
		write(l.t, client, "redir")
		write(l.t, client, "ected")
		wantRead(l.t, server, "redirected")
		l.want(1)
	}},
	"skb_verdict": {section: "sk_skb/verdict", check: func(l *loaded) {
		l.attachSockets("skb_verdict", "sockets")
		server := listenPacket(l.t, "udp4", anyAddress("udp4")).(*net.UDPConn)
		client := dial(l.t, "udp4", server.LocalAddr().String())
		other := dial(l.t, "udp4", server.LocalAddr().String())
		l.putSockets("sockets", server, other.(*net.UDPConn))
		for i, text := range []string{"redirected", "dropped", "passed"} {
			write(l.t, client, text)
			l.wantSoon(uint32(i + 1))
		}
		wantRead(l.t, other, "redirected")
		wantRead(l.t, server, "passed")
	}},
	"lookup_socket": {section: "sk_lookup", check: func(l *loaded) {
		l.attach("lookup_socket")
		for _, network := range []string{"tcp4", "tcp6"} {
			server, refuses := listen(l.t, network, anyAddress(network)), listen(l.t, network, anyAddress(network))
			at := l.choose(network, refuses.Addr(), server.(*net.TCPListener))
			dial(l.t, network, at)
			wantAddress(l.t, "the connection's", accept(l.t, server).LocalAddr(), at)
			_, err := net.Dial(network, refuses.Addr().String())
			wantError(l.t, err, syscall.ECONNREFUSED)
		}
		for _, network := range []string{"udp4", "udp6"} {
			server, refuses := listenPacket(l.t, network, anyAddress(network)), listenPacket(l.t, network, anyAddress(network))
			client := dial(l.t, network, l.choose(network, refuses.LocalAddr(), server.(*net.UDPConn)))
			write(l.t, client, "chosen")
			wantAddress(l.t, "the sender's", receive(l.t, server), client.LocalAddr().String())
			client = dial(l.t, network, refuses.LocalAddr().String())
			write(l.t, client, "refused")
			_, err := read(l.t, client, 1)
			wantError(l.t, err, syscall.ECONNREFUSED)
		}
	}},
	"lookup_exact": {section: "sk_lookup", check: func(l *loaded) {
		l.attach("lookup_exact")
		first := listen(l.t, "tcp4", anyAddress("tcp4"))
		sharing := listen(l.t, "tcp4", anyAddress("tcp4"))
		server := listen(l.t, "tcp4", sharing.Addr().String())
		at := l.choose("tcp4", first.Addr(), first.(*net.TCPListener), server.(*net.TCPListener))
		for range 16 { // of which half would reach the other socket of the port
			dial(l.t, "tcp4", at)
			accept(l.t, server)
		}
		l.want(port(server.Addr())<<16 | uint32(syscall.EEXIST))
	}},
	"tc_ingress": {section: "tc/ingress", since: version(6, 7), needs: "netkit_xmit", with: "count_texts",
		check: verdicts(ebpf.AttachTCXIngress)},
	"tc_egress": {section: "tc/egress", since: version(6, 7), needs: "netkit_xmit", with: "count_texts",
		check: verdicts(ebpf.AttachTCXEgress)},
	"tcx_ingress": {section: "tcx/ingress", since: version(6, 7), needs: "netkit_xmit", with: "count_texts",
		check: verdicts(ebpf.AttachTCXIngress)},
	"tcx_egress": {section: "tcx/egress", since: version(6, 7), needs: "netkit_xmit", with: "count_texts",
		check: verdicts(ebpf.AttachTCXEgress)},
	"netkit_primary": {section: "netkit/primary", since: version(6, 7), needs: "netkit_xmit", with: "count_texts",
		check: verdicts(ebpf.AttachNetkitPrimary)},
	"netkit_peer": {section: "netkit/peer", since: version(6, 7), needs: "netkit_xmit", with: "count_texts",
		check: verdicts(ebpf.AttachNetkitPeer)},
	"xdp_verdict": {section: "xdp", check: func(l *loaded) {
		_, client, server := l.xdp("xdp_verdict")
		write(l.t, client, "dropped")
		write(l.t, client, "returned")
		wantRead(l.t, server, "Returned")
		l.want(3) // the second one twice
	}},
	"xdp_frags": {section: "xdp.frags", since: version(5, 18), check: func(l *loaded) {
		data := make([]byte, 9000)
		for i := range data {
			data[i] = byte(i * 7)
		}
		want := slices.Concat(data[len(data)-8:], data[8:len(data)-8], data[:8])
		opts := ebpf.RunOptions{Data: data, DataOut: make([]byte, len(data))}
		if got, err := l.Programs["xdp_frags"].Run(&opts); err != nil || got != bpf.XDPPass {
			l.t.Fatalf("xdp_frags returned %d, %v, want %d", got, err, bpf.XDPPass)
		}
		if !bytes.Equal(opts.DataOut, want) {
			l.t.Error("the packet does not have its first and last bytes swapped")
		}
		l.want(uint32(len(data)))
	}},
	"devmap_entry": {section: "xdp/devmap", with: "redirect_to_devices", check: entersDevices("redirect_to_devices")},
	"devmap_frags_entry": {section: "xdp.frags/devmap", since: version(5, 18), with: "redirect_frags_to_devices",
		check: entersDevices("redirect_frags_to_devices")},
	"cpumap_entry": {section: "xdp/cpumap", with: "redirect_to_cpu", check: func(l *loaded) {
		_, client, server := l.xdp("redirect_to_cpu")
		for cpu := range uint32(min(runtime.NumCPU(), 2)) {
			l.put("cpus", cpu, bpf.BpfCpumapVal{Qsize: 64, BpfProg: uint32(l.Programs["cpumap_entry"].FD())})
			l.set("k", cpu)
			write(l.t, client, "redirected")
			wantRead(l.t, server, "Redirected")
			l.want(cpu + 1)
			// Kernels before 6.15 don't run the program for what waits along with a packet that it drops.
			l.set("result", uint32(0))
			write(l.t, client, "dropped")
			l.wantSoon(cpu + 1)
		}
		write(l.t, client, "Passed")
		wantRead(l.t, server, "Passed")
	}},
	"cgroup_ingress": {section: "cgroup_skb/ingress", check: func(l *loaded) {
		l.attach("cgroup_ingress")
		client, server := l.texts(anyAddress("udp4"))
		write(l.t, client, "dropped")
		write(l.t, client, "passed")
		wantRead(l.t, server, "passed")
		l.want(headersSize + 6)
	}},
	"cgroup_egress": {section: "cgroup_skb/egress", check: func(l *loaded) {
		l.attach("cgroup_egress")
		client, server := l.texts(anyAddress("udp4"))
		_, err := client.Write([]byte("dropped"))
		wantError(l.t, err, syscall.EPERM)
		write(l.t, client, "passed")
		wantRead(l.t, server, "passed")
		l.want(headersSize + 6)
	}},
	"cgroup_skb": {section: "cgroup/skb", check: func(l *loaded) {
		l.attachCgroup("cgroup_skb", ebpf.AttachCGroupInetIngress)
		l.attachCgroup("cgroup_skb", ebpf.AttachCGroupInetEgress)
		client, server := l.texts(anyAddress("udp4"))
		write(l.t, client, "passed")
		wantRead(l.t, server, "passed")
		l.want(2 * (headersSize + 6))
	}},
	"mark_socket": {section: "cgroup/sock", check: func(l *loaded) {
		const priority, mark = 12, 36 // SO_PRIORITY and SO_MARK, which the syscall package has only on Linux
		l.give(7, 5)
		l.attach("mark_socket")
		fd := socket(l.t)
		wantOption(l.t, fd, syscall.SOL_SOCKET, mark, 7)
		wantOption(l.t, fd, syscall.SOL_SOCKET, priority, 5)
	}},
	"open_socket": {section: "cgroup/sock_create", with: "close_socket", check: func(l *loaded) {
		l.give(2, uint32(os.Getpid()))
		l.attach("open_socket")
		l.attach("close_socket")
		first := listenPacket(l.t, "udp4", anyAddress("udp4"))
		listenPacket(l.t, "udp4", anyAddress("udp4"))
		_, err := net.ListenPacket("udp4", anyAddress("udp4"))
		wantError(l.t, err, syscall.EPERM)
		l.want(2)
		first.Close()
		l.want(1)
		listenPacket(l.t, "udp4", anyAddress("udp4"))
	}},
	"refuse_socket": {section: "cgroup/sock_create", since: version(5, 18), check: func(l *loaded) {
		l.give(0, uint32(os.Getpid()))
		l.attach("refuse_socket")
		_, err := net.ListenPacket("udp4", anyAddress("udp4"))
		wantError(l.t, err, syscall.EACCES)
	}},
	"post_bind4": {section: "cgroup/post_bind4", check: refusesPort("tcp4")},
	"post_bind6": {section: "cgroup/post_bind6", check: refusesPort("tcp6")},
	"device": {section: "cgroup/dev", check: func(l *loaded) {
		const zero, major, minor = "/dev/zero", 1, 5
		l.give(major, minor)
		l.attach("device")
		open := func(flag int) error {
			f, err := os.OpenFile(zero, flag, 0)
			f.Close()
			return err
		}
		create := func(kind uint32) error {
			return syscall.Mknod(filepath.Join(l.t.TempDir(), "device"), kind, major<<8|minor)
		}
		wantError(l.t, open(os.O_RDONLY), nil)
		l.want(bpf.DevcgAccRead<<16 | bpf.DevcgDevChar)
		wantError(l.t, open(os.O_RDWR), syscall.EPERM)
		l.want((bpf.DevcgAccRead|bpf.DevcgAccWrite)<<16 | bpf.DevcgDevChar)
		wantError(l.t, create(syscall.S_IFCHR), syscall.EPERM)
		l.want(bpf.DevcgAccMknod<<16 | bpf.DevcgDevChar)
		wantError(l.t, create(syscall.S_IFBLK), syscall.EPERM)
		l.want(bpf.DevcgAccMknod<<16 | bpf.DevcgDevBlock)
	}},
	"sysctl": {section: "cgroup/sysctl", check: func(l *loaded) {
		loopback(l.t) // whose network has sysctls of its own
		l.give(128, 32)
		l.attach("sysctl")
		const ttl = "/proc/sys/net/ipv4/ip_default_ttl"
		for _, step := range []struct {
			write string
			err   error
			sees  uint32
			reads string
		}{{"100", nil, 100, "100"}, {"200", syscall.EPERM, 200, "100"}, {"10", nil, 10, "64"}} {
			wantError(l.t, os.WriteFile(ttl, []byte(step.write), 0), step.err)
			l.want(step.sees)
			got, err := os.ReadFile(ttl)
			if strings.TrimSpace(string(got)) != step.reads {
				l.t.Errorf("after writing %s, reading gives %q, %v, want %s", step.write, got, err, step.reads)
			}
			number, _ := strconv.Atoi(step.reads)
			l.want(uint32(number))
		}
	}},
	"set_option": {section: "cgroup/setsockopt", check: func(l *loaded) {
		l.give(128, 32)
		l.attach("set_option")
		fd := socket(l.t)
		for _, step := range []struct {
			set  int
			err  error
			gets int
		}{{100, nil, 100}, {200, syscall.EPERM, 100}, {10, nil, 32}} {
			wantError(l.t, syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, step.set), step.err)
			wantOption(l.t, fd, syscall.IPPROTO_IP, syscall.IP_TTL, step.gets)
		}
		wantError(l.t, syscall.SetsockoptInt(fd, ownLevel, 1, 77), nil)
		l.want(77)
	}},
	"get_option": {section: "cgroup/getsockopt", check: func(l *loaded) {
		fd := socket(l.t)
		wantError(l.t, syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, 10), nil)
		l.give(88, 5)
		l.attach("get_option")
		wantOption(l.t, fd, syscall.IPPROTO_IP, syscall.IP_TTL, 15)
		wantOption(l.t, fd, ownLevel, 1, 88)
		l.set("k", uint32(0))
		_, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL)
		wantError(l.t, err, syscall.EPERM)
	}},
	"reuseport_select": {section: "sk_reuseport", check: func(l *loaded) {
		config := net.ListenConfig{Control: sharePort}
		var servers [2]*net.UDPConn
		at := anyAddress("udp4")
		for i := range servers {
			server, err := config.ListenPacket(l.t.Context(), "udp4", at)
			if err != nil {
				l.t.Fatal(err)
			}
			defer server.Close()
			servers[i], at = server.(*net.UDPConn), server.LocalAddr().String()
		}
		l.attachGroup(servers[0], servers[1])
		client := dial(l.t, "udp4", at)
		write(l.t, client, "dropped")
		_, err := read(l.t, client, 1)
		wantError(l.t, err, syscall.ECONNREFUSED)
		for _, text := range []string{"0 first", "1 first", "1 second", "0 second"} {
			write(l.t, client, text)
		}
		wantRead(l.t, servers[0], "0 first")
		wantRead(l.t, servers[0], "0 second")
		wantRead(l.t, servers[1], "1 first")
		wantRead(l.t, servers[1], "1 second")
	}},
	"reuseport_migrate": {section: "sk_reuseport/migrate", since: version(5, 14), check: func(l *loaded) {
		first := listen(l.t, "tcp4", anyAddress("tcp4"))
		second := listen(l.t, "tcp4", first.Addr().String())
		l.attachGroup(first.(*net.TCPListener), second.(*net.TCPListener))
		client := dial(l.t, "tcp4", first.Addr().String())
		first.Close()
		write(l.t, client, "hello")
		wantRead(l.t, accept(l.t, second), "hello")
	}},
	"dissect": {section: "flow_dissector", with: "hash_packet", check: func(l *loaded) {
		loopback(l.t)
		packet := udpPacket("192.0.2.1:1000", "192.0.2.2:2000")
		otherPorts, otherHost := udpPacket("192.0.2.1:3000", "192.0.2.2:4000"), udpPacket("192.0.2.1:1000", "192.0.2.3:2000")
		keys := make([]byte, unsafe.Sizeof(bpf.BpfFlowKeys{}))
		if _, err := l.Programs["dissect"].Run(&ebpf.RunOptions{Data: packet, DataOut: keys}); err != nil {
			l.t.Fatal(err)
		}
		source, dest := address("192.0.2.1:1000"), address("192.0.2.2:2000")
		want := bpf.BpfFlowKeys{Nhoff: 14, Thoff: 14 + 20, AddrProto: 0x0800, IPProto: syscall.IPPROTO_UDP, NProto: bpf.Htons(0x0800),
			Sport: uint16(source.Port), Dport: uint16(dest.Port), Ipv6Src: [4]uint32{source.IP[0], dest.IP[0]}}
		if got := *(*bpf.BpfFlowKeys)(unsafe.Pointer(&keys[0])); got != want {
			l.t.Errorf("dissect gives\n%+v, want\n%+v", got, want)
		}

		l.attach("dissect")
		if l.hash(packet) == l.hash(otherPorts) || l.hash(packet) == l.hash(otherHost) {
			l.t.Error("packets with different ports or addresses have the same hash")
		}
		l.set("k", uint32(1))
		if l.hash(packet) != l.hash(otherPorts) || l.hash(packet) == l.hash(otherHost) {
			l.t.Error("the hash is not of just the addresses")
		}
	}},
	"leave_dissection": {section: "flow_dissector", since: version(6, 1), with: "hash_packet", check: func(l *loaded) {
		loopback(l.t)
		packet := udpPacket("192.0.2.1:1000", "192.0.2.2:2000")
		want := l.hash(packet)
		l.attach("leave_dissection")
		if got := l.hash(packet); got != want {
			l.t.Errorf("the hash is %d, want the kernel's, %d", got, want)
		}
		l.want(1)
	}},
	"nf_verdict": {section: "netfilter", since: version(6, 4), needs: "bpf_nf_link_attach", check: func(l *loaded) {
		loopback(l.t)
		attached, err := link.AttachNetfilter(link.NetfilterOptions{
			Program: l.Programs["nf_verdict"], ProtocolFamily: link.NetfilterProtoIPv4, Hook: link.NetfilterInetLocalIn, Priority: 1,
		})
		if err != nil {
			l.t.Fatal(err)
		}
		defer attached.Close()
		client, server := l.texts(anyAddress("udp4"))
		l.texted(client, server, nil, "passed")
		l.want(uint32(link.NetfilterInetLocalIn))
	}},
	"route_in": {section: "lwt_in", needs: "bpf_xmit", check: func(l *loaded) {
		client, server := l.texts(l.route(lwtIn))
		l.texted(client, server, nil, "passed")
		l.want(headersSize + 6)
	}},
	"route_out": {section: "lwt_out", needs: "bpf_xmit", check: func(l *loaded) {
		client, server := l.texts(l.route(lwtOut))
		l.texted(client, server, syscall.EPERM, "passed")
		l.want(headersSize + 6)
	}},
	"route_xmit": {section: "lwt_xmit", needs: "bpf_xmit", check: func(l *loaded) {
		client, server := l.texts(l.route(lwtXmit))
		l.texted(client, server, syscall.EPERM, "Passed")

		const elsewhere = "127.0.0.2"
		l.set("to", address(elsewhere+":0"))
		tunnel := listenPacket(l.t, "ip4:4", elsewhere).(*net.IPConn) // IPPROTO_IPIP
		write(l.t, client, "rerouted")
		if got, err := read(l.t, tunnel, 20+headersSize+8); err != nil || !bytes.HasSuffix(got, []byte("rerouted")) {
			l.t.Errorf("the tunnel gets %q, %v", got, err)
		}
		l.set("to", address("192.0.2.2:0"))
		_, err := client.Write([]byte("rerouted"))
		wantError(l.t, err, syscall.ENETUNREACH)
	}},
	"route_segment": {section: "lwt_seg6local", since: version(6, 7), needs: "input_action_end_bpf", check: func(l *loaded) {
		by, at := l.segment()
		client, server := l.texts(at)
		control(l.t, client.(*net.UDPConn), func(fd int) error {
			const routingHeader = 57                                                 // IPV6_RTHDR
			header := append([]byte{1: 4, 2: 4, 3: 1, 4: 1, 23: 0}, by.AsSlice()...) // the packet's way is by, then at
			return syscall.SetsockoptString(fd, syscall.IPPROTO_IPV6, routingHeader, string(header))
		})
		l.texted(client, server, nil, "passed")
		l.want(1)
	}},
}

// The hooks of a route that run a program, by their attributes in a request for the route.
const (
	lwtIn   = 1 // LWT_BPF_IN
	lwtOut  = 2 // LWT_BPF_OUT
	lwtXmit = 3 // LWT_BPF_XMIT
)

const (
	headersSize = 20 + 8 // of IPv4 and UDP
	ownLevel    = 1000   // of the socket option that set_option and get_option add
)

// binds checks a program that changes, or refuses, the address that a socket binds to.
func binds(network string) func(l *loaded) {
	return func(l *loaded) {
		here, elsewhere := addresses(l.t, network)
		l.rewrite(elsewhere, here)
		wantAddress(l.t, "the server's", listen(l.t, network, elsewhere).Addr(), here)

		l.give(1, 0)
		_, err := net.Listen(network, elsewhere)
		wantError(l.t, err, syscall.EPERM)
	}
}

// connects checks a program that changes, or refuses, the address that a socket connects to.
func connects(network string) func(l *loaded) {
	return func(l *loaded) {
		here, elsewhere := addresses(l.t, network)
		listen(l.t, network, here)
		l.rewrite(elsewhere, here)
		wantAddress(l.t, "the peer's", dial(l.t, network, elsewhere).RemoteAddr(), here)

		l.give(1, 0)
		_, err := net.Dial(network, elsewhere)
		wantError(l.t, err, syscall.EPERM)
	}
}

// sends checks a program that changes, or refuses, the address that a socket sends a message to.
func sends(network string) func(l *loaded) {
	return func(l *loaded) {
		here, elsewhere := addresses(l.t, network)
		receiver, sender := listenPacket(l.t, network, here), listenPacket(l.t, network, anyAddress(network))
		l.rewrite(elsewhere, here)
		if err := send(sender, network, elsewhere); err != nil {
			l.t.Fatal(err)
		}
		wantAddress(l.t, "the sender's", receive(l.t, receiver), sender.LocalAddr().String())

		l.give(1, 0)
		wantError(l.t, send(sender, network, elsewhere), syscall.EPERM)
	}
}

// receives checks a program that changes the address that a message is said to come from.
func receives(network string) func(l *loaded) {
	return func(l *loaded) {
		here, elsewhere := addresses(l.t, network)
		sender, receiver := listenPacket(l.t, network, here), listenPacket(l.t, network, anyAddress(network))
		l.rewrite(here, elsewhere)
		if err := send(sender, network, receiver.LocalAddr().String()); err != nil {
			l.t.Fatal(err)
		}
		wantAddress(l.t, "the sender's", receive(l.t, receiver), elsewhere)
	}
}

// namesPeer checks a program that changes the address that a socket is said to be connected to.
func namesPeer(network string) func(l *loaded) {
	return func(l *loaded) {
		here, elsewhere := addresses(l.t, network)
		listen(l.t, network, here)
		l.rewrite(here, elsewhere)
		wantAddress(l.t, "the peer's", dial(l.t, network, here).RemoteAddr(), elsewhere)
	}
}

// namesSocket checks a program that changes the address that a socket is said to have.
func namesSocket(network string) func(l *loaded) {
	return func(l *loaded) {
		here, elsewhere := addresses(l.t, network)
		l.rewrite(here, elsewhere)
		wantAddress(l.t, "the server's", listen(l.t, network, here).Addr(), elsewhere)
	}
}

// refusesPort checks a program that sees the port that a socket of network is bound to, and refuses it one.
func refusesPort(network string) func(l *loaded) {
	return func(l *loaded) {
		l.set("from", address(anyAddress(network)))
		l.attach(l.name)
		l.want(port(listen(l.t, network, anyAddress(network)).Addr()))

		here, _ := addresses(l.t, network)
		l.set("from", address(here))
		_, err := net.Listen(network, here)
		wantError(l.t, err, syscall.EPERM)
	}
}

// rewrite attaches the program, to change from to to.
func (l *loaded) rewrite(from, to string) {
	l.t.Helper()
	l.set("from", address(from))
	l.set("to", address(to))
	l.attach(l.name)
}

// verdicts checks a program that drops, passes, or redirects the texts that one interface sends to another, or leaves
// them to count_texts, at a hook of either.
func verdicts(hook ebpf.AttachType) func(l *loaded) {
	return func(l *loaded) {
		primary, peer := interfaces(l.t)
		from, to := primary, peer
		if hook == ebpf.AttachNetkitPeer {
			from, to = peer, primary
		}
		// What it redirects comes back: to sends it at its own hook, and from receives it at the others.
		at, redirects := primary, from
		if hook == ebpf.AttachTCXIngress {
			at, redirects = to, to
		}
		const port = 7001
		l.give(uint32(redirects.Index), port)
		l.attachInterface(at, hook, l.name)
		l.attachInterface(at, hook, "count_texts")
		sender, receiver, back := dialOn(l.t, from, port), listenOn(l.t, to, port), listenOn(l.t, from, port)
		for _, text := range []string{"dropped", "next", "redirected", "passed"} {
			write(l.t, sender, text)
		}
		wantRead(l.t, receiver, "next")
		wantRead(l.t, receiver, "passed")
		wantRead(l.t, back, "redirected")
		l.want(1) // the one that it left
	}
}

// entersDevices returns a check of a program that runs for what the program that redirects names sends to an interface.
func entersDevices(redirects string) func(l *loaded) {
	return func(l *loaded) {
		lo, client, server := l.xdp(redirects)
		for i := range uint32(2) {
			l.put("devices", i, bpf.BpfDevmapVal{Ifindex: uint32(lo.Index), BpfProg: uint32(l.Programs[l.name].FD())})
		}
		write(l.t, client, "dropped")
		write(l.t, client, "redirected")
		wantRead(l.t, server, "Redirected")
		l.want(uint32(lo.Index))

		l.set("k", uint32(bpf.FBroadcast))
		write(l.t, client, "broadcast")
		wantRead(l.t, server, "Broadcast")
		wantRead(l.t, server, "Broadcast")

		l.set("k", uint32(bpf.FBroadcast|bpf.FExcludeIngress))
		write(l.t, client, "excluded")
		write(l.t, client, "Passed")
		wantRead(l.t, server, "Passed")
	}
}

// texts gives the program the port of a server at an address, and returns a client of the server, and the server.
func (l *loaded) texts(at string) (client, server net.Conn) {
	l.t.Helper()
	server = listenPacket(l.t, "udp", at).(*net.UDPConn)
	l.give(0, port(server.LocalAddr()))
	return dial(l.t, "udp", server.LocalAddr().String()), server
}

// texted sends a server a text that the program drops, for which the client gets refusal, and one that the server gets
// as want.
func (l *loaded) texted(client, server net.Conn, refusal error, want string) {
	l.t.Helper()
	_, err := client.Write([]byte("dropped"))
	wantError(l.t, err, refusal)
	write(l.t, client, "passed")
	wantRead(l.t, server, want)
}

// hash returns the kernel's hash of a packet.
func (l *loaded) hash(packet []byte) uint32 {
	l.t.Helper()
	hash, err := l.Programs["hash_packet"].Run(&ebpf.RunOptions{Data: packet})
	if err != nil {
		l.t.Fatal(err)
	}
	return hash
}

// udpPacket returns a UDP packet over IPv4 from one address to another, as an interface receives it.
func udpPacket(from, to string) []byte {
	source, dest := netip.MustParseAddrPort(from), netip.MustParseAddrPort(to)
	packet := make([]byte, 12, 64)
	packet = append(packet, 8, 0, 4<<4|5, 0, 0, headersSize+16, 0, 0, 0, 0, 64, syscall.IPPROTO_UDP, 0, 0)
	packet = append(append(packet, source.Addr().AsSlice()...), dest.Addr().AsSlice()...)
	packet = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(packet, source.Port()), dest.Port())
	return append(append(packet, 0, 8+16, 0, 0), make([]byte, 16)...)
}

// attachGroup has the program choose which of the sockets that share a port gets what arrives.
func (l *loaded) attachGroup(conns ...syscall.Conn) {
	l.t.Helper()
	l.putSockets("group", conns...)
	const attachReuseport = 52 // SO_ATTACH_REUSEPORT_EBPF
	control(l.t, conns[0], func(fd int) error {
		return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, attachReuseport, l.Programs[l.name].FD())
	})
}

// control calls f with a connection's file descriptor.
func control(t *testing.T, conn syscall.Conn, f func(fd int) error) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if controlErr := raw.Control(func(fd uintptr) { err = f(int(fd)) }); controlErr != nil || err != nil {
		t.Fatal(controlErr, err)
	}
}

// xdp runs the program that name names for what the loopback interface of a new network receives, gives it a server's
// port, and returns the interface, and a client of the server.
func (l *loaded) xdp(name string) (lo *net.Interface, client, server net.Conn) {
	l.t.Helper()
	lo = loopback(l.t)
	attached, err := link.AttachXDP(link.XDPOptions{Program: l.Programs[name], Interface: lo.Index})
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { attached.Close() })
	client, server = l.texts(anyAddress("udp4"))
	return lo, client, server
}

// connect gives the program k and a server's port, and returns a connection to the server, and the server's end of it.
func (l *loaded) connect(k uint32) (client, server net.Conn) {
	l.t.Helper()
	listener := listen(l.t, "tcp4", anyAddress("tcp4"))
	l.give(k, port(listener.Addr()))
	return l.accept(listener)
}

// accept returns a new connection to a server, and the server's end of it.
func (l *loaded) accept(listener net.Listener) (client, server net.Conn) {
	l.t.Helper()
	return dial(l.t, "tcp4", listener.Addr().String()), accept(l.t, listener)
}

// choose has the program choose from servers for an address of network, which it returns, and refuse the address
// refuses.
func (l *loaded) choose(network string, refuses net.Addr, servers ...syscall.Conn) (at string) {
	l.t.Helper()
	at, _ = addresses(l.t, network)
	l.set("from", address(at))
	l.set("to", address(refuses.String()))
	l.putSockets("sockets", servers...)
	return at
}

// attachSockets runs the program that name names for the sockets that are then put in a map.
func (l *loaded) attachSockets(name, sockets string) {
	l.t.Helper()
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target: l.Maps[sockets].FD(), Attach: l.spec.Programs[name].AttachType, Program: l.Programs[name],
	}); err != nil {
		l.t.Fatal(err)
	}
}

// putSockets puts connections in the map that name names, from 0.
func (l *loaded) putSockets(name string, conns ...syscall.Conn) {
	l.t.Helper()
	for i, conn := range conns {
		control(l.t, conn, func(fd int) error { return l.Maps[name].Put(uint32(i), uint32(fd)) })
	}
}

// attach runs the program that name names for the sockets of the test's cgroup, or the packets of its network.
func (l *loaded) attach(name string) {
	l.t.Helper()
	if typ := l.Programs[name].Type(); typ == ebpf.SkLookup || typ == ebpf.FlowDissector {
		network, err := os.Open("/proc/thread-self/ns/net") // self's is its first thread's, which interfaces may move
		if err != nil {
			l.t.Fatal(err)
		}
		defer network.Close()
		attached, err := link.AttachNetNs(int(network.Fd()), l.Programs[name])
		if err != nil {
			l.t.Fatal(err)
		}
		l.t.Cleanup(func() { attached.Close() })
		return
	}
	l.attachCgroup(name, l.spec.Programs[name].AttachType)
}

// attachCgroup runs the program that name names at a hook of the test's cgroup, which kernel-tests.sh runs it in.
func (l *loaded) attachCgroup(name string, hook ebpf.AttachType) {
	l.t.Helper()
	attached, err := link.AttachCgroup(link.CgroupOptions{
		Path: os.Getenv("TINYBPF_CGROUP"), Attach: hook, Program: l.Programs[name],
	})
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { attached.Close() })
}

// attachInterface runs the program that name names at a hook of an interface, after those that are there.
func (l *loaded) attachInterface(at *net.Interface, hook ebpf.AttachType, name string) {
	l.t.Helper()
	var attached link.Link
	var err error
	if hook == ebpf.AttachTCXIngress || hook == ebpf.AttachTCXEgress {
		attached, err = link.AttachTCX(link.TCXOptions{Interface: at.Index, Program: l.Programs[name], Attach: hook})
	} else {
		attached, err = link.AttachNetkit(link.NetkitOptions{Interface: at.Index, Program: l.Programs[name], Attach: hook})
	}
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { attached.Close() })
}

// address returns a as the programs have it.
func address(a string) shared.Address {
	var to shared.Address
	if a[0] == '@' {
		copy(to.Path[1:], a[1:])
		return to
	}
	ip := netip.MustParseAddrPort(a)
	for i, b := range ip.Addr().AsSlice() {
		to.IP[i/4] |= uint32(b) << (i % 4 * 8)
	}
	to.Port = uint32(binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, ip.Port())))
	return to
}

// addresses returns an address of network that a socket can have, and one that is not this host's.
func addresses(t *testing.T, network string) (here, elsewhere string) {
	t.Helper()
	switch network {
	case "unix", "unixgram":
		return "@tinybpf-tests-1", "@tinybpf-tests-2"
	case "tcp6", "udp6":
		elsewhere = "[2001:db8::1]:7001"
	default:
		elsewhere = "192.0.2.1:7001"
	}
	if network[:3] == "udp" {
		free, err := net.ListenPacket(network, anyAddress(network))
		if err != nil {
			t.Fatal(err)
		}
		defer free.Close()
		return free.LocalAddr().String(), elsewhere
	}
	free, err := net.Listen(network, anyAddress(network))
	if err != nil {
		t.Fatal(err)
	}
	defer free.Close()
	return free.Addr().String(), elsewhere
}

// anyAddress returns an address of network for a socket whose address says nothing.
func anyAddress(network string) string {
	switch network {
	case "unix", "unixgram":
		return "@tinybpf-tests-3"
	case "tcp6", "udp6":
		return "[::1]:0"
	}
	return "127.0.0.1:0"
}

// sharePort lets other sockets have the port of an Internet one.
func sharePort(network, _ string, conn syscall.RawConn) (err error) {
	const reusePort = 15 // SO_REUSEPORT, which the syscall package lacks
	if network != "unix" {
		err = conn.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, reusePort, 1) })
	}
	return err
}

// listen starts a server at an address, whose port others can share.
func listen(t *testing.T, network, at string) net.Listener {
	t.Helper()
	config := net.ListenConfig{Control: sharePort}
	config.SetMultipathTCP(false) // whose sockets a sockmap refuses
	server, err := config.Listen(t.Context(), network, at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server
}

// accept returns a server's end of its next connection.
func accept(t *testing.T, server net.Listener) net.Conn {
	t.Helper()
	if err := server.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := server.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// dial connects to a server.
func dial(t *testing.T, network, to string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout(network, to, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// listenOn returns a socket for what arrives at a port of the interface i.
func listenOn(t *testing.T, i *net.Interface, port int) *net.UDPConn {
	t.Helper()
	config := net.ListenConfig{Control: on(i)}
	conn, err := config.ListenPacket(t.Context(), "udp4", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.(*net.UDPConn)
}

// dialOn returns a socket that sends to a port of every host that the interface i reaches, whatever its address.
func dialOn(t *testing.T, i *net.Interface, port int) net.Conn {
	t.Helper()
	dialer := net.Dialer{Control: on(i)}
	conn, err := dialer.Dial("udp4", fmt.Sprintf("224.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// port returns the port of a TCP or UDP address.
func port(a net.Addr) uint32 { return uint32(netip.MustParseAddrPort(a.String()).Port()) }

// write writes text to a connection.
func write(t *testing.T, conn net.Conn, text string) {
	t.Helper()
	if _, err := conn.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
}

// read returns the next n bytes that a connection reads, or fewer and an error.
func read(t *testing.T, conn net.Conn, n int) ([]byte, error) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, n)
	n, err := io.ReadFull(conn, got)
	return got[:n], err
}

// wantRead checks what a connection next reads.
func wantRead(t *testing.T, conn net.Conn, want string) {
	t.Helper()
	if got, err := read(t, conn, len(want)); string(got) != want {
		t.Errorf("read %q, %v, want %q", got, err, want)
	}
}

// listenPacket returns a socket for messages at an address.
func listenPacket(t *testing.T, network, at string) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket(network, at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// send sends a message from a socket of network to an address.
func send(from net.PacketConn, network, to string) error {
	var addr net.Addr = &net.UnixAddr{Name: to, Net: network}
	if to[0] != '@' {
		addr = net.UDPAddrFromAddrPort(netip.MustParseAddrPort(to))
	}
	_, err := from.WriteTo([]byte("hello"), addr)
	return err
}

// receive waits for a message, and returns the address that it is said to come from.
func receive(t *testing.T, at net.PacketConn) net.Addr {
	t.Helper()
	if err := at.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, from, err := at.ReadFrom(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	return from
}

// socket returns a new UDP socket.
func socket(t *testing.T) (fd int) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

// wantOption checks the value of a socket's option.
func wantOption(t *testing.T, fd, level, option, want int) {
	t.Helper()
	if got, err := syscall.GetsockoptInt(fd, level, option); err != nil || got != want {
		t.Errorf("option %d of level %d is %d, %v, want %d", option, level, got, err, want)
	}
}

// wantAddress checks whose address got is.
func wantAddress(t *testing.T, whose string, got net.Addr, want string) {
	t.Helper()
	if got.String() != want {
		t.Errorf("%s address is %s, want %s", whose, got, want)
	}
}

// wantError checks that err is want, which a program's refusal gives.
func wantError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("the error is %v, want %v", err, want)
	}
}
