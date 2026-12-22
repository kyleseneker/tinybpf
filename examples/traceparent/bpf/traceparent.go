// SPDX-License-Identifier: Apache-2.0
// Copyright The OpenTelemetry Authors
//
// Changed from the original: ported from C to Go (see LICENSE in this directory).

// Compiled by TinyGo; see traceparent_stub.go for the standard-Go IDE placeholder.
//
// A port of how OpenTelemetry eBPF Instrumentation finds the trace an HTTP/1 request belongs to (see LICENSE in this
// directory): a kprobe on tcp_recvmsg keeps where each call receives to, and its kretprobe scans the headers of the
// requests received there a byte at a time, in a bpf_loop, for a traceparent header, whose trace it sends to userspace
// through a ring buffer. A scan whose headers continue in the next receive is kept until then.

//go:build tinygo

package main

import (
	"unsafe"

	"github.com/kyleseneker/tinybpf/bpf"
)

const (
	taskCommLen = 16

	maxConcurrentRequests       = 10000
	maxConcurrentSharedRequests = 30000

	iovecMaxLen   = 8192 // how much of a receive into several buffers is scanned
	maxSegments   = 64   // how many of those buffers are scanned
	minHTTPSize   = 12   // HTTP/1.1 CCC is the smallest valid request
	maxHeaderSize = 16 * 1024

	// readChunkSize is how much of the headers is copied and scanned per step, so a short header block costs one small
	// read.
	readChunkSize = 1024

	asciiLowercaseBit = 0x20

	afInet  = 2  // AF_INET
	afInet6 = 10 // AF_INET6
)

// The layout of a W3C traceparent value: "00-<trace_id>-<span_id>-01".
const (
	traceIDSize = 16
	spanIDSize  = 8

	valDash1        = 2
	valTraceIDStart = valDash1 + 1
	valDash2        = valTraceIDStart + traceIDSize*2
	valSpanIDStart  = valDash2 + 1
	valDash3        = valSpanIDStart + spanIDSize*2
	valFlagsStart   = valDash3 + 1
	valLen          = valFlagsStart + 2
)

// tpHeader is the name of the header the scan finds.
const tpHeader = "traceparent"

// The phases of a headerScan.
const (
	phaseRequestLine = iota
	phaseHeaderName
	phaseHeaderSpace
	phaseHeaderValue
	phaseSkipHeader
	phaseHeadersDone
)

// headerScan is the state of the scan of a request's headers, http1_header_scan_t in C, which http1HeaderScans keeps
// from one receive to the next.
type headerScan struct {
	Bytes        uint32
	LineLength   uint16
	Phase        uint8
	NameLength   uint8
	ValueLength  uint8
	Previous     uint8
	Present      bool
	Valid        bool
	TraceNonzero bool
	SpanNonzero  bool
	Value        [valLen]byte
	_            [3]byte
}

// connectionInfo is connection_info_t: the addresses of a connection, IPv4 ones as IPv4-mapped IPv6 addresses.
type connectionInfo struct {
	SAddr, DAddr [16]byte
	SPort, DPort uint16
}

// pidConnectionInfo is pid_connection_info_t, a connection of a process.
type pidConnectionInfo struct {
	Conn connectionInfo
	Pid  uint32
}

// iovecIterCtx is iovec_iter_ctx, what the programs need of an iov_iter.
type iovecIterCtx struct {
	IterType uint8
	Ubuf     unsafe.Pointer
	Iov      *iovec
	NrSegs   uint64
}

// iovec is struct iovec.
type iovec struct {
	Base unsafe.Pointer
	Len  uint64
}

// recvArgs is recv_args_t: the arguments of a tcp_recvmsg.
type recvArgs struct {
	Sock *bpfCoreSock
	Iter iovecIterCtx
}

// requestTrace is what the programs send to userspace: the trace context of a request a process received.
type requestTrace struct {
	Conn     connectionInfo
	Pid      uint32
	TraceID  [traceIDSize]byte
	ParentID [spanIDSize]byte
	Flags    uint8
	Comm     [taskCommLen]byte
	_        [3]byte
}

// activeRecvArgs holds the arguments of each thread's tcp_recvmsg until it returns.
var activeRecvArgs = bpf.Map[uint64, recvArgs]{Type: bpf.MapTypeLRUHash, MaxEntries: maxConcurrentRequests}

// http1HeaderScans holds the scans of the requests whose headers continue in the next receive.
var http1HeaderScans = bpf.Map[pidConnectionInfo, headerScan]{
	Type:       bpf.MapTypeLRUHash,
	MaxEntries: maxConcurrentSharedRequests,
}

// iovecMem, headerBufMem, and headerScanMem are scratch memory. iovecMem's value is twice what is copied to it, so the
// verifier sees that a copy to an offset of up to iovecMaxLen stays in it.
var (
	iovecMem      = bpf.Map[uint32, [iovecMaxLen * 2]byte]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}
	headerBufMem  = bpf.Map[uint32, [readChunkSize]byte]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}
	headerScanMem = bpf.Map[uint32, headerScan]{Type: bpf.MapTypePerCPUArray, MaxEntries: 1}
)

// requests sends the trace context of each request that has one to userspace.
var requests = bpf.MapDef{Type: bpf.MapTypeRingbuf, MaxEntries: 256 * 1024}

// bpfCoreMsghdr names the struct msghdr field the programs read.
type bpfCoreMsghdr struct {
	MsgIter bpfCoreIovIter
}

// bpfCoreIovIter names the struct iov_iter fields the programs read. Before Linux 6.0 it has no ubuf, and since 6.4
// its iov is __iov.
type bpfCoreIovIter struct {
	IterType uint8
	Ubuf     unsafe.Pointer
	Iov      *iovec
	__iov    *iovec //nolint:revive // kernel field name
	NrSegs   uint64
}

// bpfCoreIterType is enum iter_type, whose values change between kernels. Before Linux 6.0 it has no ITER_UBUF.
type bpfCoreIterType int32

// bpfCoreIn6Addr is struct in6_addr, whose bytes the programs copy whole.
type bpfCoreIn6Addr struct {
	In6U [16]byte
}

// bpfCoreSockCommon names the struct sock_common fields the programs read.
type bpfCoreSockCommon struct {
	SkcDaddr      uint32
	SkcRcvSaddr   uint32
	SkcDport      uint16
	SkcNum        uint16
	SkcFamily     uint16
	SkcV6Daddr    bpfCoreIn6Addr
	SkcV6RcvSaddr bpfCoreIn6Addr
}

// bpfCoreSock names the struct sock field the programs read.
type bpfCoreSock struct {
	__skCommon bpfCoreSockCommon //nolint:revive // kernel field name
}

// bpfCoreInetSock names the struct inet_sock field the programs read.
type bpfCoreInetSock struct {
	InetSport uint16
}

// iovecCtx returns what the programs need of iter.
func iovecCtx(iter *bpfCoreIovIter) iovecIterCtx {
	var c iovecIterCtx
	bpf.ProbeReadKernel(unsafe.Pointer(&c.IterType), 1, unsafe.Pointer(&iter.IterType))
	if bpf.CoreFieldExists(unsafe.Pointer(&iter.Ubuf)) != 0 {
		bpf.ProbeReadKernel(unsafe.Pointer(&c.Ubuf), 8, unsafe.Pointer(&iter.Ubuf))
	}
	if bpf.CoreFieldExists(unsafe.Pointer(&iter.Iov)) != 0 {
		bpf.ProbeReadKernel(unsafe.Pointer(&c.Iov), 8, unsafe.Pointer(&iter.Iov))
	} else if bpf.CoreFieldExists(unsafe.Pointer(&iter.__iov)) != 0 {
		bpf.ProbeReadKernel(unsafe.Pointer(&c.Iov), 8, unsafe.Pointer(&iter.__iov))
	}
	bpf.ProbeReadKernel(unsafe.Pointer(&c.NrSegs), 8, unsafe.Pointer(&iter.NrSegs))
	return c
}

// userBuf returns the user buffer behind c if it is the only one, or nil: an ITER_UBUF, which a read or recv has since
// Linux 6.0, or an ITER_IOVEC of one buffer.
func (c *iovecIterCtx) userBuf() unsafe.Pointer {
	if bpf.CoreEnumValueExists[bpfCoreIterType]("ITER_UBUF") != 0 && c.Ubuf != nil &&
		int64(c.IterType) == bpf.CoreEnumValue[bpfCoreIterType]("ITER_UBUF") {
		return c.Ubuf
	}
	if !c.isIovec() || c.NrSegs != 1 || c.Iov == nil {
		return nil
	}
	var vec iovec
	if bpf.ProbeReadKernel(unsafe.Pointer(&vec), uint32(unsafe.Sizeof(vec)), unsafe.Pointer(c.Iov)) != 0 {
		return nil
	}
	return vec.Base
}

// isIovec reports whether c is an array of user buffers, ITER_IOVEC.
func (c *iovecIterCtx) isIovec() bool {
	return int64(c.IterType) == bpf.CoreEnumValue[bpfCoreIterType]("ITER_IOVEC")
}

// read copies up to n bytes, and no more than iovecMaxLen, of the array of user buffers behind c to buf, and returns
// how many it copied.
func (c *iovecIterCtx) read(buf *[iovecMaxLen * 2]byte, n uint32) uint32 {
	if !c.isIovec() {
		return 0
	}
	n = min(n, iovecMaxLen)
	var total uint32
	bpf.Loop(maxSegments, func(i uint64) int64 {
		// Copied through a helper so the verifier forgets its range, and each call of the function is like the last.
		bpf.ProbeReadKernel(unsafe.Pointer(&total), 4, unsafe.Pointer(&total))
		if i >= c.NrSegs || total >= n {
			return 1
		}
		var vec iovec
		src := unsafe.Add(unsafe.Pointer(c.Iov), i*uint64(unsafe.Sizeof(vec)))
		if bpf.ProbeReadKernel(unsafe.Pointer(&vec), uint32(unsafe.Sizeof(vec)), src) != 0 {
			return 1
		}
		if vec.Base == nil || vec.Len == 0 {
			return 0
		}
		size := uint32(min(vec.Len, uint64(n-total), iovecMaxLen))
		bpf.ProbeRead(unsafe.Add(unsafe.Pointer(buf), min(total, iovecMaxLen)), size, vec.Base)
		total += size
		return 0
	}, 0)
	return total
}

// parseSockInfo sets conn to sk's addresses and ports, and reports whether sk is an IPv4 or IPv6 socket.
func parseSockInfo(sk *bpfCoreSock, conn *connectionInfo) bool {
	common := &sk.__skCommon
	var family uint16
	bpf.ProbeReadKernel(unsafe.Pointer(&family), 2, unsafe.Pointer(&common.SkcFamily))
	switch family {
	case afInet:
		conn.SAddr[10], conn.SAddr[11] = 0xff, 0xff
		conn.DAddr[10], conn.DAddr[11] = 0xff, 0xff
		bpf.ProbeReadKernel(unsafe.Pointer(&conn.SAddr[12]), 4, unsafe.Pointer(&common.SkcRcvSaddr))
		bpf.ProbeReadKernel(unsafe.Pointer(&conn.DAddr[12]), 4, unsafe.Pointer(&common.SkcDaddr))
	case afInet6:
		bpf.ProbeReadKernel(unsafe.Pointer(&conn.SAddr), 16, unsafe.Pointer(&common.SkcV6RcvSaddr))
		bpf.ProbeReadKernel(unsafe.Pointer(&conn.DAddr), 16, unsafe.Pointer(&common.SkcV6Daddr))
	default:
		return false
	}
	bpf.ProbeReadKernel(unsafe.Pointer(&conn.SPort), 2, unsafe.Pointer(&common.SkcNum)) // in host byte order
	if conn.SPort == 0 {
		// A reset closed the socket already and released its port, which inet_sport still has.
		inet := (*bpfCoreInetSock)(unsafe.Pointer(sk))
		bpf.ProbeReadKernel(unsafe.Pointer(&conn.SPort), 2, unsafe.Pointer(&inet.InetSport))
		conn.SPort = bpf.Ntohs(conn.SPort)
	}
	bpf.ProbeReadKernel(unsafe.Pointer(&conn.DPort), 2, unsafe.Pointer(&common.SkcDport))
	conn.DPort = bpf.Ntohs(conn.DPort)
	return true
}

// isTarget reports whether c, the byte after a request's method, starts a request target: an origin-form one (/...) or
// an absolute-form one (http://...).
func isTarget(c byte) bool {
	return c == '/' || c|asciiLowercaseBit == 'h'
}

// isConnectTarget reports whether c starts the authority-form target of a CONNECT: a host name, an IPv4 address, or a
// bracketed IPv6 address.
func isConnectTarget(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '['
}

// hasPrefix reports whether p starts with method.
func hasPrefix(p *[minHTTPSize]byte, method string) bool {
	for i := 0; i < len(method); i++ {
		if p[i] != method[i] {
			return false
		}
	}
	return true
}

// isRequest reports whether the n bytes at src start with an HTTP/1 request.
func isRequest(src unsafe.Pointer, n uint32) bool {
	var start [minHTTPSize]byte
	if n < minHTTPSize || bpf.ProbeRead(unsafe.Pointer(&start), minHTTPSize, src) != 0 {
		return false
	}
	p := &start
	switch {
	case hasPrefix(p, "GET "), hasPrefix(p, "PUT "), hasPrefix(p, "BAN "):
		return isTarget(p[4])
	case hasPrefix(p, "POST "), hasPrefix(p, "HEAD "), hasPrefix(p, "COPY "), hasPrefix(p, "MOVE "),
		hasPrefix(p, "LOCK "):
		return isTarget(p[5])
	case hasPrefix(p, "PATCH "), hasPrefix(p, "TRACE "), hasPrefix(p, "QUERY "), hasPrefix(p, "PURGE "),
		hasPrefix(p, "MKCOL "):
		return isTarget(p[6])
	case hasPrefix(p, "DELETE "), hasPrefix(p, "REPORT "):
		return isTarget(p[7])
	case hasPrefix(p, "OPTIONS "):
		return p[8] == '*' || isTarget(p[8])
	case hasPrefix(p, "CONNECT "):
		return isConnectTarget(p[8])
	case hasPrefix(p, "PROPFIND "):
		return isTarget(p[9])
	}
	return false
}

// hexDigit returns the value of the hexadecimal digit c, or 0xff if it isn't one.
func hexDigit(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c|asciiLowercaseBit >= 'a' && c|asciiLowercaseBit <= 'f':
		return c | asciiLowercaseBit - 'a' + 10
	}
	return 0xff
}

// done ends the scan. valid is whether the traceparent it found, if any, is one.
func (s *headerScan) done(valid bool) {
	s.Valid = valid
	s.Phase = phaseHeadersDone
}

// value scans c, a byte of the traceparent's value.
func (s *headerScan) value(c byte) {
	pos := s.ValueLength
	if pos >= valLen || c == '\r' {
		s.done(false)
		return
	}
	s.Value[pos] = c

	if pos == valDash1 || pos == valDash2 || pos == valDash3 {
		s.Valid = s.Valid && c == '-'
	} else {
		s.Valid = s.Valid && hexDigit(c) != 0xff
	}
	if pos >= valTraceIDStart && pos < valDash2 {
		s.TraceNonzero = s.TraceNonzero || c != '0'
	}
	if pos >= valSpanIDStart && pos < valDash3 {
		s.SpanNonzero = s.SpanNonzero || c != '0'
	}

	s.ValueLength++
	if s.ValueLength == valLen {
		version := s.Value[0]|asciiLowercaseBit == 'f' && s.Value[1]|asciiLowercaseBit == 'f' // ff is no version
		s.done(s.Valid && !version && s.TraceNonzero && s.SpanNonzero)
	}
}

// next scans c, the next byte of the headers.
func (s *headerScan) next(c byte) {
	s.Bytes++
	if c == '\n' {
		if s.LineLength == 0 || s.LineLength == 1 && s.Previous == '\r' || s.Present {
			s.done(false)
			return
		}
		s.LineLength = 0
		s.NameLength = 0
		s.Phase = phaseHeaderName
		return
	}

	s.Previous = c
	s.LineLength++
	if s.Phase == phaseHeaderName {
		pos := s.NameLength
		switch {
		case int(pos) < len(tpHeader):
			if c|asciiLowercaseBit != tpHeader[pos] {
				s.Phase = phaseSkipHeader
				return
			}
			s.NameLength++
		case c == ':':
			s.Present = true
			s.Valid = true
			s.Phase = phaseHeaderSpace
		default:
			s.Phase = phaseSkipHeader
		}
		return
	}

	if s.Phase == phaseHeaderSpace {
		if c == ' ' || c == '\t' {
			return
		}
		s.Phase = phaseHeaderValue
	}
	if s.Phase == phaseHeaderValue {
		s.value(c)
	}
}

// read scans the n bytes at src, which the headers continue in. It copies the next chunk of src only when the scan
// reaches it, so a short header block costs one small read. Keeping the whole scan in one bpf_loop keeps the verifier
// from walking the code after it once per chunk.
func (s *headerScan) read(src unsafe.Pointer, n uint32) {
	if s.Phase == phaseHeadersDone || s.Bytes >= maxHeaderSize {
		return
	}
	var zero uint32
	buf := headerBufMem.Lookup(&zero)
	if buf == nil {
		return
	}
	n = min(n, maxHeaderSize-s.Bytes)
	bpf.Loop(n, func(i uint64) int64 {
		if i >= maxHeaderSize {
			return 1
		}
		offset := i % readChunkSize
		if offset == 0 {
			chunk := min(n-uint32(i), readChunkSize)
			if bpf.ProbeRead(unsafe.Pointer(buf), chunk, unsafe.Add(src, i)) != 0 {
				s.done(false)
				return 1
			}
		}
		s.next(buf[offset])
		if s.Phase == phaseHeadersDone {
			return 1
		}
		return 0
	}, 0)

	if s.Bytes >= maxHeaderSize {
		s.Phase = phaseHeadersDone
		if s.ValueLength != valLen {
			s.Valid = false
		}
	}
}

// usable reports whether the scan found a valid traceparent.
func (s *headerScan) usable() bool {
	return s.Phase == phaseHeadersDone && s.Present && s.Valid
}

// decodeHex sets dst to the bytes the hexadecimal digits at src, two for each, give.
func decodeHex(dst []byte, src []byte) {
	for i := range dst {
		dst[i] = hexDigit(src[2*i])<<4 | hexDigit(src[2*i+1])
	}
}

// report sends the trace context s found in a request on conn to userspace.
func report(conn *pidConnectionInfo, s *headerScan) {
	r := (*requestTrace)(bpf.RingbufReserve(unsafe.Pointer(&requests), uint64(unsafe.Sizeof(requestTrace{})), 0))
	if r == nil {
		return
	}
	*r = requestTrace{}
	r.Conn = conn.Conn
	r.Pid = conn.Pid
	decodeHex(r.TraceID[:], s.Value[valTraceIDStart:valDash2])
	decodeHex(r.ParentID[:], s.Value[valSpanIDStart:valDash3])
	r.Flags = hexDigit(s.Value[valFlagsStart])<<4 | hexDigit(s.Value[valFlagsStart+1])
	bpf.GetCurrentComm(unsafe.Pointer(&r.Comm), taskCommLen)
	bpf.RingbufSubmit(unsafe.Pointer(r), 0)
}

// scanReceived scans the n bytes at src, which the current process received on conn, for the traceparent of a request:
// from where the scan of conn's last receive stopped, or from the start if they are the start of a request.
func scanReceived(conn *pidConnectionInfo, src unsafe.Pointer, n uint32) {
	if s := http1HeaderScans.Lookup(conn); s != nil {
		s.read(src, n)
		if s.Phase != phaseHeadersDone {
			return
		}
		if s.usable() {
			report(conn, s)
		}
		http1HeaderScans.Delete(conn)
		return
	}
	if !isRequest(src, n) {
		return
	}

	// Only a scan that the following receives must finish is stored, so headers that end in the first one cost no map
	// update.
	var zero uint32
	s := headerScanMem.Lookup(&zero)
	if s == nil {
		return
	}
	*s = headerScan{}
	s.read(src, n)
	if s.Phase != phaseHeadersDone {
		http1HeaderScans.Update(conn, s, bpf.Any)
		return
	}
	if s.usable() {
		report(conn, s)
	}
}

// obi_kprobe_tcp_recvmsg keeps the arguments of each tcp_recvmsg(sk, msg, ...) until it returns, as they are before it
// moves the iterator past what it receives.
//
//export obi_kprobe_tcp_recvmsg
func obi_kprobe_tcp_recvmsg(ctx *bpf.PtRegs) int32 { //nolint:revive // C program name
	id := bpf.GetCurrentPidTgid()
	msg := (*bpfCoreMsghdr)(unsafe.Pointer(uintptr(ctx.Parm2())))
	args := recvArgs{
		Sock: (*bpfCoreSock)(unsafe.Pointer(uintptr(ctx.Parm1()))),
		Iter: iovecCtx(&msg.MsgIter),
	}
	activeRecvArgs.Update(&id, &args, bpf.Any)
	return 0
}

// obi_kretprobe_tcp_recvmsg scans what each tcp_recvmsg received.
//
//export obi_kretprobe_tcp_recvmsg
func obi_kretprobe_tcp_recvmsg(ctx *bpf.PtRegs) int32 { //nolint:revive // C program name
	id := bpf.GetCurrentPidTgid()
	args := activeRecvArgs.Lookup(&id)
	if args == nil {
		return 0
	}
	received(args, id, int32(ctx.Ret()))
	activeRecvArgs.Delete(&id)
	return 0
}

// received scans the n bytes that thread id's tcp_recvmsg received with args.
func received(args *recvArgs, id uint64, n int32) {
	if n <= 1 || args.Iter.Iov == nil && args.Iter.Ubuf == nil {
		return
	}
	conn := pidConnectionInfo{Pid: uint32(id >> 32)}
	if !parseSockInfo(args.Sock, &conn.Conn) {
		return
	}
	if buf := args.Iter.userBuf(); buf != nil {
		scanReceived(&conn, buf, uint32(n))
		return
	}
	var zero uint32
	buf := iovecMem.Lookup(&zero)
	if buf == nil {
		return
	}
	if copied := args.Iter.read(buf, uint32(n)); copied != 0 {
		scanReceived(&conn, unsafe.Pointer(buf), copied)
	}
}

// obi_kprobe_tcp_close drops the scan of a connection that closes before its headers end.
//
//export obi_kprobe_tcp_close
func obi_kprobe_tcp_close(ctx *bpf.PtRegs) int32 { //nolint:revive // C program name
	conn := pidConnectionInfo{Pid: uint32(bpf.GetCurrentPidTgid() >> 32)}
	if parseSockInfo((*bpfCoreSock)(unsafe.Pointer(uintptr(ctx.Parm1()))), &conn.Conn) {
		http1HeaderScans.Delete(&conn)
	}
	return 0
}

func main() {}
